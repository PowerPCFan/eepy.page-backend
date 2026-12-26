import logging
import time

from fastapi import APIRouter, Depends

from database.exceptions import SubdomainError, UserNotExistError
from database.tables.domains import DomainRecord, Domains
from database.tables.domains import Domains as DomainTable
from database.tables.sessions import Sessions as SessionTable
from database.tables.users import UserPageType
from database.tables.users import Users as UsersTable
from dns_.dns import DNS
from dns_.exceptions import DNSException, DomainExistsError, ReservedDomainError
from dns_.validation import Validation
from security.admin_permissions import admin_is_enabled
from security.api import Api, ApiPermission
from security.convert import ConvertAPI
from server.errors import AppError, ErrorCode, err_doc
from server.models.domain import DomainType
from server.routes.domain import modify_domain_record

converter: ConvertAPI = ConvertAPI()
logger: logging.Logger = logging.getLogger("eepy.page")


class API:
    def __init__(
        self,
        table: UsersTable,
        domains: DomainTable,
        dns: DNS,
        session_table: SessionTable,
    ) -> None:
        converter.init_vars(table)

        self.table: UsersTable = table
        self.dns: DNS = dns
        self.domains: DomainTable = domains
        self.dns_validation: Validation = Validation(domains, dns)
        self.sessions = session_table

        self.router = APIRouter(prefix="/api")

        self.router.add_api_route(
            "/domain",
            self.register,
            methods=["POST"],
            status_code=200,
            responses={
                200: {"description": "Domain created"},
                400: err_doc("Invalid domain name, record type, or record value"),
                401: err_doc("Invalid API key"),
                403: err_doc("Missing permission, TLD not owned, or parent subdomain required"),
                409: err_doc("Domain already exists, reserved, unavailable, or limit reached"),
                500: err_doc("Domain database update failed"),
                503: err_doc("DNS service error"),
            },
            tags=["api", "domain"],
        )

        self.router.add_api_route(
            "/domain",
            self.modify,
            methods=["PATCH"],
            status_code=200,
            responses={
                200: {"description": "Domain modified"},
                400: err_doc("Invalid record name or value"),
                401: err_doc("Invalid API key"),
                403: err_doc("Missing permission, domain out of scope, or domain not owned"),
                409: err_doc("Domain already exists with target type"),
                503: err_doc("DNS service error"),
            },
            tags=["api", "domain"],
        )

        self.router.add_api_route(
            "/domain/available",
            self.is_available,
            methods=["GET"],
            status_code=200,
            description="Check whether a domain is available. No authentication required",
            responses={
                200: {"description": "Domain is available"},
                409: err_doc("Domain is not available"),
            },
            tags=["api", "domain"],
        )

        self.router.add_api_route(
            "/domains",
            self.get_domains,
            methods=["GET"],
            status_code=200,
            responses={
                200: {"description": "Retrieved domains"},
                401: err_doc("Invalid API key"),
                403: err_doc("Missing API key permission ('list' needed)"),
            },
            tags=["api", "domain"],
        )

        self.router.add_api_route(
            "/domain",
            self.delete,
            methods=["DELETE"],
            status_code=200,
            responses={
                200: {"description": "Domain deleted successfully"},
                401: err_doc("Invalid API key"),
                403: err_doc("Missing permission, domain out of scope, or domain not owned"),
                404: err_doc("Domain type could not be fetched; specify `type` query param"),
                409: err_doc("Cannot delete domain while subdomains exist"),
            },
            tags=["api", "domain"],
        )

        self.router.add_api_route(
            "/intents",
            self.get_key_intents,
            methods=["GET"],
            status_code=200,
            responses={
                200: {"description": "Returns a list of intents which the key has"},
                401: err_doc("Invalid API key"),
            },
        )

        self.router.add_api_route(
            "/user",
            self.get_user_profile,
            methods=["GET"],
            status_code=200,
            responses={
                200: {"description": "User data retrieved"},
                401: err_doc("Invalid API key"),
                403: err_doc("Missing API key permission ('userdetails' needed)"),
                404: err_doc("Failed to load user data"),
            },
            tags=["api", "user"],
        )

        logger.info("Initialized")

    @Api.requires_auth
    @Api.requires_permission("register")
    def register(self, body: DomainType, api: Api = Depends(converter.create)) -> None:  # noqa: C901, PLR0912
        if not body.values or not self.dns_validation.record_value_valid(body.values, body.type):
            raise AppError(
                400,
                ErrorCode.DOMAIN_INVALID_RECORD_VALUE,
                f"Invalid value for {body.type} record.",
                params={"type": body.type},
            )

        user = api.user
        can_user_register = self.dns_validation.can_user_register(body.domain, user)
        tld = Domains.separate_domain_into_parts(body.domain)[-1]

        if tld not in user.owned_tlds:
            raise AppError(
                403,
                ErrorCode.TLD_NOT_OWNED,
                f"You must purchase the .{tld} TLD before registering this domain.",
                params={"tld": tld},
            )

        if not can_user_register.success:
            raise AppError(
                409,
                ErrorCode.DOMAIN_LIMIT_REACHED,
                can_user_register.comment or "You have reached your domain limit.",
            )

        try:
            is_domain_available: bool = self.dns_validation.is_free(
                name=body.domain,
                type=body.type,
                domains=user.domains,
                user_id=api.user_id,
                user_is_admin=admin_is_enabled(user),
            )
        except ValueError:
            raise AppError(
                400,
                ErrorCode.DOMAIN_INVALID_NAME,
                f"Invalid domain name {body.domain}.",
                params={"domain": body.domain},
            )
        except DNSException as e:
            raise AppError(
                400,
                ErrorCode.DOMAIN_INVALID_RECORD_TYPE,
                f"Invalid DNS record type {e.type_}.",
                params={"type": e.type_ or body.type},
            )
        except SubdomainError as e:
            raise AppError(
                403,
                ErrorCode.PARENT_DOMAIN_REQUIRED,
                f"You need to own {e.required_domain} before registering {body.domain}.",
                params={"required_domain": e.required_domain, "domain": body.domain},
            )
        except DomainExistsError:
            raise AppError(
                409,
                ErrorCode.DOMAIN_ALREADY_EXISTS,
                "Domain is already registered.",
                params={"domain": body.domain},
            )
        except ReservedDomainError:
            raise AppError(
                409,
                ErrorCode.DOMAIN_RESERVED,
                "Domain is reserved.",
                params={"domain": body.domain},
            )

        if not is_domain_available:
            raise AppError(
                409,
                ErrorCode.DOMAIN_UNAVAILABLE,
                "Domain is not available.",
                params={"domain": body.domain},
            )

        try:
            domain_exists_in_dns = self.dns.record_exists(body.domain, body.type)
        except DNSException:
            logger.exception("DNSException occurred while checking existing DNS records:")
            raise AppError(503, ErrorCode.DNS_SERVICE_ERROR, "DNS availability check failed.")

        if domain_exists_in_dns:
            raise AppError(
                409,
                ErrorCode.DOMAIN_ALREADY_EXISTS,
                "Domain is already registered.",
                params={"domain": body.domain},
            )

        try:
            self.dns.register_domain(
                body.domain,
                body.values,
                body.type,
                f"Registered through API user: {api.user_id}",
            )
        except DNSException:
            logger.exception("DNSException occurred during domain registration:")
            raise AppError(503, ErrorCode.DNS_SERVICE_ERROR, "DNS registration failed.")

        try:
            self.domains.add_domain(
                api.user_id,
                body.domain,
                {
                    "type": body.type,
                    "ip": body.values,
                    "registered": round(time.time()),
                },
            )
        except Exception:
            logger.exception("Failed to save domain in PostgreSQL; rolling back PowerDNS record")
            self.dns.delete_domain(body.domain, body.type)
            raise AppError(500, ErrorCode.INTERNAL_ERROR, "Domain database update failed.")

    @Api.requires_auth
    @Api.requires_permission("modify")
    def modify(
        self,
        body: DomainType,
        api: Api = Depends(converter.create),
    ) -> None:
        modify_domain_record(
            self.domains,
            self.dns,
            self.dns_validation,
            body,
            user=api.user,
            user_id=api.user_id,
        )

    @Api.requires_auth
    @Api.requires_permission("delete")
    def delete(
        self,
        domain: str,
        type: str | None = None,
        api: Api = Depends(converter.create),
    ) -> None:
        user_domains = api.user_cache_data.domains if api.user_cache_data else []
        if type is None:
            domain_data = self.domains.get_domain(user_domains, domain)
            if domain_data is None:
                raise AppError(
                    404,
                    ErrorCode.DOMAIN_TYPE_REQUIRED,
                    "Domain type could not be fetched. Please specify it manually with the `type` query param.",
                    params={"domain": domain},
                )
            type = domain_data.type

        if user_domains and self.domains.will_domain_be_removed(user_domains, domain, type):
            subdomains = self.domains.get_child_subdomains(user_domains, domain)
            if subdomains:
                preview = ", ".join(subdomains[:3])
                if len(subdomains) > 3:  # noqa: PLR2004
                    preview = f"{preview}, and {len(subdomains) - 3} more"
                raise AppError(
                    409,
                    ErrorCode.DOMAIN_HAS_SUBDOMAINS,
                    f"Cannot delete domain while subdomains exist ({preview}). Please delete subdomains first.",
                    params={"domain": domain, "subdomains": subdomains},
                )

        if self.domains.get_domain(user_domains, domain, type) is None:
            raise AppError(
                403,
                ErrorCode.DOMAIN_NOT_OWNED,
                "Domain does not exist, or user does not own it.",
                params={"domain": domain},
            )

        if not self.dns.delete_domain(domain, type):
            raise AppError(503, ErrorCode.DNS_SERVICE_ERROR, "DNS deletion failed.")

        if not self.domains.delete_domain(api.user_id, domain, type):
            raise AppError(
                403,
                ErrorCode.DOMAIN_NOT_OWNED,
                "Domain does not exist, or user does not own it.",
                params={"domain": domain},
            )

    @Api.requires_auth
    @Api.requires_permission("list")
    def get_domains(
        self,
        api: Api = Depends(converter.create),
    ) -> list[DomainRecord]:
        return api.user_domains

    def is_available(self, name: str) -> None:
        if not self.dns_validation.is_free(name, "A", {}, raise_exceptions=False):
            raise AppError(
                409,
                ErrorCode.DOMAIN_UNAVAILABLE,
                f"Domain {name} is not available.",
                params={"domain": name},
            )

    @Api.requires_auth
    @Api.requires_permission("userdetails")
    def get_user_profile(self, api: Api = Depends(converter.create)) -> UserPageType:
        try:
            return self.table.get_user_profile(api.user_id, self.sessions)
        except UserNotExistError:
            raise AppError(404, ErrorCode.USER_NOT_FOUND, "Could not find user.")

    @Api.requires_auth
    def get_key_intents(
        self,
        api: Api = Depends(converter.create),
    ) -> list[ApiPermission]:
        return api.permissions

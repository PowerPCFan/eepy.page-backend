import logging
import time
from typing import TYPE_CHECKING, get_args

from fastapi import APIRouter, Depends

from database.exceptions import SubdomainError
from database.tables.domains import DomainRecord
from database.tables.domains import Domains as DomainTable
from database.tables.sessions import Sessions as SessionTable
from database.tables.users import Users as UsersTable
from dns_.dns import DNS, ConflictingDomain
from dns_.exceptions import DNSException, DomainExistsError, ReservedDomainError
from dns_.types import AVAILABLE_TLDS
from dns_.validation import Validation
from security.admin_permissions import admin_is_enabled
from security.convert import Convert
from security.session import Session
from server.errors import AppError, ErrorCode, err_doc
from server.models.domain import DomainRetrieve, DomainType

if TYPE_CHECKING:
    from database.models import User

converter: Convert = Convert()
logger: logging.Logger = logging.getLogger("eepy.page")


def register_domain_record(  # noqa: C901, PLR0912, PLR0915
    domains: DomainTable,
    dns: DNS,
    dns_validation: Validation,
    body: DomainType,
    session: Session,
) -> None:
    domain_name = body.domain
    if not domain_name.endswith(get_args(AVAILABLE_TLDS)):
        raise AppError(400, ErrorCode.DOMAIN_TLD_REQUIRED, "Please include a valid TLD in the domain name.")

    if not body.values or not dns_validation.record_value_valid(body.values, body.type):
        raise AppError(
            400,
            ErrorCode.DOMAIN_INVALID_RECORD_VALUE,
            f"Invalid value for {body.type} record.",
            params={"type": body.type},
        )

    _, tld = domains.separate_domain_into_parts(domain_name)
    user = session.user
    if tld not in user.owned_tlds:
        raise AppError(
            403,
            ErrorCode.TLD_NOT_OWNED,
            f"You must purchase the .{tld} TLD before registering this domain.",
            params={"tld": tld},
        )

    can_user_register = dns_validation.can_user_register(domain_name, user)
    if not can_user_register.success:
        raise AppError(
            409,
            ErrorCode.DOMAIN_LIMIT_REACHED,
            can_user_register.comment or "You have reached your domain limit.",
        )

    try:
        is_domain_available: bool = dns_validation.is_free(
            domain_name,
            body.type,
            user.domains,
            user_id=session.user_id,
            user_is_admin=admin_is_enabled(user),
        )
    except ValueError:
        raise AppError(
            400,
            ErrorCode.DOMAIN_INVALID_NAME,
            f"Invalid domain name {domain_name}.",
            params={"domain": domain_name},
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
            f"You need to own {e.required_domain} before registering {domain_name}.",
            params={"required_domain": e.required_domain, "domain": domain_name},
        )
    except DomainExistsError:
        raise AppError(
            409,
            ErrorCode.DOMAIN_ALREADY_EXISTS,
            "Domain is already registered.",
            params={"domain": domain_name},
        )
    except ReservedDomainError:
        raise AppError(
            409,
            ErrorCode.DOMAIN_RESERVED,
            "Domain is reserved.",
            params={"domain": domain_name},
        )

    if not is_domain_available:
        raise AppError(
            409,
            ErrorCode.DOMAIN_UNAVAILABLE,
            "Domain is not available.",
            params={"domain": domain_name},
        )
    try:
        domain_exists_in_dns = dns.record_exists(domain_name, body.type)
    except DNSException:
        logger.exception("DNSException occurred while checking existing DNS records:")
        raise AppError(503, ErrorCode.DNS_SERVICE_ERROR, "DNS availability check failed.")

    if domain_exists_in_dns:
        raise AppError(
            409,
            ErrorCode.DOMAIN_ALREADY_EXISTS,
            "Domain is already registered.",
            params={"domain": domain_name},
        )

    try:
        success = dns.register_domain(
            domain_name,
            body.values,
            body.type,
            f"Registered through website user: {session.user_id}",
        )
    except ConflictingDomain:
        raise AppError(
            409,
            ErrorCode.DOMAIN_ALREADY_EXISTS,
            "Domain is already registered.",
            params={"domain": domain_name},
        )
    except DNSException:
        logger.exception("DNSException occurred during domain registration:")
        raise AppError(503, ErrorCode.DNS_SERVICE_ERROR, "DNS registration failed.")
    if not success:
        logger.error("DNS registration failed")
        raise AppError(503, ErrorCode.DNS_SERVICE_ERROR, "DNS registration failed.")

    try:
        domains.add_domain(
            session.user_id,
            domain_name,
            {"type": body.type, "ip": body.values, "registered": round(time.time())},
        )
    except Exception:
        logger.exception("Failed to save domain in PostgreSQL; rolling back PowerDNS record")
        dns.delete_domain(domain_name, body.type)
        raise AppError(500, ErrorCode.INTERNAL_ERROR, "Domain database update failed.")


def modify_domain_record(  # noqa: PLR0913
    domains: DomainTable,
    dns: DNS,
    dns_validation: Validation,
    body: DomainType,
    *,
    user: "User",
    user_id: str,
) -> None:
    if not dns_validation.record_name_valid(body.domain, body.type):
        raise AppError(
            400,
            ErrorCode.DOMAIN_INVALID_NAME,
            f"Invalid domain name {body.domain}.",
            params={"domain": body.domain},
        )

    if not dns_validation.record_value_valid(body.values, body.type):
        raise AppError(
            400,
            ErrorCode.DOMAIN_INVALID_RECORD_VALUE,
            f"Invalid value for {body.type} record.",
            params={"type": body.type},
        )

    if not dns_validation.user_owns_domain(
        user_id,
        body.domain,
        body.old_type or body.type,
        user,
    ):
        raise AppError(
            403,
            ErrorCode.DOMAIN_NOT_OWNED,
            f"You do not own the domain {body.domain}.",
            params={"domain": body.domain},
        )

    domain_data = domains.get_domain(
        user.domains,
        body.domain,
        body.old_type or body.type,
    )
    if domain_data is None:
        raise AppError(
            403,
            ErrorCode.DOMAIN_NOT_OWNED,
            f"You do not own the domain {body.domain}.",
            params={"domain": body.domain},
        )

    old_type = domain_data.type

    if body.type != old_type and domains.get_domain(
        user.domains,
        body.domain,
        body.type,
    ):
        raise AppError(
            409,
            ErrorCode.DOMAIN_ALREADY_EXISTS,
            "Domain is already registered with that record type.",
            params={"domain": body.domain},
        )

    try:
        success = dns.modify_domain(
            values=body.values,
            type=body.type,
            old_type=old_type,
            domain=body.domain,
            user_id=user_id,
        )
        if not success:
            raise DNSException("Not successful", {"success": success})  # noqa: EM101, TRY003
    except DNSException:
        logger.exception("DNSException occurred during domain modification:")
        raise AppError(503, ErrorCode.DNS_SERVICE_ERROR, "DNS update failed.")

    try:
        domains.modify_domain(
            user_id,
            body.domain,
            value=body.values,
            type=body.type,
            old_type=old_type,
        )
    except ValueError:
        logger.exception(f"Failed to update PostgreSQL record for {body.domain}")
        try:
            dns.modify_domain(
                values=domain_data.ip,
                type=old_type,
                old_type=body.type,
                domain=body.domain,
                user_id=user_id,
            )
        except DNSException:
            logger.exception(f"Failed to roll back DNS record for {body.domain}")
        raise AppError(500, ErrorCode.INTERNAL_ERROR, "Domain database update failed.")


class Domain:
    def __init__(
        self,
        table: UsersTable,
        sessions: SessionTable,
        domains: DomainTable,
        dns: DNS,
    ) -> None:
        converter.init_vars(table, sessions)

        self.session_table = sessions
        self.table: UsersTable = table
        self.dns: DNS = dns
        self.domains: DomainTable = domains
        self.dns_validation: Validation = Validation(domains, dns)

        self.router = APIRouter(prefix="/domain")

        self.router.add_api_route(
            "/register",
            self.register,
            methods=["POST"],
            status_code=200,
            responses={
                200: {"description": "Domain created"},
                400: err_doc("Invalid domain name, TLD, record type, or record value"),
                401: err_doc("Invalid session"),
                403: err_doc("TLD not owned or parent subdomain required"),
                409: err_doc("Domain already exists, reserved, unavailable, or limit reached"),
                500: err_doc("Domain database update failed"),
                503: err_doc("DNS service error"),
            },
            tags=["domain"],
        )

        self.router.add_api_route(
            "/modify",
            self.modify,
            methods=["PATCH"],
            status_code=200,
            responses={
                200: {"description": "Domain modified"},
                400: err_doc("Invalid record name or value"),
                401: err_doc("Invalid session"),
                403: err_doc("User does not own domain"),
                409: err_doc("Domain already exists with target type"),
                500: err_doc("Domain database update failed"),
                503: err_doc("DNS service error"),
            },
            tags=["domain"],
        )

        self.router.add_api_route(
            "/available",
            self.is_available,
            methods=["GET"],
            status_code=200,
            responses={
                200: {"description": "Domain is available"},
                409: err_doc("Domain is not available"),
            },
            tags=["domain"],
        )

        self.router.add_api_route(
            "/delete",
            self.delete,
            methods=["DELETE"],
            status_code=200,
            responses={
                200: {"description": "Domain deleted successfully"},
                401: err_doc("Invalid session"),
                403: err_doc("Domain does not exist, or user does not own it"),
                409: err_doc("Cannot delete domain while subdomains exist"),
                503: err_doc("DNS service error"),
            },
            tags=["domain"],
        )

        self.router.add_api_route(
            "/get",
            self.get_domains,
            methods=["GET"],
            status_code=200,
            responses={
                200: {"description": "Returns a JSON dict of domains"},
                401: err_doc("Invalid session"),
            },
            tags=["domain"],
        )

        logger.info("Initialized")

    @Session.requires_auth
    def register(self, body: DomainType, session: Session = Depends(converter.create)) -> None:
        register_domain_record(self.domains, self.dns, self.dns_validation, body, session)

    @Session.requires_auth
    def modify(self, body: DomainType, session: Session = Depends(converter.create)) -> None:
        modify_domain_record(
            self.domains,
            self.dns,
            self.dns_validation,
            body,
            user=session.user,
            user_id=session.user_id,
        )

    @Session.requires_auth
    def get_domains(self, session: Session = Depends(converter.create)) -> DomainRetrieve:
        user = session.user
        domains: list[DomainRecord] = self.domains.normalize_domains(user.domains)
        return DomainRetrieve(domains=domains, owned_tlds=user.owned_tlds)

    @Session.requires_auth
    def delete(self, domain: str, type: str | None = None, session: Session = Depends(converter.create)) -> None:
        user_domains = session.user_cache_data.domains if session.user_cache_data else None
        domain_data = self.domains.get_domain(user_domains or [], domain, type)
        if domain_data is None:
            raise AppError(
                403,
                ErrorCode.DOMAIN_NOT_OWNED,
                "Domain does not exist, or user does not own it.",
                params={"domain": domain},
            )

        if user_domains and self.domains.will_domain_be_removed(user_domains, domain, domain_data.type):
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

        if not self.dns.delete_domain(domain, domain_data.type):
            raise AppError(503, ErrorCode.DNS_SERVICE_ERROR, "DNS deletion failed.")

        if not self.domains.delete_domain(session.user_id, domain, domain_data.type):
            raise AppError(
                403,
                ErrorCode.DOMAIN_NOT_OWNED,
                "Domain does not exist, or user does not own it.",
                params={"domain": domain},
            )

    def is_available(self, name: str) -> None:
        if not self.dns_validation.is_free(name, "A", {}, raise_exceptions=False):
            raise AppError(
                409,
                ErrorCode.DOMAIN_UNAVAILABLE,
                f"Domain {name} is not available.",
                params={"domain": name},
            )

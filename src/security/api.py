from __future__ import annotations

import logging
from collections.abc import Callable
from functools import wraps
from typing import TYPE_CHECKING, Any, cast

from database.tables.domains import Domains
from security.encryption import Encryption
from server.models.user import ApiPermission, ApiType

if TYPE_CHECKING:
    from database.models import ApiKey, User
    from database.tables.users import Users
    from server.models.domain import DomainRecord


class ApiError(Exception): ...


class ApiPermissionError(Exception):
    def __init__(self, message: str = "", permission: str | None = None) -> None:
        super().__init__(message)
        self.permission = permission


class ApiRangeError(Exception):
    def __init__(self, message: str = "", domain: str | None = None) -> None:
        super().__init__(message)
        self.domain = domain


class ApiKeyLimitError(Exception): ...


type GenericFunction = Callable[..., Any]

__all__ = [
    "Api",
    "ApiError",
    "ApiKeyLimitError",
    "ApiPermission",
    "ApiPermissionError",
    "ApiRangeError",
    "ApiType",
    "GenericFunction",
]


logger = logging.getLogger("eepy.page")


class Api:
    @staticmethod
    def find_api_instance(args: tuple, kwargs: dict) -> Api | None:
        """Finds session from args or kwargs."""

        return (
            kwargs.get("api")
            or kwargs.get("_api")
            or next(
                (val for val in kwargs.values() if isinstance(val, Api)),
                None,
            )
            or next(
                (arg for arg in args if isinstance(arg, Api)),
                None,
            )
        )

    @staticmethod
    def requires_auth(func: GenericFunction) -> GenericFunction:
        @wraps(func)
        def wrapper(*args: tuple, **kwargs: dict) -> GenericFunction:
            target: Api | None = Api.find_api_instance(args, kwargs)
            if target is None or not target.valid:
                msg = "API key is not valid"
                raise ApiError(msg)
            return func(*args, **kwargs)

        return wrapper

    @staticmethod
    def requires_permission(permission: ApiPermission) -> Callable[[GenericFunction], GenericFunction]:
        def decor(func: GenericFunction) -> GenericFunction:
            @wraps(func)
            def wrapper(*args: tuple, **kwargs: dict) -> GenericFunction:
                target: Api | None = Api.find_api_instance(args, kwargs)

                if target is None or not target.valid:
                    msg_2 = "API is not valid"
                    raise ApiError(msg_2)

                if permission not in target.permissions:
                    msg_1 = f"API key missing permission {permission}"
                    raise ApiPermissionError(msg_1, permission=permission)

                target_domain_raw = kwargs.get("domain")
                target_domain: str | None = target_domain_raw if isinstance(target_domain_raw, str) else None
                if not target_domain:
                    body = kwargs.get("body")
                    target_domain = getattr(body, "domain", None) if body else None

                if permission in {"modify", "delete"}:
                    if target_domain is None:
                        logger.error("Target domain not specified in kwargs as 'domain'")
                        logger.debug(f"Args: {args}; kwargs: {kwargs}")
                        msg = "Domain not specified"
                        raise ApiRangeError(msg)

                    lookup_domain: str = Domains.canonical_full_domain_name(target_domain)

                    if lookup_domain not in target.affected_domains:
                        logger.warning(f"{target_domain} not in affected domain")
                        msg_0 = "User cannot access this domain"
                        raise ApiRangeError(msg_0, domain=lookup_domain)

                    logger.debug(f"API Key can modify domain {target_domain}")

                return func(*args, **kwargs)

            return wrapper

        return decor

    def __init__(self, api_key: str, users: Users) -> None:
        """Creates a Session object.
        Arguements:
            session_id: id of the session string of length SESSION_TOKEN_LENGTH.
            ip: The request's ip
            database: Instance of the database class
        """
        self.users_table: Users = users
        self.encryption: Encryption = users.encryption

        self.key: str = api_key
        self.encrypted_key: str = Encryption.sha256(api_key + "eepy.page")

        user_data, key_data = self.users_table.find_user_by_api_key(self.encrypted_key)
        if user_data is None or user_data.banned or user_data.is_disabled:
            if user_data is not None:
                logger.info(f"API key rejected: user {user_data.id} is banned or disabled")
            self.key_data: ApiKey | None = None
            self.valid: bool = False
            self.user_cache_data: User | None = None
        else:
            self.key_data = key_data
            self.valid = key_data is not None
            self.user_cache_data = user_data
        self.user_id: str = self.__get_id()

        self.permissions: list[ApiPermission] = self.__get_permimssions()

        if self.key_data and self.valid and self.user_cache_data is not None:
            self.affected_domains: list[str] = [
                Domains.canonical_full_domain_name(d) if d != "*" else "*" for d in (self.key_data.domains or [])
            ]

            if "*" in self.affected_domains:
                logger.info("Wildcard in affected domains! Filling with users domains...")
                self.affected_domains = Domains.domain_names(self.user_cache_data.domains)

            self.user_domains: list[DomainRecord] = [
                domain
                for domain in Domains.normalize_domains(self.user_cache_data.domains)
                if domain.name in self.affected_domains
            ]

        else:
            self.affected_domains = []
            self.user_domains = []

    @property
    def user(self) -> User:
        if self.user_cache_data is None:
            msg = "API key is not valid"
            raise ApiError(msg)
        return self.user_cache_data

    def __get_id(self) -> str:
        if not self.valid or self.key_data is None or self.user_cache_data is None:
            return ""

        return self.user_cache_data.id

    def __get_permimssions(self) -> list[ApiPermission]:
        if not self.valid or self.key_data is None:
            return []

        return cast("list[ApiPermission]", list(self.key_data.perms or []))

    @staticmethod
    def create(
        username: str,
        users: Users,
        comment: str,
        permissions: list[ApiPermission],
        domains: list[str],
    ) -> str:
        api_key: str = "$APIV2=" + Encryption.generate_random_string(32)
        user_data = users.get_user(username)
        if user_data is None:
            msg = "User not found"
            raise ValueError(msg)

        user_domains = Domains.domain_names(user_data.domains)

        canonical_domains: list[str] = [Domains.canonical_full_domain_name(d) if d != "*" else "*" for d in domains]
        for domain in canonical_domains:
            if domain not in user_domains and domain != "*":
                logger.warning(f"Domain {domain} not in user_domain")
                msg_0 = f"User does not own domain {domain}"
                raise PermissionError(msg_0)

        if len(user_data.api_keys or []) >= 1:
            msg = "Only one API key is allowed per account"
            raise ApiKeyLimitError(msg)

        encrypted_api_key: str = Encryption.sha256(api_key + "eepy.page")
        users.create_api_key(
            username,
            key_hash=encrypted_api_key,
            encrypted_key=users.encryption.encrypt(api_key),
            perms=list(permissions),
            domains=canonical_domains,
            comment=comment,
        )
        return api_key

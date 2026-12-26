from __future__ import annotations

from enum import StrEnum
from typing import Any

from eepy_page_i18n import t
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field


class ErrorCode(StrEnum):
    BAD_REQUEST = "BAD_REQUEST"
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    CONFLICT = "CONFLICT"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    RATE_LIMITED = "RATE_LIMITED"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"

    INVALID_SESSION = "INVALID_SESSION"
    SESSION_NOT_FOUND = "SESSION_NOT_FOUND"
    INVALID_CREDENTIALS = "INVALID_CREDENTIALS"
    PASSWORD_LOGIN_UNSUPPORTED = "PASSWORD_LOGIN_UNSUPPORTED"  # noqa: S105
    USER_NOT_FOUND = "USER_NOT_FOUND"
    ACCOUNT_DISABLED = "ACCOUNT_DISABLED"
    VERIFICATION_REQUIRED = "VERIFICATION_REQUIRED"
    UNAUTHORIZED_ORIGIN = "UNAUTHORIZED_ORIGIN"
    INVALID_CAPTCHA = "INVALID_CAPTCHA"
    INVALID_USERNAME = "INVALID_USERNAME"
    USERNAME_TAKEN = "USERNAME_TAKEN"
    EMAIL_ALREADY_IN_USE = "EMAIL_ALREADY_IN_USE"
    DISPOSABLE_EMAIL_NOT_ALLOWED = "DISPOSABLE_EMAIL_NOT_ALLOWED"

    MFA_REQUIRED = "MFA_REQUIRED"
    MFA_ALREADY_ENABLED = "MFA_ALREADY_ENABLED"
    MFA_NOT_ENABLED = "MFA_NOT_ENABLED"
    MFA_CODE_REQUIRED = "MFA_CODE_REQUIRED"
    INVALID_MFA_CODE = "INVALID_MFA_CODE"
    INVALID_BACKUP_CODE = "INVALID_BACKUP_CODE"
    INVALID_CODE = "INVALID_CODE"
    CODE_EXPIRED = "CODE_EXPIRED"

    INVALID_API_KEY = "INVALID_API_KEY"
    API_KEY_DOMAIN_OUT_OF_SCOPE = "API_KEY_DOMAIN_OUT_OF_SCOPE"
    API_KEY_MISSING_PERMISSION = "API_KEY_MISSING_PERMISSION"
    API_KEY_LIMIT_REACHED = "API_KEY_LIMIT_REACHED"
    API_KEY_NOT_FOUND = "API_KEY_NOT_FOUND"

    DOMAIN_TLD_REQUIRED = "DOMAIN_TLD_REQUIRED"
    TLD_NOT_OWNED = "TLD_NOT_OWNED"
    INVALID_TLD = "INVALID_TLD"
    DOMAIN_LIMIT_REACHED = "DOMAIN_LIMIT_REACHED"
    DOMAIN_INVALID_NAME = "DOMAIN_INVALID_NAME"
    DOMAIN_INVALID_RECORD_TYPE = "DOMAIN_INVALID_RECORD_TYPE"
    DOMAIN_INVALID_RECORD_VALUE = "DOMAIN_INVALID_RECORD_VALUE"
    PARENT_DOMAIN_REQUIRED = "PARENT_DOMAIN_REQUIRED"
    DOMAIN_ALREADY_EXISTS = "DOMAIN_ALREADY_EXISTS"
    DOMAIN_RESERVED = "DOMAIN_RESERVED"
    DOMAIN_UNAVAILABLE = "DOMAIN_UNAVAILABLE"
    DOMAIN_NOT_OWNED = "DOMAIN_NOT_OWNED"
    DOMAIN_NOT_FOUND = "DOMAIN_NOT_FOUND"
    DOMAIN_TYPE_REQUIRED = "DOMAIN_TYPE_REQUIRED"
    DOMAIN_HAS_SUBDOMAINS = "DOMAIN_HAS_SUBDOMAINS"
    DNS_SERVICE_ERROR = "DNS_SERVICE_ERROR"

    INVITE_LIMIT_REACHED = "INVITE_LIMIT_REACHED"
    REFERRAL_ALREADY_EXISTS = "REFERRAL_ALREADY_EXISTS"
    REFERRAL_CODE_TAKEN = "REFERRAL_CODE_TAKEN"
    INVALID_REFERRAL_CODE = "INVALID_REFERRAL_CODE"

    INVALID_WEBHOOK_PAYLOAD = "INVALID_WEBHOOK_PAYLOAD"
    INVALID_WEBHOOK_TOKEN = "INVALID_WEBHOOK_TOKEN"  # noqa: S105

    USER_NOT_BANNED = "USER_NOT_BANNED"


class ApiErrorResponse(BaseModel):
    error: ErrorCode
    message: str
    params: dict[str, Any] = Field(default_factory=dict)


class AppError(Exception):
    def __init__(
        self,
        status_code: int,
        code: ErrorCode,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        *,
        message: str | None = None,
    ) -> None:
        super().__init__(message or code.value)
        self.status_code = status_code
        self.code = code
        self.params: dict[str, Any] = params if params is not None else {}
        self.headers = headers
        self.message = message


def build_error_payload(
    code: ErrorCode,
    params: dict[str, Any] | None = None,
    *,
    message: str | None = None,
) -> dict[str, Any]:
    resolved_params = params if params is not None else {}
    resolved_message = message if message is not None else t(f"errors.codes.{code.value}", **resolved_params)

    return {
        "error": code.value,
        "message": resolved_message,
        "params": resolved_params,
    }


def error_response(
    status_code: int,
    code: ErrorCode,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    *,
    message: str | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=build_error_payload(code, params, message=message),
        headers=headers,
    )


def err_doc(description: str) -> dict[str, Any]:
    return {
        "model": ApiErrorResponse,
        "description": description,
    }

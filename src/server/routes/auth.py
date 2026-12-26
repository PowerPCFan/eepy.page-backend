import logging
import re
import time
from typing import Annotated

import ipinfo
from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse

from config.env import Environment
from database.exceptions import EmailDeliveryError, EmailException, UsernameException
from database.tables.invitation import Invites
from database.tables.sessions import Sessions
from database.tables.users import Users
from dns_.dns import DNS
from mail.email import Email, is_disposable
from security.captcha import Captcha
from security.convert import Convert
from security.encryption import Encryption
from security.rate_limit import client_ip
from security.session import (
    REFRESH_AMOUNT,
    Session,
    SessionCreateStatus,
    SessionError,
    SessionPermissonError,
)
from server.errors import AppError, ErrorCode, err_doc
from server.models.user import (
    LoginRequest,
    SignUp,
)

converter: Convert = Convert()
logger: logging.Logger = logging.getLogger("eepy.page")

username_regex: re.Pattern[str] = re.compile(r"\A[a-zA-Z0-9_-]{3,32}\Z")


class Auth:
    def __init__(
        self,
        table: Users,
        session_table: Sessions,
        invite_table: Invites,
        email: Email,
        dns: DNS,
    ) -> None:
        converter.init_vars(table, session_table)

        self.table: Users = table
        self.session_table: Sessions = session_table
        self.invites: Invites = invite_table
        self.email: Email = email
        self.dns: DNS = dns
        self.captcha: Captcha = Captcha(Environment.turnstile_key())

        self.encryption: Encryption = Encryption(Environment.enc_key())

        self.handler: ipinfo.Handler = ipinfo.getHandler(Environment.ipinfo_key())

        self.router: APIRouter = APIRouter()

        self.router.add_api_route(
            "/login",
            self.login,
            methods=["POST"],
            responses={
                200: {
                    "description": "Login successful",
                    "headers": {
                        "Set-Cookie": {
                            "description": (
                                "Sets the __Host-refresh-token cookie. "
                                "The cookie is HttpOnly, Secure, SameSite=Lax, and scoped to /."
                            ),
                            "schema": {"type": "string"},
                        },
                    },
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "auth_token": {
                                        "type": "string",
                                        "description": "Access token used for authentication.",
                                    },
                                },
                                "required": ["auth_token"],
                            },
                        },
                    },
                },
                400: err_doc("Invalid captcha, validation error, or password login not supported"),
                401: err_doc("Invalid credentials or MFA code required"),
                403: err_doc("Account disabled or verification required"),
                404: err_doc("User not found"),
                429: err_doc("Rate limit exceeded"),
                500: err_doc("Failed to create session"),
            },
            tags=["account", "session"],
        )

        self.router.add_api_route(
            "/refresh",
            self.refresh,
            methods=["POST"],
            responses={
                200: {
                    "description": "Refreshed tokens successfully",
                    "headers": {
                        "Set-Cookie": {
                            "description": (
                                "Sets the __Host-refresh-token cookie. "
                                "The cookie is HttpOnly, Secure, SameSite=Lax, and scoped to /."
                            ),
                            "schema": {"type": "string"},
                        },
                    },
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "auth_token": {
                                        "type": "string",
                                        "description": "Access token used for authentication.",
                                    },
                                },
                                "required": ["auth_token"],
                            },
                        },
                    },
                },
                400: err_doc("Invalid client"),
                401: err_doc("Refresh token missing or invalid"),
                403: err_doc("Unauthorized origin"),
                429: err_doc("Rate limit exceeded"),
            },
            tags=["account", "session"],
        )

        self.router.add_api_route(
            "/sign-up",
            self.sign_up,
            methods=["POST"],
            responses={
                200: {"description": "Sign up successful"},
                400: err_doc("Invalid username, disposable email, invalid captcha, or validation error"),
                409: err_doc("Username or email is already in use"),
                429: err_doc("Rate limit exceeded"),
            },
            status_code=200,
            tags=["account"],
        )

        self.router.add_api_route(
            "/logout",
            self.logout,
            methods=["PATCH"],
            responses={
                401: err_doc("Invalid session"),
                403: err_doc("User does not have access to use that session"),
                404: err_doc("Session does not exist"),
            },
            status_code=200,
            tags=["account", "session"],
        )

        logger.info("Initialized")

    def login(
        self,
        request: Request,
        body: LoginRequest,
        x_captcha_code: Annotated[str, Header()],
        x_mfa_code: Annotated[str | None, Header()] = None,
        x_device_id: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        # plain_username can backfill display-name/username for older rows that only stored hashes.

        ip: str = client_ip(request, default="")
        if not self.captcha.verify(x_captcha_code, ip):
            raise AppError(400, ErrorCode.INVALID_CAPTCHA, "Invalid captcha.")

        user_data = self.table.find_user_by_identifier(body.username)

        if user_data is None:
            raise AppError(404, ErrorCode.USER_NOT_FOUND, "User does not exist.")

        stored_password = user_data.password
        if stored_password is None:
            raise AppError(
                400,
                ErrorCode.PASSWORD_LOGIN_UNSUPPORTED,
                "Account does not support password login.",
            )

        if not Encryption().check_password(body.password, stored_password):
            raise AppError(401, ErrorCode.INVALID_CREDENTIALS, "Invalid credentials.")

        if user_data.is_disabled:
            raise AppError(
                403,
                ErrorCode.ACCOUNT_DISABLED,
                "Account is disabled. Please contact support@eepy.page.",
            )

        if not user_data.verified:
            raise AppError(
                403,
                ErrorCode.VERIFICATION_REQUIRED,
                "Verification required.",
            )

        logger.info(f"Login attempt from {user_data.id}")

        real_username: str = (
            self.encryption.decrypt(user_data.display_name)
            if user_data.display_name
            else (body.username if "@" not in body.username else "")
        )

        session_status: SessionCreateStatus = Session.create(
            username=user_data.id,
            real_username=real_username,
            mfa_code=x_mfa_code,
            ip=ip,
            user_agent=request.headers.get("User-Agent", "Unknown"),
            users=self.table,
            session_table=self.session_table,
        )

        if session_status["mfa_required"]:
            logger.debug("MFA error")
            raise AppError(401, ErrorCode.MFA_REQUIRED, "Two-factor authentication code is required.")

        if session_status["success"]:
            updated_risk = self.table.risk_manager.evaluate_and_update_risk(
                user_id=user_data.id,
                ip=ip,
                device_id=x_device_id,
                users_table=self.table,
            )
            if updated_risk.get("disabled"):
                Session.clear_sessions(user_data.id, self.session_table)
                raise AppError(
                    403,
                    ErrorCode.ACCOUNT_DISABLED,
                    "Account is disabled. Please contact support@eepy.page.",
                )

            is_debug = Environment.debug_mode()
            resp = JSONResponse({"auth_token": session_status["access_token"]})
            cookie_name = "refresh-token" if is_debug else "__Host-refresh-token"

            resp.set_cookie(
                cookie_name,
                session_status["refresh_token"] or "invalid code",
                max_age=REFRESH_AMOUNT,
                path="/",
                httponly=True,
                samesite="lax",
                secure=not is_debug,
            )

            return resp
        raise AppError(500, ErrorCode.INTERNAL_ERROR, "Failed to create session.")

    def refresh(self, request: Request) -> JSONResponse:
        is_debug = Environment.debug_mode()
        origin = request.headers.get("origin")
        if origin and not is_debug:
            safe_domains = getattr(request.app.state, "safe_domains", [])
            if origin not in safe_domains:
                logger.warning(f"Refresh rejected from unauthorized origin: {origin}")
                raise AppError(403, ErrorCode.UNAUTHORIZED_ORIGIN, "Unauthorized origin.")

        refresh_token: str | None = (
            request.cookies.get("__Host-refresh-token")
            if not is_debug
            else (request.cookies.get("refresh-token") or request.cookies.get("__Host-refresh-token"))
        )

        if not refresh_token:
            raise AppError(401, ErrorCode.INVALID_SESSION, "Invalid or expired session.")

        ip = client_ip(request, default="")
        if not ip:
            raise AppError(400, ErrorCode.BAD_REQUEST, "Unable to determine client address.")

        session_data = Session.refresh(
            refresh_token,
            self.session_table,
            request.headers.get("User-Agent", ""),
            ip,
            users=self.table,
        )

        if not session_data:
            raise AppError(401, ErrorCode.INVALID_SESSION, "Invalid or expired session.")

        access_token, refresh_token = session_data
        resp = JSONResponse({"auth_token": access_token})
        cookie_name = "refresh-token" if is_debug else "__Host-refresh-token"

        resp.set_cookie(
            cookie_name,
            refresh_token,
            path="/",
            httponly=True,
            max_age=REFRESH_AMOUNT,
            samesite="lax",
            secure=not is_debug,
        )

        return resp

    def sign_up(
        self,
        request: Request,
        body: SignUp,
        x_captcha_code: Annotated[str, Header()],
        x_device_id: Annotated[str | None, Header()] = None,
    ) -> None:
        if not username_regex.fullmatch(body.username):
            raise AppError(
                400,
                ErrorCode.INVALID_USERNAME,
                "Username must be between 3 and 32 characters and only contain letters, numbers, underscores, and hyphens.",  # noqa: E501
            )

        if is_disposable(body.email):
            raise AppError(
                400,
                ErrorCode.DISPOSABLE_EMAIL_NOT_ALLOWED,
                "Disposable email addresses are not allowed.",
            )

        ip = client_ip(request, default="")
        if not self.captcha.verify(x_captcha_code, ip):
            raise AppError(400, ErrorCode.INVALID_CAPTCHA, "Invalid captcha.")

        country = self.handler.getDetails(ip or None).all
        origin = request.headers.get("Origin", "").strip()
        safe_domains: list[str] = getattr(request.app.state, "safe_domains", [])
        from_url: str = origin if origin and origin in safe_domains else "https://www.eepy.page"

        refer = request.headers.get("x-refer-code")
        if refer:
            logger.info(f"Using refer {refer}")
        try:
            self.table.create_user(
                username=body.username,
                password=body.password,
                email=body.email,
                language=body.language,
                country=country,
                time_signed_up=round(time.time()),
                email_instance=self.email,
                target_url=from_url,
                refer_code=refer,
                device_id=x_device_id,
            )
        except EmailDeliveryError:
            raise AppError(
                503,
                ErrorCode.SERVICE_UNAVAILABLE,
                "Account created, but the verification email could not be sent. Please try resending it.",
            )
        except EmailException:
            raise AppError(409, ErrorCode.EMAIL_ALREADY_IN_USE, "Email is already in use.")
        except UsernameException:
            raise AppError(409, ErrorCode.USERNAME_TAKEN, "Username is already in use.")

    @Session.requires_auth
    def logout(
        self,
        request: Request,
        session: Session = Depends(converter.create),
        x_device_id: Annotated[str | None, Header()] = None,
    ) -> None:
        is_specific = request.headers.get("specific") == "true"
        session_id: str = request.headers.get("id") or "" if is_specific else session.data.get("jti", "")

        try:
            deleted = session.delete(session_id)
        except (SessionError, ValueError):
            raise AppError(404, ErrorCode.SESSION_NOT_FOUND, "Session not found.")
        except SessionPermissonError:
            raise AppError(403, ErrorCode.FORBIDDEN, "You do not own this session.")

        if not deleted:
            raise AppError(404, ErrorCode.SESSION_NOT_FOUND, "Session not found.")

        if not is_specific:
            req_ip = client_ip(request, default="")
            user_id = session.data.get("sub", "")
            if user_id:
                self.table.risk_manager.record_logout(user_id=user_id, ip=req_ip, device_id=x_device_id)

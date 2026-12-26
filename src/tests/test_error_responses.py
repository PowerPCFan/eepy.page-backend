from __future__ import annotations

import json
import re
from types import SimpleNamespace
from typing import TYPE_CHECKING
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from starlette.exceptions import HTTPException as StarletteHTTPException

from database.models import Domain as DomainModel
from database.tables.codes import Codes
from database.tables.domains import Domains
from database.tables.invitation import Invites
from database.tables.reward_codes import Rewards
from database.tables.sessions import Sessions
from database.tables.users import Users
from dns_.dns import DNS
from mail.email import Email
from security.api import ApiError, ApiPermissionError, ApiRangeError
from security.encryption import Encryption
from security.session import Session, SessionError, SessionPermissonError
from server.errors import AppError, ErrorCode, error_response
from server.routes.api import API
from server.routes.auth import Auth
from server.routes.domain import Domain
from server.routes.invite import Invite
from server.routes.kofi import Kofi
from server.routes.user import User

if TYPE_CHECKING:
    from sqlalchemy.engine import Engine

    from tests.conftest import TestUserFactory

_STATUS_MAP: dict[int, tuple[ErrorCode, str]] = {
    400: (ErrorCode.BAD_REQUEST, "Bad request."),
    401: (ErrorCode.UNAUTHORIZED, "Authentication required."),
    403: (ErrorCode.FORBIDDEN, "You do not have permission to perform this action."),
    404: (ErrorCode.NOT_FOUND, "The requested resource was not found."),
    405: (ErrorCode.METHOD_NOT_ALLOWED, "Method not allowed."),
    409: (ErrorCode.CONFLICT, "The request conflicts with the current state."),
    429: (ErrorCode.RATE_LIMITED, "Rate limit exceeded."),
    500: (ErrorCode.INTERNAL_ERROR, "An unexpected internal error occurred."),
    503: (ErrorCode.SERVICE_UNAVAILABLE, "The service is temporarily unavailable."),
}


def _assert_error_envelope(
    response_json: dict,
    expected_code: ErrorCode | str,
    *,
    expect_params_keys: tuple[str, ...] = (),
) -> None:
    expected = expected_code.value if isinstance(expected_code, ErrorCode) else expected_code
    assert set(response_json.keys()) == {"error", "message", "params"}
    assert response_json["error"] == expected
    assert isinstance(response_json["message"], str)
    assert response_json["message"].strip() != ""
    assert isinstance(response_json["params"], dict)
    for key in expect_params_keys:
        assert key in response_json["params"]


def _attach_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def app_error_handler(_request: Request, exc: AppError) -> JSONResponse:
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            params=exc.params,
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        fields: list[dict[str, str]] = []
        for err in exc.errors():
            loc = ".".join(str(part) for part in err.get("loc", ()))
            msg = str(err.get("msg", "Invalid value")).removeprefix("Value error, ")
            fields.append({"field": loc, "type": str(err.get("type", "invalid")), "message": msg})
        return error_response(
            status_code=400,
            code=ErrorCode.VALIDATION_ERROR,
            message="Request validation failed.",
            params={"fields": fields},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code, default_message = _STATUS_MAP.get(
            exc.status_code,
            (
                (ErrorCode.INTERNAL_ERROR, "An unexpected internal error occurred.")
                if exc.status_code >= 500
                else (ErrorCode.BAD_REQUEST, "Request failed.")
            ),
        )
        message = exc.detail if isinstance(exc.detail, str) and exc.detail.strip() else default_message
        return error_response(status_code=exc.status_code, code=code, message=message)

    @app.exception_handler(SessionError)
    async def session_except_handler(_request: Request, _e: Exception) -> JSONResponse:
        return error_response(401, ErrorCode.INVALID_SESSION, "Invalid or expired session.")

    @app.exception_handler(SessionPermissonError)
    async def session_permission_except_handler(_request: Request, _e: Exception) -> JSONResponse:
        return error_response(403, ErrorCode.FORBIDDEN, "You lack the necessary permissions to run this action.")

    @app.exception_handler(ApiError)
    async def api_except_handler(_request: Request, _e: Exception) -> JSONResponse:
        return error_response(401, ErrorCode.INVALID_API_KEY, "Invalid API key.")

    @app.exception_handler(ApiRangeError)
    async def api_range_except_handler(_request: Request, e: Exception) -> JSONResponse:
        domain = getattr(e, "domain", None)
        params = {"domain": domain} if isinstance(domain, str) and domain else {}
        return error_response(
            403,
            ErrorCode.API_KEY_DOMAIN_OUT_OF_SCOPE,
            "API key cannot do operations on requested domain.",
            params=params,
        )

    @app.exception_handler(ApiPermissionError)
    async def api_permission_except_handler(_request: Request, e: Exception) -> JSONResponse:
        permission = getattr(e, "permission", None)
        params = {"permission": permission} if isinstance(permission, str) and permission else {}
        return error_response(
            403,
            ErrorCode.API_KEY_MISSING_PERMISSION,
            "API key does not have the necessary permissions to perform this action.",
            params=params,
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        return error_response(500, ErrorCode.INTERNAL_ERROR, "An unexpected internal error occurred.")


def test_error_code_enum_values_are_upper_snake_case() -> None:
    pattern = re.compile(r"^[A-Z0-9_]+$")
    for code in ErrorCode:
        assert pattern.match(code.value), f"Invalid ErrorCode format: {code.value}"


def test_global_exception_handlers_return_standard_envelope() -> None:
    app = FastAPI()
    _attach_handlers(app)

    @app.get("/app-error")
    def app_error_route() -> None:
        raise AppError(409, ErrorCode.DOMAIN_ALREADY_EXISTS, "Already exists.", params={"domain": "a.eepy.page"})

    @app.get("/session-error")
    def session_error_route() -> None:
        raise SessionError("boom")

    @app.get("/session-perm-error")
    def session_perm_error_route() -> None:
        raise SessionPermissonError("nope")

    @app.get("/api-error")
    def api_error_route() -> None:
        raise ApiError("bad key")

    @app.get("/api-range-error")
    def api_range_error_route() -> None:
        raise ApiRangeError("out of scope", domain="secret.eepy.page")

    @app.get("/api-perm-error")
    def api_perm_error_route() -> None:
        raise ApiPermissionError("missing perm", permission="modify")

    @app.get("/unhandled")
    def unhandled_route() -> None:
        msg = "super secret internal db password"
        raise RuntimeError(msg)

    @app.get("/teapot")
    def teapot_route() -> None:
        raise StarletteHTTPException(status_code=418, detail="teapot")

    with TestClient(app, raise_server_exceptions=False) as client:
        r = client.get("/app-error")
        assert r.status_code == 409
        _assert_error_envelope(r.json(), ErrorCode.DOMAIN_ALREADY_EXISTS, expect_params_keys=("domain",))

        r = client.get("/session-error")
        assert r.status_code == 401
        _assert_error_envelope(r.json(), ErrorCode.INVALID_SESSION)

        r = client.get("/session-perm-error")
        assert r.status_code == 403
        _assert_error_envelope(r.json(), ErrorCode.FORBIDDEN)

        r = client.get("/api-error")
        assert r.status_code == 401
        _assert_error_envelope(r.json(), ErrorCode.INVALID_API_KEY)

        r = client.get("/api-range-error")
        assert r.status_code == 403
        _assert_error_envelope(r.json(), ErrorCode.API_KEY_DOMAIN_OUT_OF_SCOPE, expect_params_keys=("domain",))
        assert r.json()["params"]["domain"] == "secret.eepy.page"

        r = client.get("/api-perm-error")
        assert r.status_code == 403
        _assert_error_envelope(r.json(), ErrorCode.API_KEY_MISSING_PERMISSION, expect_params_keys=("permission",))
        assert r.json()["params"]["permission"] == "modify"

        r = client.get("/unhandled")
        assert r.status_code == 500
        _assert_error_envelope(r.json(), ErrorCode.INTERNAL_ERROR)
        assert "secret" not in r.text.lower()

        r = client.get("/does-not-exist")
        assert r.status_code == 404
        _assert_error_envelope(r.json(), ErrorCode.NOT_FOUND)

        r = client.post("/app-error")
        assert r.status_code == 405
        _assert_error_envelope(r.json(), ErrorCode.METHOD_NOT_ALLOWED)

        r = client.get("/teapot")
        assert r.status_code == 418
        _assert_error_envelope(r.json(), ErrorCode.BAD_REQUEST)


@pytest.fixture
def routes_app(  # noqa: PLR0913
    db_engine: Engine,
    users: Users,
    sessions: Sessions,
    domains: Domains,
    codes: Codes,
    email: Email,
    rewards: Rewards,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[FastAPI, SimpleNamespace]:
    """Builds a real FastAPI app backed by the CI PostgreSQL DB.

    Only external services (Turnstile captcha, ipinfo, PowerDNS, Resend email) are mocked.
    """
    app = FastAPI()
    _attach_handlers(app)

    invites = Invites(db_engine)
    dns = DNS(domains)
    monkeypatch.setattr(dns, "record_exists", MagicMock(return_value=False))
    monkeypatch.setattr(dns, "register_domain", MagicMock(return_value=True))
    monkeypatch.setattr(dns, "modify_domain", MagicMock(return_value=True))
    monkeypatch.setattr(dns, "delete_domain", MagicMock(return_value=True))
    monkeypatch.setattr("mail.email.resend.Emails.send", MagicMock(return_value={"id": "test"}))

    auth = Auth(users, sessions, invites, email, dns)
    monkeypatch.setattr(auth.captcha, "verify", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(auth.handler, "getDetails", lambda *_args, **_kwargs: SimpleNamespace(all={"country": "US"}))

    domain = Domain(users, sessions, domains, dns)
    api = API(users, domains, dns, sessions)
    invite = Invite(users, sessions, invites)
    kofi = Kofi(email, rewards)
    user = User(
        table=users,
        session_table=sessions,
        invite_table=invites,
        email=email,
        codes=codes,
        dns=dns,
        rewards=rewards,
    )

    app.include_router(auth.router)
    app.include_router(domain.router)
    app.include_router(api.router)
    app.include_router(invite.router)
    app.include_router(kofi.router)
    app.include_router(user.router)

    monkeypatch.setenv("KOFI_VERIFICATION_TOKEN", "expected-token")

    deps = SimpleNamespace(
        auth=auth,
        domain=domain,
        api=api,
        invite=invite,
        kofi=kofi,
        user=user,
        users=users,
        sessions=sessions,
        invites=invites,
        codes=codes,
        domains=domains,
        dns=dns,
        rewards=rewards,
    )
    return app, deps


def _auth_header_for_user(sessions: Sessions, user_id: str) -> dict[str, str]:
    access_token, _ = Session.create_session_pair(user_id, "pytest-error-suite", "127.0.0.1", sessions)
    return {"Authorization": f"Bearer {access_token}"}


class TestInvalidPayloadResponses:
    def test_auth_validation_and_error_codes(
        self,
        routes_app: tuple[FastAPI, SimpleNamespace],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        app, deps = routes_app
        with TestClient(app) as client:
            r = client.post("/login", json={"username": "alice"})
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.VALIDATION_ERROR, expect_params_keys=("fields",))

            r = client.get("/login")
            assert r.status_code == 405
            _assert_error_envelope(r.json(), ErrorCode.METHOD_NOT_ALLOWED)

            monkeypatch.setattr(deps.auth.captcha, "verify", lambda *_a, **_kw: False)
            r = client.post(
                "/login",
                json={"username": "testing", "password": "testing"},
                headers={"x-captcha-code": "bad"},
            )
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.INVALID_CAPTCHA)
            monkeypatch.setattr(deps.auth.captcha, "verify", lambda *_a, **_kw: True)

            r = client.post(
                "/login",
                json={"username": "definitely_no_such_user", "password": "pw"},
                headers={"x-captcha-code": "ok"},
            )
            assert r.status_code == 404
            _assert_error_envelope(r.json(), ErrorCode.USER_NOT_FOUND)

            r = client.post(
                "/login",
                json={"username": "testing", "password": "wrong-password"},
                headers={"x-captcha-code": "ok"},
            )
            assert r.status_code == 401
            _assert_error_envelope(r.json(), ErrorCode.INVALID_CREDENTIALS)

            r = client.post("/refresh")
            assert r.status_code == 401
            _assert_error_envelope(r.json(), ErrorCode.INVALID_SESSION)

            r = client.post("/sign-up", json={}, headers={"x-captcha-code": "ok"})
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.VALIDATION_ERROR, expect_params_keys=("fields",))

            r = client.post(
                "/sign-up",
                json={"username": "a", "password": "Password123!", "email": "ok@gmail.com", "language": "en"},
                headers={"x-captcha-code": "ok"},
            )
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.INVALID_USERNAME)

            r = client.post(
                "/sign-up",
                json={"username": "testing", "password": "Password123!", "email": "unique_dup@gmail.com", "language": "en"},
                headers={"x-captcha-code": "ok"},
            )
            assert r.status_code == 409
            _assert_error_envelope(r.json(), ErrorCode.USERNAME_TAKEN)

    def test_domain_and_api_invalid_payloads(
        self,
        routes_app: tuple[FastAPI, SimpleNamespace],
        sessions: Sessions,
        encryption: Encryption,
        insert_test_user: TestUserFactory,
    ) -> None:
        app, _deps = routes_app
        uid = Encryption.sha256("err_domain_user")
        insert_test_user(
            id=uid,
            email=encryption.encrypt("err_domain@example.com"),
            email_hash=encryption.hash_email("err_domain@example.com"),
            normalized_email_hash=encryption.hash_email("err_domain@example.com"),
            display_name=encryption.encrypt("err_domain_user"),
            username=uid,
            verified=True,
            owned_tlds=["eepy.page"],
            domains=[
                DomainModel(
                    user_id=uid,
                    name="taken-real.eepy.page",
                    type="A",
                    ip=["1.2.3.4"],
                    registered=1700000000,
                ),
            ],
        )
        headers = _auth_header_for_user(sessions, uid)

        with TestClient(app) as client:
            r = client.post("/domain/register", json={"domain": "foo.eepy.page", "type": "A", "values": ["1.2.3.4"]})
            assert r.status_code == 401
            _assert_error_envelope(r.json(), ErrorCode.INVALID_SESSION)

            r = client.post("/domain/register", json={}, headers=headers)
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.VALIDATION_ERROR, expect_params_keys=("fields",))

            r = client.post(
                "/api/domain",
                json={"domain": "foo.eepy.page", "type": "A", "values": ["1.2.3.4"]},
                headers={"Authorization": "Bearer fake-api-key"},
            )
            assert r.status_code == 401
            _assert_error_envelope(r.json(), ErrorCode.INVALID_API_KEY)

            r = client.delete("/domain/delete", headers=headers)
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.VALIDATION_ERROR, expect_params_keys=("fields",))

            r = client.get("/domain/available")
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.VALIDATION_ERROR, expect_params_keys=("fields",))

            r = client.get("/domain/available", params={"name": "taken-real.eepy.page"})
            assert r.status_code == 409
            _assert_error_envelope(r.json(), ErrorCode.DOMAIN_UNAVAILABLE, expect_params_keys=("domain",))

            r = client.post(
                "/domain/register",
                json={"domain": "badval.eepy.page", "type": "A", "values": ["not-an-ip"]},
                headers=headers,
            )
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.DOMAIN_INVALID_RECORD_VALUE, expect_params_keys=("type",))

            r = client.post(
                "/domain/register",
                json={"domain": "unowned.worksonmymachine.top", "type": "A", "values": ["1.2.3.4"]},
                headers=headers,
            )
            assert r.status_code == 403
            _assert_error_envelope(r.json(), ErrorCode.TLD_NOT_OWNED, expect_params_keys=("tld",))

            r = client.post(
                "/domain/register",
                json={"domain": "child.missingparent.eepy.page", "type": "A", "values": ["1.2.3.4"]},
                headers=headers,
            )
            assert r.status_code == 403
            _assert_error_envelope(
                r.json(),
                ErrorCode.PARENT_DOMAIN_REQUIRED,
                expect_params_keys=("required_domain", "domain"),
            )

            r = client.post(
                "/domain/register",
                json={"domain": "taken-real.eepy.page", "type": "A", "values": ["1.2.3.4"]},
                headers=headers,
            )
            assert r.status_code == 409
            _assert_error_envelope(r.json(), ErrorCode.DOMAIN_UNAVAILABLE, expect_params_keys=("domain",))

            r = client.delete("/domain/delete", params={"domain": "not-mine.eepy.page"}, headers=headers)
            assert r.status_code == 403
            _assert_error_envelope(r.json(), ErrorCode.DOMAIN_NOT_OWNED, expect_params_keys=("domain",))

    def test_kofi_and_user_invalid_payloads(
        self,
        routes_app: tuple[FastAPI, SimpleNamespace],
        sessions: Sessions,
        encryption: Encryption,
        insert_test_user: TestUserFactory,
    ) -> None:
        app, _deps = routes_app
        uid = Encryption.sha256("err_user_misc")
        insert_test_user(
            id=uid,
            email=encryption.encrypt("err_user_misc@example.com"),
            email_hash=encryption.hash_email("err_user_misc@example.com"),
            normalized_email_hash=encryption.hash_email("err_user_misc@example.com"),
            display_name=encryption.encrypt("err_user_misc"),
            username=uid,
            verified=True,
        )
        headers = _auth_header_for_user(sessions, uid)

        with TestClient(app) as client:
            r = client.post("/kofi/webhook", data={})
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.VALIDATION_ERROR, expect_params_keys=("fields",))

            r = client.post("/kofi/webhook", data={"data": "{not json"})
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.INVALID_WEBHOOK_PAYLOAD)

            r = client.post("/kofi/webhook", data={"data": json.dumps({"verification_token": "wrong"})})
            assert r.status_code == 401
            _assert_error_envelope(r.json(), ErrorCode.INVALID_WEBHOOK_TOKEN)

            r = client.post("/kofi/webhook", data={"data": json.dumps({"verification_token": "expected-token"})})
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.INVALID_WEBHOOK_PAYLOAD)

            r = client.post("/email/verify")
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.VALIDATION_ERROR, expect_params_keys=("fields",))

            r = client.post("/email/verify", params={"code": "nonexistent-code-xyz"})
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.INVALID_CODE)

            r = client.delete("/deletion/verify", params={"code": "nonexistent-code-xyz"})
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.INVALID_CODE)

            r = client.post("/recovery/verify", json={"code": "nonexistent-code-xyz", "password": "NewPassword123!"})
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.INVALID_CODE)

            r = client.post("/referral", params={"code": "x"}, headers=headers)
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.INVALID_REFERRAL_CODE)

            r = client.post("/redeem", params={"code": "definitely-invalid-reward"}, headers=headers)
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.INVALID_CODE)

            r = client.delete("/mfa/delete", headers=headers)
            assert r.status_code == 400
            _assert_error_envelope(r.json(), ErrorCode.MFA_CODE_REQUIRED)

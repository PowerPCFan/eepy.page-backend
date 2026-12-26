import logging

from fastapi import APIRouter, Depends

from database.exceptions import InviteException, UserNotExistError
from database.tables.invitation import Invites as InviteTable
from database.tables.sessions import Sessions as SessionTable
from database.tables.users import Users as UsersTable
from security.convert import Convert
from security.session import Session
from server.errors import AppError, ErrorCode, err_doc
from server.models.invite import InviteCreate

converter: Convert = Convert()
logger: logging.Logger = logging.getLogger("eepy.page")


class Invite:
    def __init__(
        self,
        table: UsersTable,
        sessions: SessionTable,
        invites: InviteTable,
    ) -> None:
        converter.init_vars(table, sessions)
        self.table: UsersTable = table
        self.invites: InviteTable = invites

        self.router = APIRouter(prefix="/invite")

        self.router.add_api_route(
            "/create",
            self.create,
            methods=["POST"],
            responses={
                200: {"description": "Invite code created"},
                401: err_doc("Invalid session"),
                404: err_doc("User does not exist"),
                409: err_doc("Invite limit reached"),
            },
            tags=["invite"],
        )

        logger.info("Initialized")

    @Session.requires_auth
    @Session.requires_permission(permission="invite")
    def create(self, session: Session = Depends(converter.create)) -> InviteCreate:
        try:
            code: str = self.invites.create(session.user_id)
        except InviteException:
            raise AppError(409, ErrorCode.INVITE_LIMIT_REACHED, "Invite limit reached.")
        except UserNotExistError:
            raise AppError(404, ErrorCode.USER_NOT_FOUND, "User not found.")

        return InviteCreate(code=code)

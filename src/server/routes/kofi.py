import json
import logging
import secrets
from enum import Enum
from typing import Annotated, Any

from fastapi import APIRouter, Form, Request

from config.env import Environment
from database.tables.reward_codes import Rewards
from mail.email import Email
from server.errors import AppError, ErrorCode, err_doc

logger: logging.Logger = logging.getLogger("eepy.page")


DOMAIN_LINK_CODES: dict[str, str] = {
    "bee975efcd": "worksonmymachine.top",
}


class PurchaseType(Enum):
    DONATION = "Donation"
    SUBSCRIPTION = "Subscription"
    COMMISSION = "Commission"
    SHOP_ORDER = "Shop Order"

    @classmethod
    def from_str(cls, value: str | None) -> "PurchaseType | None":
        value = value.lower() if value else None

        for item in cls:
            if item.value.lower() == value:
                return item

        return None


def add_tld_reward(mapping: dict[str, Any], tld: str) -> None:
    grant_tlds: list[str] = mapping.setdefault("grant_tlds", [])
    if tld not in grant_tlds:
        grant_tlds.append(tld)


class Kofi:
    def __init__(self, emails: Email, rewards_table: Rewards) -> None:
        self.router = APIRouter(prefix="/kofi")
        self.emails: Email = emails
        self.rewards: Rewards = rewards_table

        self.router.add_api_route(
            "/webhook",
            self.webhook,
            methods=["POST"],
            responses={
                200: {"description": "successfully registered event"},
                400: err_doc("Invalid webhook payload"),
                401: err_doc("Invalid verification token passed"),
            },
            tags=["kofi"],
        )

        logger.info("Initialized")

    def webhook(self, request: Request, data: Annotated[str, Form()]) -> None:  # noqa: ARG002
        try:
            kofi_data: dict[str, Any] = json.loads(data)
        except json.JSONDecodeError:
            logger.warning("Ko-fi webhook contained invalid JSON")
            raise AppError(400, ErrorCode.INVALID_WEBHOOK_PAYLOAD, "Invalid JSON payload.") from None

        verification_token = Environment.kofi_verification_token()
        submitted_token = kofi_data.get("verification_token")

        if (
            not verification_token
            or not isinstance(submitted_token, str)
            or not secrets.compare_digest(submitted_token, verification_token)
        ):
            logger.warning("Verification code did not match the Ko-fi verification code")
            raise AppError(401, ErrorCode.INVALID_WEBHOOK_TOKEN, "Invalid verification token.")

        purchase_type = PurchaseType.from_str(kofi_data.get("type"))

        if purchase_type is None:
            logger.warning("Purchase type not specified")
            raise AppError(
                400,
                ErrorCode.INVALID_WEBHOOK_PAYLOAD,
                "Form data did not pass a purchase type.",
            )

        email: str | None = kofi_data.get("email")
        if email is None:
            logger.error("Email not specified")
            raise AppError(
                400,
                ErrorCode.INVALID_WEBHOOK_PAYLOAD,
                "Form data did not pass an email.",
            )

        logger.info("Recieved webhook from Ko-fi")

        mapping: dict[str, Any] = {}

        code: str | None = None

        if purchase_type == PurchaseType.SHOP_ORDER:
            for item in kofi_data.get("shop_items", []):
                item: dict[str, Any]

                direct_link_code = str(item.get("direct_link_code"))
                tld = DOMAIN_LINK_CODES.get(direct_link_code)
                if not tld:
                    logger.warning("Ignoring unknown Ko-fi shop item %s", direct_link_code)
                    continue

                add_tld_reward(mapping, tld)

            if mapping:
                code = self.rewards.create(email, mapping)

        if code is None:
            raise AppError(
                400,
                ErrorCode.INVALID_WEBHOOK_PAYLOAD,
                "Invalid purchase type specified.",
            )

        self.emails.send_purchase_confirmation(
            email,
            f"https://www.eepy.page/redeem/{code}",
            code,
        )

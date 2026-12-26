import html
import logging
from pathlib import Path
from typing import TYPE_CHECKING

import email_normalize
import resend
import resend.exceptions
from disposable_email_domains import blocklist

from config.env import Environment
from security.encryption import Encryption

if TYPE_CHECKING:
    from database.tables.codes import Codes
    from database.tables.users import Users


template_path: Path = Path(__file__).resolve().parent / "templates"

verify_template: str
recovery_template: str
deletion_template: str
banned_template: str
domain_delete_template: str
purchase_template: str
admin_template: str

with (template_path / "verify.html").open() as f:
    verify_template = "\n".join(f.readlines())

with (template_path / "deletion.html").open() as f:
    deletion_template = "\n".join(f.readlines())

with (template_path / "recovery.html").open() as f:
    recovery_template = "\n".join(f.readlines())

with (template_path / "banned.html").open() as f:
    banned_template = "\n".join(f.readlines())

with (template_path / "domain_removal.html").open() as f:
    domain_delete_template = "\n".join(f.readlines())

with (template_path / "purchase.html").open() as f:
    purchase_template = "\n".join(f.readlines())

with (template_path / "admin_action.html").open() as f:
    admin_template = "\n".join(f.readlines())

logger: logging.Logger = logging.getLogger("eepy.page")


def normalize_email_address(email: str) -> str:
    clean_email = email.strip().lower()
    if "@" not in clean_email:
        return clean_email
    try:
        coro = email_normalize.Normalizer(skip_dns=True).normalize(clean_email)
        try:
            coro.send(None)
        except StopIteration as exc:
            if hasattr(exc.value, "normalized_address"):
                return str(exc.value.normalized_address).lower()
    except Exception:  # noqa: S110
        pass
    try:
        return email_normalize.normalize(clean_email, skip_dns=True).normalized_address.lower()
    except Exception:
        return clean_email


def is_disposable(email_or_domain: str) -> bool:
    cleaned = email_or_domain.strip().lower().rstrip(".")
    domain = cleaned.split("@")[-1] if "@" in cleaned else cleaned
    if not domain:
        return False
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        candidate = ".".join(parts[i:])
        if candidate in blocklist:
            return True
    return domain in blocklist


class Email:
    def __init__(self, codes: "Codes", users: "Users", encryption: Encryption) -> None:
        self.codes: Codes = codes
        self.users: Users = users
        self.encryption: Encryption = encryption
        resend.api_key = Environment.resend_key()

    @staticmethod
    def is_disposable(email_or_domain: str) -> bool:
        return is_disposable(email_or_domain)

    def is_taken(self, email: str) -> bool:
        normalized = normalize_email_address(email)
        norm_hash: str = self.encryption.hash_email(normalized)

        return self.users.find_one(normalized_email_hash=norm_hash) is not None

    def send_verification_code(self, base_url: str, username: str, email: str) -> bool:
        code: str = self.codes.create_code("verification", username)
        verify_url = f"{base_url}/account/verify/email?code={code}"
        try:
            resend.Emails.send(
                {
                    "from": "noreply@mail.eepy.page",
                    "to": email,
                    "subject": "Verify your account",  # TODO: needs i18n
                    "html": verify_template.replace("{{link}}", html.escape(verify_url, quote=True)),
                    "text": f"Go to {verify_url} to verify your account",  # TODO: needs i18n
                },
            )
        except resend.exceptions.ResendError:
            logger.exception("Failed to send verification code:")
            return False
        return True

    def send_purchase_confirmation(
        self,
        email: str,
        purchase_link: str,
        code: str,
    ) -> bool:
        try:
            resend.Emails.send(
                {
                    "from": "noreply@mail.eepy.page",
                    "to": email,
                    "subject": "Order completed",  # TODO: needs i18n
                    "html": purchase_template.replace(
                        "{{link}}",
                        html.escape(purchase_link, quote=True),
                    ).replace("{{code}}", html.escape(code)),
                    "text": f"To activate your product, go to {purchase_link}",  # TODO: needs i18n
                },
            )
        except resend.exceptions.ResendError:
            logger.exception("Failed to purchase code:")
            return False
        return True

    def send_delete_code(self, base_url: str, username: str, email: str) -> bool:
        code: str = self.codes.create_code("deletion", username)
        url = base_url + f"/account/verify/deletion?code={code}"
        try:
            resend.Emails.send(
                {
                    "from": "noreply@mail.eepy.page",
                    "to": email,
                    "subject": "Account deletion",  # TODO: needs i18n
                    "html": deletion_template.replace("{{link}}", html.escape(url, quote=True)),
                    "text": f"Go to {url} to delete your account",  # TODO: needs i18n
                },
            )

        except resend.exceptions.ResendError:
            logger.exception("Failed to send verification code:")
            return False

        logger.info(f"Sent account deletion code to username {username}")
        return True

    def send_password_code(self, username: str) -> bool:
        user_data = self.users.find_user_by_identifier(username)

        if user_data is None:
            logger.debug(f"User {username} does not exist")
            return False

        user_email = self.encryption.decrypt(user_data.email)
        code = self.codes.create_code("recovery", user_data.id)

        try:
            resend.Emails.send(
                {
                    "from": "noreply@mail.eepy.page",
                    "to": user_email,
                    "subject": "Password recovery",  # TODO: needs i18n
                    "html": recovery_template.replace(
                        "{{link}}",
                        f"https://www.eepy.page/account/recover?c={code}",
                    ),
                },
            )
        except resend.exceptions.ResendError:
            logger.exception("Failed to send verification code:")
            return False

        logger.info(f"Sent password reset code to username {username}")
        return True

    def send_ban_email(self, target_email: str, reasons: list[str]) -> bool | None:
        reasons_html = ""
        for reason in reasons:
            reasons_html += f"<li>{html.escape(reason)}</li>"

        try:
            resend.Emails.send(
                {
                    "from": "noreply@mail.eepy.page",
                    "to": target_email,
                    "subject": "Account termination",  # TODO: needs i18n
                    "html": banned_template.replace("{{reasons}}", reasons_html),
                },
            )
        except resend.exceptions.ResendError as e:
            logger.exception(f"Failed to send ban email {e.suggested_action}")
            return False

    def send_domain_termination_email(
        self,
        target_email: str,
        domain: str,
        reason: str,
    ) -> bool | None:
        """
        Sends an email to the user that one of their domains have been deleted

        domain should be the domain without the eepy.page suffix
        """

        try:
            resend.Emails.send(
                {
                    "from": "noreply@mail.eepy.page",
                    "to": target_email,
                    "subject": "Domain removed",  # TODO: needs i18n
                    "html": domain_delete_template.replace(
                        "{{reason}}",
                        html.escape(reason),
                    ).replace("{{domain}}", html.escape(domain)),
                },
            )
        except resend.exceptions.ResendError as e:
            logger.exception(f"Failed to send domain email {e.suggested_action}")
            return False

    def send_admin_email(self, target_email: str, action: str) -> bool | None:
        try:
            resend.Emails.send(
                {
                    "from": "noreply@mail.eepy.page",
                    "to": target_email,
                    "subject": "An action on your account",  # TODO: needs i18n
                    "html": admin_template.replace("{{action}}", html.escape(action)),
                },
            )
        except resend.exceptions.ResendError as e:
            logger.exception(f"Failed to send domain email {e.suggested_action}")
            return False

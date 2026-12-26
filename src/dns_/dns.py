import json
import logging
from collections.abc import Iterable, Mapping
from typing import Any, cast

import dns.exception
import dns.rdataclass
import dns.rdatatype
import dns.tokenizer
import requests  # type: ignore[import-untyped]
from dns.rdtypes.ANY.TXT import TXT

from config.env import Environment
from database.tables.domains import DomainFormat, Domains
from dns_.exceptions import DNSException
from dns_.types import TYPES, RRSet

logger: logging.Logger = logging.getLogger("eepy.page")


class ConflictingDomain(Exception):
    pass


_TXT_CHUNK_SIZE = 255


def _format_txt_content(content: str) -> str:
    raw_bytes: bytes | None = None
    if len(content) >= 2 and content.startswith('"') and content.endswith('"'):  # noqa: PLR2004
        try:
            tokenizer = dns.tokenizer.Tokenizer(content)
            parts: list[bytes] = []
            while True:
                token = tokenizer.get()
                if token.is_eof():
                    break
                if not token.is_quoted_string():
                    parts = []
                    break
                parts.append(token.unescape_to_bytes().value)
            if parts:
                raw_bytes = b"".join(parts)
        except (dns.exception.DNSException, ValueError):
            raw_bytes = None

    if raw_bytes is None:
        raw_bytes = content.encode("utf-8")

    chunks = [raw_bytes[i : i + _TXT_CHUNK_SIZE] for i in range(0, len(raw_bytes), _TXT_CHUNK_SIZE)] or [b""]
    return TXT(dns.rdataclass.IN, dns.rdatatype.TXT, chunks).to_text()


def sanitize(content: str, type: str) -> str:
    content = content.strip()
    record_type = type.upper()

    if record_type == "CNAME" and not content.endswith("."):
        content += "."
    elif record_type == "TXT":
        return _format_txt_content(content)

    return content


class DNS:
    def __init__(self, domains: Domains) -> None:
        self.table = domains
        self.key: str = Environment.pdns_api_key()
        self.domain: str = Environment.pdns_domain()

    def record_exists(self, domain: str, type: str) -> bool:
        """Checks PowerDNS for an existing exact rrset before creating a user record."""
        name, tld = Domains.separate_domain_into_parts(domain)
        fqdn = name + f".{tld}."

        request = requests.get(
            f"{self.domain}/api/v1/servers/localhost/zones/{tld}.",
            headers={"X-API-Key": self.key},
            timeout=10,
        )

        if not request.ok:
            err_payload = self._safe_json(request)
            logger.error(f"Failed to check existing PowerDNS records for {domain}. {err_payload}")
            if not self.key:
                logger.critical("API key not defined!")

            msg = "Failed to check existing DNS records"
            raise DNSException(msg, err_payload)

        data = self._safe_json(request)
        return any(rrset.get("name") == fqdn and rrset.get("type") == type for rrset in data.get("rrsets", []))

    def modify_domain(
        self,
        *,
        values: list[str],
        type: TYPES,
        old_type: str,
        domain: str,
        user_id: str,
    ) -> bool:
        """
        Modifies a DNS record for a given domain.
        Args:
            values (list[str]): A list of record values.
            type (TYPES): The type of DNS record (e.g., A, CNAME, TXT).
            domain (str): The domain name for the DNS record.
            user_id (str): The ID of the user registering the domain
        Returns:
            bool: if record was modified successfully
        Raises:
            DNSException: If the request to modify the DNS record fails.
        """

        (name, tld) = Domains.separate_domain_into_parts(domain)
        fqdn = name + f".{tld}."

        logger.debug(f"Modifying domain {name} tld {tld}")

        rrsets: list[RRSet | dict[str, Any]] = []
        if type != old_type:
            rrsets.append(
                {
                    "changetype": "DELETE",
                    "name": fqdn,
                    "type": old_type,
                    "records": [],
                },
            )

        # PowerDNS will complain if these two are not present.
        rrset: RRSet = {
            "changetype": "REPLACE",
            "name": fqdn,
            "ttl": 300,
            "type": type,
            "records": [],
        }

        for content_raw in values:
            content = sanitize(content_raw, type)
            rrset["records"].append(
                {
                    "content": content,
                    "disabled": False,
                    "comment": f"Modified by Session based auth ({user_id})",
                },
            )

        rrsets.append(rrset)

        request = requests.patch(
            f"{self.domain}/api/v1/servers/localhost/zones/{tld}.",
            data=json.dumps({"rrsets": rrsets}),
            headers={"Content-Type": "application/json", "X-API-Key": self.key},
            timeout=10,
        )

        if not request.ok:
            err_payload = self._safe_json(request)
            logger.error(f"Failed to modify domain {domain}. {err_payload}")

            if not self.key:
                logger.critical("API key not defined!")

            msg = "Failed to modify domain"
            raise DNSException(msg, err_payload)

        return True

    def register_domain(
        self,
        domain: str,
        content: str | list[str],
        type: str,
        user_id: str,
    ) -> bool:
        """
        Registers a new DNS record for the specified domain.
        Args:
            domain (str): The name of the DNS record (e.g., a.b.eepy.page).
            content (str): The content of the DNS record.
            type (str): The type of the DNS record (e.g., A, AAAA, CNAME, etc.).
            user_id (str): ID of the user creating the record
        Returns:
            str: The ID of the newly created DNS record.
        Raises:
            DNSException: If the request to register the domain fails.
            ValueError: If the ID of the newly created DNS record cannot be retrieved.
        """
        raw_values = content if isinstance(content, list) else [content]
        records = [
            {
                "content": sanitize(value, type),
                "disabled": False,
                "comment": f"Created with Session based auth ({user_id})",
            }
            for value in raw_values
        ]

        (name, tld) = Domains.separate_domain_into_parts(domain)

        request = requests.patch(
            f"{self.domain}/api/v1/servers/localhost/zones/{tld}.",
            data=json.dumps(
                {
                    "rrsets": [
                        {
                            "name": name + f".{tld}.",
                            "type": type,
                            "ttl": 300,
                            "changetype": "REPLACE",
                            "records": records,
                        },
                    ],
                },
            ),
            headers={"Content-Type": "application/json", "X-API-Key": self.key},
            timeout=10,
        )

        if not request.ok:
            err_payload = self._safe_json(request)
            logger.error(f"Failed to register domain {domain}. {err_payload}")

            if not self.key:
                logger.error("API key not defined!")

            msg = "Failed to register domain"
            raise DNSException(msg, err_payload)

        return True

    @staticmethod
    def _safe_json(response: requests.Response) -> dict[str, Any]:
        try:
            data = response.json()
        except ValueError:
            return {"status_code": response.status_code, "text": response.text}
        return data if isinstance(data, dict) else {"data": data}

    def register_multiple(self, domains: Mapping[str, DomainFormat], user_id: str) -> bool:
        """
        Registers multiple DNS records grouped by TLD.
        """

        rrsets_by_tld: dict[str, list[RRSet]] = {}

        for domain, values in domains.items():
            (name, tld) = Domains.separate_domain_into_parts(domain)

            rrset: RRSet = {
                "name": name + f".{tld}.",
                "type": values["type"],
                "ttl": 300,
                "changetype": "REPLACE",
                "records": [],
            }

            for record in values["ip"]:
                value = sanitize(record, values["type"])
                rrset["records"].append(
                    {
                        "content": value,
                        "disabled": False,
                        "comment": f"Reinstated from banned user ({user_id})",
                    },
                )

            rrsets_by_tld.setdefault(tld, []).append(rrset)

        for tld, rrsets in rrsets_by_tld.items():
            request = requests.patch(
                f"{self.domain}/api/v1/servers/localhost/zones/{tld}.",
                data=json.dumps({"rrsets": rrsets}),
                headers={"Content-Type": "application/json", "X-API-Key": self.key},
                timeout=10,
            )

            if not request.ok:
                err_payload = self._safe_json(request)
                logger.error(
                    f"Failed to register domains for TLD {tld}. {err_payload}",
                )

                if not self.key:
                    logger.critical("API key not defined!")

                msg = "Failed to register domain"
                raise DNSException(msg, err_payload)

        return True

    def delete_domain(self, domain: str, type: str) -> bool:
        """Deletes a domain

        :param domain: the full domain (e.g. a.b.eepy.page)
        :type domain: str
        :param type: the type of the domain (e.g. A, AAAA)
        :type type: str
        :return: whether was successfull
        :rtype: bool
        """

        (name, tld) = Domains.separate_domain_into_parts(domain)

        logger.info(f"deleting record {domain}")

        request = requests.patch(
            f"{self.domain}/api/v1/servers/localhost/zones/{tld}.",
            data=json.dumps(
                {
                    "rrsets": [
                        {
                            "name": name + f".{tld}.",
                            "type": type,
                            "changetype": "DELETE",
                            "records": [{}],
                        },
                    ],
                },
            ),
            headers={"Content-Type": "application/json", "X-API-Key": self.key},
            timeout=10,
        )

        if not request.ok:
            if not self.key:
                logger.critical("DNS API key missing!")

            logger.error(f"Could not delete domain {domain}. {self._safe_json(request)}")
            return False

        return True

    def delete_multiple(self, domains: Mapping[str, TYPES] | Iterable[tuple[str, TYPES]]) -> bool:
        """Deletes multiple records at once.

        Args:
            domains: Mapping of ``{domain: type}`` or iterable of ``(domain, type)`` pairs.
        """
        pairs: list[tuple[str, TYPES]] = (
            cast("list[tuple[str, TYPES]]", list(domains.items())) if isinstance(domains, Mapping) else list(domains)
        )
        logger.info(f"mass deleting records {pairs}")

        rrsets: dict[str, list[dict]] = {}

        for domain, type in pairs:
            (name, tld) = Domains.separate_domain_into_parts(domain)

            if tld not in rrsets:
                rrsets[tld] = []

            rrsets[tld].append(
                {
                    "name": name + f".{tld}.",
                    "type": type,
                    "changetype": "DELETE",
                    "records": [{}],
                },
            )

        for tld, tld_rrsets in rrsets.items():
            request = requests.patch(
                f"{self.domain}/api/v1/servers/localhost/zones/{tld}.",
                data=json.dumps({"rrsets": tld_rrsets}),
                headers={"Content-Type": "application/json", "X-API-Key": self.key},
                timeout=10,
            )

            if not request.ok:
                logger.error(
                    f"Failed to delete domains for TLD {tld}. {self._safe_json(request)}",
                )

                if not self.key:
                    logger.critical("API key not defined!")

                return False
        return True

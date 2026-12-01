import ipaddress
import json
import os
import re
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .renderer import TerminalRenderer


_ASN_PREFIX = re.compile(r"^(AS\d+)(?:\s+(.*))?$", re.IGNORECASE)


class IPIntelligence:
    """Fetches passive, approximate metadata for public IP addresses."""

    _MAX_RESPONSE_BYTES = 64 * 1024

    def __init__(self, token: str | None = None, timeout: float = 8.0):
        self.token = (
            token if token is not None else os.environ.get("IPINFO_TOKEN", "")
        ).strip()
        self.timeout = timeout

    @staticmethod
    def normalize_public_ip(value: str) -> str:
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError:
            raise ValueError("Inserisci un indirizzo IPv4 o IPv6 valido.") from None
        if not address.is_global:
            raise ValueError("Per questo controllo è ammesso solo un IP pubblico.")
        return str(address)

    def lookup(self, value: str) -> dict[str, Any]:
        address = self.normalize_public_ip(value)
        result = self._request(f"https://ipinfo.io/{address}/json")
        self._verify_reported_address(result, address)
        return result

    def lookup_my_public_ip(self) -> dict[str, Any]:
        result = self._request("https://ipinfo.io/json")
        address = result.get("ip")
        if not isinstance(address, str):
            raise ValueError("Il provider non ha restituito un indirizzo IP.")
        result["ip"] = self.normalize_public_ip(address)
        return result

    def _request(self, url: str) -> dict[str, Any]:
        headers = {
            "Accept": "application/json",
            "User-Agent": "Sentinella/1.0",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = Request(url, headers=headers)
        try:
            with urlopen(request, timeout=self.timeout) as response:
                body = response.read(self._MAX_RESPONSE_BYTES + 1)
        except HTTPError as error:
            raise OSError(f"IPinfo ha risposto con HTTP {error.code}.") from error
        except URLError as error:
            raise OSError(f"Connessione a IPinfo non riuscita: {error.reason}") from error
        if len(body) > self._MAX_RESPONSE_BYTES:
            raise ValueError("La risposta del provider supera il limite consentito.")
        try:
            result = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError("La risposta di IPinfo non è JSON valido.") from error
        if not isinstance(result, dict):
            raise ValueError("La risposta di IPinfo ha un formato inatteso.")
        return result

    @staticmethod
    def _verify_reported_address(
        result: dict[str, Any],
        expected_address: str,
    ) -> None:
        reported_address = result.get("ip")
        if not isinstance(reported_address, str):
            raise ValueError("IPinfo non ha restituito l'indirizzo richiesto.")
        try:
            parsed_reported = ipaddress.ip_address(reported_address)
            parsed_expected = ipaddress.ip_address(expected_address)
        except ValueError as error:
            raise ValueError("IPinfo ha restituito un indirizzo non valido.") from error
        if parsed_reported != parsed_expected:
            raise ValueError("L'indirizzo restituito da IPinfo non corrisponde alla richiesta.")

    @staticmethod
    def format_report(result: dict[str, Any]) -> str:
        return TerminalRenderer().render_ip_report(IPIntelligence.report_data(result))

    @staticmethod
    def report_data(result: dict[str, Any]) -> dict[str, Any]:
        fields = (
            "ip",
            "hostname",
            "city",
            "region",
            "country",
            "timezone",
        )
        report = {
            key: value
            for key in fields
            if isinstance((value := result.get(key)), str) and value.strip()
        }

        asn_data = result.get("asn")
        asn = (
            asn_data.get("asn")
            if isinstance(asn_data, dict)
            and isinstance(asn_data.get("asn"), str)
            else None
        )
        asn_name = (
            asn_data.get("name")
            if isinstance(asn_data, dict)
            and isinstance(asn_data.get("name"), str)
            else None
        )
        asn_domain = (
            asn_data.get("domain")
            if isinstance(asn_data, dict)
            and isinstance(asn_data.get("domain"), str)
            else None
        )
        org = result.get("org")
        if isinstance(org, str):
            match = _ASN_PREFIX.fullmatch(org.strip())
            if match:
                asn = asn or match.group(1)
                asn_name = asn_name or match.group(2)
            elif org.strip():
                asn_name = asn_name or org.strip()

        company = result.get("company")
        if isinstance(company, dict):
            company_name = company.get("name")
            company_domain = company.get("domain")
            if isinstance(company_name, str) and company_name.strip():
                asn_name = company_name
            if isinstance(company_domain, str) and company_domain.strip():
                asn_domain = company_domain
        if isinstance(asn, str) and asn.strip():
            report["asn"] = asn.strip()
        if isinstance(asn_name, str) and asn_name.strip():
            report["organization"] = asn_name.strip()
        if isinstance(asn_domain, str) and asn_domain.strip():
            report["provider_domain"] = asn_domain.strip()

        mobile = result.get("mobile")
        carrier = result.get("carrier")
        mobile_details = (
            carrier
            if isinstance(carrier, dict)
            else mobile
            if isinstance(mobile, dict)
            else {}
        )
        mobile_detected = (
            mobile is True
            or result.get("is_mobile") is True
            or isinstance(mobile_details, dict) and bool(mobile_details)
            or isinstance(carrier, str) and bool(carrier.strip())
        )
        if isinstance(mobile, bool) or mobile_detected:
            report["mobile"] = mobile_detected
        carrier_name = mobile_details.get("name") or mobile_details.get("carrier")
        if not carrier_name and isinstance(carrier, str):
            carrier_name = carrier
        if isinstance(carrier_name, str) and carrier_name.strip():
            report["carrier"] = carrier_name.strip()
        for field in ("mcc", "mnc"):
            value = mobile_details.get(field) or result.get(field)
            if isinstance(value, (str, int)) and not isinstance(value, bool):
                normalized_value = str(value).strip()
                if normalized_value:
                    report[field] = normalized_value

        privacy = result.get("privacy")
        if isinstance(privacy, dict):
            report["privacy"] = {
                key: privacy[key]
                for key in ("vpn", "proxy", "tor", "hosting")
                if isinstance(privacy.get(key), bool)
            }
        return report

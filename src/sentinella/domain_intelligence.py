import ipaddress
import re
import socket
from typing import Any

from .renderer import TerminalRenderer


_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class DomainIntelligence:
    """Validates domains and resolves A/AAAA records through the system resolver."""

    @staticmethod
    def normalize_domain(value: str) -> str:
        candidate = value.strip()
        if candidate.endswith("."):
            candidate = candidate[:-1]
        if not candidate or any(char in candidate for char in "/:@?#[]"):
            raise ValueError("Inserisci un nome di dominio valido, senza URL o percorso.")
        try:
            domain = candidate.encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise ValueError("Il nome di dominio non è valido.") from error
        if len(domain) > 253:
            raise ValueError("Il nome di dominio supera la lunghezza consentita.")
        labels = domain.split(".")
        if any(len(label) > 63 or not _DOMAIN_LABEL.fullmatch(label) for label in labels):
            raise ValueError("Il nome di dominio contiene un'etichetta non valida.")
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            return domain
        raise ValueError("Inserisci un dominio, non un indirizzo IP.")

    def lookup(self, value: str) -> dict[str, Any]:
        domain = self.normalize_domain(value)
        try:
            records = socket.getaddrinfo(
                domain,
                None,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as error:
            return {
                "domain": domain,
                "status": "unresolved",
                "addresses": [],
                "error": error.strerror or str(error),
            }

        addresses: dict[str, int] = {}
        for family, _, _, _, socket_address in records:
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            try:
                address = ipaddress.ip_address(socket_address[0])
            except ValueError:
                continue
            addresses[str(address)] = address.version

        ordered_addresses = [
            {"address": address, "version": version}
            for address, version in sorted(
                addresses.items(),
                key=lambda item: (item[1], int(ipaddress.ip_address(item[0]))),
            )
        ]
        return {
            "domain": domain,
            "status": "resolved" if ordered_addresses else "unresolved",
            "addresses": ordered_addresses,
            "error": "" if ordered_addresses else "Il resolver non ha restituito record A/AAAA.",
        }

    @staticmethod
    def format_report(result: dict[str, Any]) -> str:
        return TerminalRenderer().render_domain_report(result)

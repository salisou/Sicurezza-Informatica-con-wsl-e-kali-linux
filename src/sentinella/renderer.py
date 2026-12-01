import ipaddress
import os
import re
import shutil
import sys
import textwrap
from collections import Counter
from typing import Any


_ANSI_ESCAPE = re.compile(
    r"\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1B\\))"
)
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class TerminalRenderer:
    """Formats audit and IP intelligence reports for terminal display."""

    _CHECK_LABELS = {
        "firewall": "FIREWALL",
        "antivirus": "ANTIVIRUS",
        "listening_ports": "PORTE TCP",
        "wifi_security": "SICUREZZA WI-FI",
        "disk_encryption": "CIFRATURA DISCO",
        "automatic_updates": "AGGIORNAMENTI",
        "dns_configuration": "CONFIGURAZIONE DNS",
        "secure_boot": "SECURE BOOT",
        "remote_access": "ACCESSO REMOTO",
    }
    _COLORS = {
        "ok": "32",
        "warning": "33",
        "info": "36",
        "unknown": "90",
    }

    def __init__(self):
        terminal_width = shutil.get_terminal_size((96, 24)).columns
        self.width = min(100, max(48, terminal_width))
        self.color_enabled = sys.stdout.isatty() and "NO_COLOR" not in os.environ

    def _paint(self, text: str, color: str) -> str:
        if not self.color_enabled:
            return text
        return f"\033[{color}m{text}\033[0m"

    @staticmethod
    def _wrap(value: Any, width: int) -> list[str]:
        safe_value = _ANSI_ESCAPE.sub("", str(value))
        safe_value = _CONTROL_CHARACTERS.sub(" ", safe_value)
        return textwrap.wrap(
            safe_value,
            width=max(1, width),
            break_long_words=True,
            break_on_hyphens=False,
        ) or [""]

    def _table(
        self,
        headers: list[str],
        rows: list[list[str]],
        widths: list[int],
        status_column: int | None = None,
    ) -> list[str]:
        border_top = "┌" + "┬".join("─" * (width + 2) for width in widths) + "┐"
        border_mid = "├" + "┼".join("─" * (width + 2) for width in widths) + "┤"
        border_bottom = "└" + "┴".join("─" * (width + 2) for width in widths) + "┘"
        output = [self._paint(border_top, "36")]

        def append_row(row: list[str], is_header: bool = False) -> None:
            wrapped = [
                self._wrap(value, width)
                for value, width in zip(row, widths, strict=True)
            ]
            height = max(map(len, wrapped))
            for line_number in range(height):
                cells = [
                    values[line_number] if line_number < len(values) else ""
                    for values in wrapped
                ]
                rendered_cells = []
                for index, (cell, width) in enumerate(zip(cells, widths, strict=True)):
                    padded = f" {cell.ljust(width)} "
                    if is_header:
                        padded = self._paint(padded, "1;36")
                    elif index == status_column:
                        padded = self._paint(
                            padded,
                            self._COLORS.get(cell.lower(), "90"),
                        )
                    rendered_cells.append(padded)
                output.append("│" + "│".join(rendered_cells) + "│")

        append_row(headers, is_header=True)
        output.append(self._paint(border_mid, "36"))
        for row in rows:
            append_row(row)
        output.append(self._paint(border_bottom, "36"))
        return output

    def _header(self, title: str, subtitle: str) -> list[str]:
        inner_width = self.width - 2
        top = "╭" + "─" * inner_width + "╮"
        bottom = "╰" + "─" * inner_width + "╯"
        title_lines = self._wrap(title, inner_width - 4)
        subtitle_lines = self._wrap(subtitle, inner_width - 4)
        output = [self._paint(top, "36")]
        for line in title_lines:
            output.append(
                self._paint(f"│  {line.ljust(inner_width - 4)}  │", "1;32")
            )
        for line in subtitle_lines:
            output.append(
                self._paint(f"│  {line.ljust(inner_width - 4)}  │", "36")
            )
        output.append(self._paint(bottom, "36"))
        return output

    def render_audit(self, report: dict[str, Any]) -> str:
        findings = report.get("findings", [])
        output = self._header(
            "SENTINELLA // SECURITY DASHBOARD",
            f"Controllo locale in sola lettura  •  {report.get('system', 'Sistema non rilevato')}",
        )
        output.extend(["", self._paint("RIEPILOGO", "1;32")])
        check_width = 16
        status_width = 9
        detail_width = self.width - check_width - status_width - 10
        summary_rows = [
            [
                self._CHECK_LABELS.get(
                    finding.get("check", ""),
                    finding.get("check", "controllo").replace("_", " ").upper(),
                ),
                finding.get("status", "unknown").upper(),
                finding.get("summary", ""),
            ]
            for finding in findings
        ]
        output.extend(
            self._table(
                ["CONTROLLO", "ESITO", "RISULTATO"],
                summary_rows,
                [check_width, status_width, detail_width],
                status_column=1,
            )
        )

        counts = Counter(
            str(finding.get("status", "unknown")).lower() for finding in findings
        )
        if counts:
            output.extend(["", self._paint("GRAFICO ESITI", "1;32")])
            max_count = max(counts.values())
            for status in ("ok", "warning", "info", "unknown"):
                count = counts.get(status, 0)
                if not count:
                    continue
                bar_size = max(1, round(count / max_count * 18))
                bar = self._paint(
                    "█" * bar_size,
                    self._COLORS[status],
                )
                output.append(f"{status.upper():<8} {bar} {count}")

        detail_rows = [
            [
                self._CHECK_LABELS.get(
                    finding.get("check", ""),
                    finding.get("check", "controllo").replace("_", " ").upper(),
                ),
                detail,
            ]
            for finding in findings
            for detail in finding.get("details", [])
        ]
        if detail_rows:
            output.extend(["", self._paint("DETTAGLI", "1;32")])
            output.extend(
                self._table(
                    ["CONTROLLO", "DETTAGLIO"],
                    detail_rows,
                    [check_width, self.width - check_width - 7],
                )
            )

        recommendations = [
            (
                self._CHECK_LABELS.get(
                    finding.get("check", ""),
                    finding.get("check", "controllo").replace("_", " ").upper(),
                ),
                finding.get("recommendation", ""),
            )
            for finding in findings
            if finding.get("recommendation")
        ]
        if recommendations:
            output.extend(["", self._paint("AZIONI CONSIGLIATE", "1;33")])
            for check, recommendation in recommendations:
                wrapped = self._wrap(
                    f"{check}: {recommendation}",
                    self.width - 4,
                )
                output.extend(f"  {line}" for line in wrapped)

        output.extend(
            [
                "",
                self._paint(
                    "Nota: controllo preliminare; non rileva ogni malware o intrusione.",
                    "90",
                ),
            ]
        )
        return "\n".join(output)

    def render_ip_report(self, result: dict[str, Any]) -> str:
        address = result.get("ip", "non disponibile")
        try:
            version = ipaddress.ip_address(address).version
        except ValueError:
            version = None

        rows = [
            ["Indirizzo", f"{address}" + (f" (IPv{version})" if version else "")],
        ]
        metadata_values = []
        for label, key in (
            ("Hostname", "hostname"),
            ("Città indicativa", "city"),
            ("Regione", "region"),
            ("Paese", "country"),
            ("ASN", "asn"),
            ("Organizzazione / provider", "organization"),
            ("Dominio provider", "provider_domain"),
            ("Fuso orario", "timezone"),
            ("Operatore mobile", "carrier"),
            ("MCC", "mcc"),
            ("MNC", "mnc"),
        ):
            value = result.get(key)
            if isinstance(value, str) and value.strip():
                rows.append([label, value])
                metadata_values.append(value)

        if not any(row[0] == "Organizzazione / provider" for row in rows):
            raw_org = result.get("org")
            if isinstance(raw_org, str) and raw_org.strip():
                rows.append(["Organizzazione / ASN", raw_org])
                metadata_values.append(raw_org)

        mobile = result.get("mobile")
        if isinstance(mobile, bool):
            rows.append(["Rete mobile", "Rilevata" if mobile else "Non rilevata"])
            metadata_values.append(mobile)

        privacy = result.get("privacy")
        if isinstance(privacy, dict):
            indicators = [
                f"{label}: {'sì' if privacy[key] else 'no'}"
                for key, label in (
                    ("vpn", "VPN"),
                    ("proxy", "proxy"),
                    ("tor", "Tor"),
                    ("hosting", "hosting"),
                )
                if isinstance(privacy.get(key), bool)
            ]
            if indicators:
                rows.append(["Indicatori privacy", ", ".join(indicators)])
                metadata_values.extend(indicators)

        coverage_count = min(len(metadata_values), 16)
        output = self._header(
            "SENTINELLA // IP INTELLIGENCE",
            "Metadati pubblici forniti da IPinfo",
        )
        output.extend(
            [
                "",
                *self._table(
                    ["DATO", "VALORE"],
                    rows,
                    [20, self.width - 23],
                ),
                "",
                self._paint("COPERTURA METADATI", "1;32"),
                (
                    self._paint(
                        "█" * round(coverage_count / 16 * 18),
                        "32",
                    )
                    + f" {coverage_count}/16 campi disponibili"
                ),
                "",
                self._paint(
                    "La copertura non è un punteggio di rischio. La geolocalizzazione è approssimativa.",
                    "90",
                ),
            ]
        )
        return "\n".join(output)

    def render_domain_report(self, result: dict[str, Any]) -> str:
        domain = result.get("domain", "non disponibile")
        status = result.get("status", "unresolved")
        records = result.get("addresses", [])
        if not isinstance(records, list):
            records = []

        rows = [
            ["Dominio", domain],
            [
                "Esito DNS",
                "Risolto" if status == "resolved" else "Non risolto",
            ],
        ]
        address_rows = []
        version_counts = {4: 0, 6: 0}
        for record in records:
            if not isinstance(record, dict):
                continue
            address = record.get("address")
            version = record.get("version")
            if not isinstance(address, str) or version not in (4, 6):
                continue
            address_rows.append([f"IPv{version}", address])
            version_counts[version] += 1
        rows.extend(address_rows)

        error = result.get("error")
        if isinstance(error, str) and error:
            rows.append(["Dettaglio", error])

        output = self._header(
            "SENTINELLA // DOMAIN INTELLIGENCE",
            "Risoluzione DNS A/AAAA tramite il resolver configurato nel sistema",
        )
        output.extend(
            [
                "",
                *self._table(["DATO", "RISULTATO"], rows, [20, self.width - 23]),
                "",
                self._paint("GRAFICO RECORD DNS", "1;32"),
            ]
        )
        maximum = max(version_counts.values(), default=0)
        for version, label in ((4, "IPv4"), (6, "IPv6")):
            count = version_counts[version]
            bar_length = round(count / maximum * 18) if maximum else 0
            output.append(
                f"{label:<5} {self._paint('█' * bar_length, '36')} {count}"
            )
        output.extend(
            [
                "",
                self._paint(
                    "La verifica consulta soltanto i record DNS; non esegue scansioni del dominio.",
                    "90",
                ),
            ]
        )
        return "\n".join(output)

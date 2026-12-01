from .command_runner import CommandRunner
from .finding import Finding
from .listener import Listener


class PlatformInspector:
    """Default checks for platforms without a specialized implementation."""

    def __init__(self, commands: CommandRunner):
        self.commands = commands

    @staticmethod
    def _unsupported(check: str, label: str) -> Finding:
        return Finding(
            check,
            "unknown",
            f"Controllo {label} non disponibile automaticamente su questo sistema.",
        )

    def check_wifi(self) -> Finding:
        return self._unsupported("wifi_security", "Wi-Fi")

    def check_disk_encryption(self) -> Finding:
        return self._unsupported("disk_encryption", "cifratura del disco")

    def check_automatic_updates(self) -> Finding:
        return self._unsupported("automatic_updates", "aggiornamenti automatici")

    def check_dns_configuration(self) -> Finding:
        return self._unsupported("dns_configuration", "configurazione DNS")

    def check_secure_boot(self) -> Finding:
        return self._unsupported("secure_boot", "Secure Boot")

    def check_remote_access(self) -> Finding:
        return self._unsupported("remote_access", "accesso SSH remoto")

    def check_firewall(self) -> Finding:
        return Finding(
            "firewall",
            "unknown",
            "Stato del firewall non verificabile automaticamente.",
            recommendation="Controlla manualmente che il firewall del sistema sia attivo.",
        )

    def check_antivirus(self) -> Finding:
        return Finding(
            "antivirus",
            "unknown",
            "Verifica automatica dell'antivirus non disponibile per questo sistema.",
            recommendation="Controlla manualmente lo stato e gli aggiornamenti della protezione antivirus.",
        )

    def get_listeners(self) -> list[Listener] | None:
        return None

    def check_listeners(self) -> Finding:
        listeners = self.get_listeners()
        if listeners is None:
            return Finding(
                "listening_ports",
                "unknown",
                "Porte TCP in ascolto non verificabili automaticamente.",
            )
        if not listeners:
            return Finding(
                "listening_ports",
                "ok",
                "Nessuna porta TCP in ascolto rilevata.",
            )

        listeners.sort(key=lambda item: (item["port"], item["address"]))
        details = [
            f"{item['address']}:{item['port']}"
            + (" (tutte le interfacce)" if item["address"] in ("0.0.0.0", "::") else "")
            for item in listeners
        ]
        exposed = any(
            item["address"] in ("0.0.0.0", "::") for item in listeners
        )
        return Finding(
            "listening_ports",
            "warning" if exposed else "info",
            (
                "Rilevate porte in ascolto su tutte le interfacce; verifica che siano necessarie."
                if exposed
                else "Rilevate porte TCP in ascolto; controlla che appartengano ad applicazioni attese."
            ),
            details,
            "Disattiva o limita ai soli indirizzi necessari i servizi che non riconosci. "
            "Una porta in ascolto non prova, da sola, che il computer sia compromesso.",
        )

from .finding import Finding
from .platform_inspector import PlatformInspector


class MacOSInspector(PlatformInspector):
    def check_firewall(self) -> Finding:
        output = self.commands.run(
            ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]
        )
        if output is None:
            return Finding(
                "firewall",
                "unknown",
                "Stato del firewall macOS non verificabile.",
            )
        normalized_output = output.lower()
        if "enabled" in normalized_output and "disabled" not in normalized_output:
            return Finding(
                "firewall",
                "ok",
                "Firewall applicativo macOS risulta attivo.",
            )
        if "disabled" in normalized_output:
            return Finding(
                "firewall",
                "warning",
                "Firewall applicativo macOS risulta disattivato.",
                recommendation="Attivalo da Impostazioni di Sistema > Rete > Firewall.",
            )
        return Finding(
            "firewall",
            "unknown",
            "Risposta del firewall macOS non riconosciuta.",
            recommendation="Verifica lo stato da Impostazioni di Sistema > Rete > Firewall.",
        )

    def check_antivirus(self) -> Finding:
        return Finding(
            "antivirus",
            "unknown",
            "Verifica automatica dell'antivirus non disponibile per macOS.",
            recommendation="Controlla manualmente lo stato e gli aggiornamenti della protezione antivirus.",
        )

"""WSL-aware checks layered on top of the Linux inspector."""

import os
from pathlib import Path

from .finding import Finding
from .linux_inspector import LinuxInspector


class WSLInspector(LinuxInspector):
    """Linux checks with explicit limits for Windows Subsystem for Linux."""

    @staticmethod
    def is_wsl() -> bool:
        """Detect WSL using environment hints and the kernel release string."""
        if os.environ.get("WSL_INTEROP") or os.environ.get("WSL_DISTRO_NAME"):
            return True
        try:
            kernel_info = Path("/proc/version").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        normalized = kernel_info.casefold()
        return "microsoft" in normalized or "wsl" in normalized

    def check_firewall(self) -> Finding:
        return Finding(
            "firewall",
            "info",
            "Ambiente WSL rilevato: questo controllo non certifica il firewall dell’host Windows.",
            [
                "Le regole Linux eventualmente presenti nella distribuzione non rappresentano da sole la protezione di rete di Windows.",
                "WSL2 usa una rete virtualizzata; il comportamento dipende anche dalla configurazione di rete e firewall dell’host.",
            ],
            "Verifica Windows Defender Firewall nell’host Windows. In Kali puoi controllare separatamente eventuali regole Linux, senza considerarle sostitutive del firewall host.",
        )

    def check_wifi(self) -> Finding:
        return Finding(
            "wifi_security",
            "unknown",
            "Lo stato della rete Wi-Fi fisica non è verificabile dall’interfaccia di rete virtualizzata di WSL2.",
            recommendation="Controlla SSID e protocollo WPA2/WPA3 dalle impostazioni Wi-Fi di Windows.",
        )

    def check_disk_encryption(self) -> Finding:
        return Finding(
            "disk_encryption",
            "unknown",
            "La cifratura del disco Windows non può essere dedotta dai dispositivi virtuali visibili in WSL2.",
            recommendation="Verifica BitLocker o Crittografia dispositivo in Windows. La presenza di LUKS nella distribuzione, se configurato, è un controllo distinto.",
        )

    def check_secure_boot(self) -> Finding:
        return Finding(
            "secure_boot",
            "unknown",
            "WSL2 non espone a questa distribuzione una verifica attendibile dello stato Secure Boot del firmware del PC.",
            recommendation="Controlla Secure Boot nel firmware UEFI oppure nelle informazioni di sistema di Windows.",
        )

    def check_listeners(self) -> Finding:
        finding = super().check_listeners()
        details = list(finding.details)
        details.append("Ambiente WSL2: questo elenco descrive i socket TCP visibili nella distribuzione. Non equivale a una verifica completa delle porte esposte dall’host Windows o dal router.")
        recommendation = finding.recommendation
        if recommendation:
            recommendation += " "
        recommendation += "Per valutare l’esposizione effettiva, controlla anche le porte in ascolto su Windows e le regole Windows Defender Firewall."
        return Finding(finding.check, finding.status, finding.summary, details, recommendation)

    def check_dns_configuration(self) -> Finding:
        finding = super().check_dns_configuration()
        details = list(finding.details)
        details.append("In WSL2 il resolver può essere generato o mediato dall’integrazione di rete con Windows; l’indirizzo mostrato non identifica necessariamente il resolver DNS finale.")
        return Finding(finding.check, finding.status, finding.summary, details, finding.recommendation)

    def check_remote_access(self) -> Finding:
        finding = super().check_remote_access()
        details = list(finding.details)
        details.append("Il risultato riguarda soltanto i servizi SSH nella distribuzione WSL, non il servizio OpenSSH dell’host Windows.")
        return Finding(finding.check, finding.status, finding.summary, details, finding.recommendation)

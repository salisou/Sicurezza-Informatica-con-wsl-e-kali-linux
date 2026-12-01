import json

from .finding import Finding
from .listener import Listener
from .platform_inspector import PlatformInspector


class WindowsInspector(PlatformInspector):
    def check_firewall(self) -> Finding:
        output = self.commands.powershell(
            "Get-NetFirewallProfile | Select-Object Name,Enabled | "
            "ConvertTo-Json -Compress"
        )
        if output is None:
            return Finding(
                "firewall",
                "unknown",
                "Stato di Windows Firewall non verificabile.",
                recommendation="Verifica Windows Sicurezza > Firewall e protezione della rete.",
            )
        try:
            profiles = json.loads(output)
            if isinstance(profiles, dict):
                profiles = [profiles]
            if not isinstance(profiles, list) or not profiles:
                raise ValueError("Missing firewall profiles")
            if any(
                not isinstance(profile, dict)
                or not isinstance(profile.get("Name"), str)
                or not isinstance(profile.get("Enabled"), bool)
                for profile in profiles
            ):
                raise ValueError("Invalid firewall profile data")
            disabled = [
                profile["Name"] for profile in profiles if not profile["Enabled"]
            ]
        except (json.JSONDecodeError, ValueError):
            return Finding(
                "firewall",
                "unknown",
                "Risposta di Windows Firewall non leggibile.",
            )
        if disabled:
            return Finding(
                "firewall",
                "warning",
                "Windows Firewall risulta disattivato per alcuni profili.",
                disabled,
                "Riattiva il firewall per ogni profilo in Windows Sicurezza.",
            )
        return Finding(
            "firewall",
            "ok",
            "Windows Firewall risulta attivo per tutti i profili.",
        )

    def check_antivirus(self) -> Finding:
        output = self.commands.powershell(
            "Get-MpComputerStatus -ErrorAction Stop | "
            "Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
            "AntispywareEnabled | ConvertTo-Json -Compress"
        )
        if output is None:
            return Finding(
                "antivirus",
                "unknown",
                "Stato di Microsoft Defender non verificabile.",
                recommendation="Controlla Windows Sicurezza > Protezione da virus e minacce.",
            )
        try:
            status = json.loads(output)
            properties = (
                ("AntivirusEnabled", "antivirus"),
                ("RealTimeProtectionEnabled", "protezione in tempo reale"),
                ("AntispywareEnabled", "antispyware"),
            )
            if not isinstance(status, dict) or any(
                not isinstance(status.get(name), bool) for name, _ in properties
            ):
                raise ValueError("Invalid Defender status")
            inactive = [label for name, label in properties if not status[name]]
        except (json.JSONDecodeError, ValueError):
            return Finding(
                "antivirus",
                "unknown",
                "Risposta di Defender non leggibile.",
            )
        if inactive:
            return Finding(
                "antivirus",
                "warning",
                "Una o più protezioni di Microsoft Defender risultano inattive.",
                inactive,
                "Verifica Windows Sicurezza e assicurati che una protezione antivirus sia attiva.",
            )
        return Finding(
            "antivirus",
            "ok",
            "Antivirus, protezione in tempo reale e antispyware di Defender risultano attivi.",
        )

    def get_listeners(self) -> list[Listener] | None:
        output = self.commands.powershell(
            "Get-NetTCPConnection -State Listen -ErrorAction Stop | "
            "Select-Object LocalAddress,LocalPort | ConvertTo-Json -Compress"
        )
        if output is None:
            return None
        try:
            data = json.loads(output) if output else []
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return None

        listeners: list[Listener] = []
        for item in data:
            if not isinstance(item, dict):
                return None
            address = item.get("LocalAddress")
            port = item.get("LocalPort")
            if (
                not isinstance(address, str)
                or not address
                or isinstance(port, bool)
                or not isinstance(port, int)
                or not 0 <= port <= 65535
            ):
                return None
            listeners.append({"address": address, "port": port})
        return listeners

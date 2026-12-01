import platform
from dataclasses import asdict
from typing import Any, Literal

from .command_runner import CommandRunner
from .finding import Finding
from .linux_inspector import LinuxInspector
from .macos_inspector import MacOSInspector
from .platform_inspector import PlatformInspector
from .renderer import TerminalRenderer
from .windows_inspector import WindowsInspector
from .wsl_inspector import WSLInspector


CheckName = Literal[
    "firewall",
    "antivirus",
    "listening_ports",
    "wifi_security",
    "disk_encryption",
    "automatic_updates",
    "dns_configuration",
    "secure_boot",
    "remote_access",
]


class Sentinella:
    """Coordinates platform-specific checks and builds the audit report."""

    def __init__(
        self,
        system: str | None = None,
        release: str | None = None,
        commands: CommandRunner | None = None,
    ):
        self.system = system or platform.system()
        self.release = release or platform.release()
        command_runner = commands or CommandRunner()
        inspectors: dict[str, type[PlatformInspector]] = {
            "Linux": LinuxInspector,
            "Windows": WindowsInspector,
            "Darwin": MacOSInspector,
        }
        inspector_type = inspectors.get(self.system, PlatformInspector)
        if self.system == "Linux" and WSLInspector.is_wsl():
            inspector_type = WSLInspector
        self.inspector = inspector_type(command_runner)

    def run_check(self, check: CheckName) -> Finding:
        checks = {
            "firewall": self.inspector.check_firewall,
            "antivirus": self.inspector.check_antivirus,
            "listening_ports": self.inspector.check_listeners,
            "wifi_security": self.inspector.check_wifi,
            "disk_encryption": self.inspector.check_disk_encryption,
            "automatic_updates": self.inspector.check_automatic_updates,
            "dns_configuration": self.inspector.check_dns_configuration,
            "secure_boot": self.inspector.check_secure_boot,
            "remote_access": self.inspector.check_remote_access,
        }
        if check not in checks:
            raise ValueError(f"Controllo non supportato: {check}") from None
        return checks[check]()

    def run_audit(self) -> dict[str, Any]:
        findings = [
            self.run_check("firewall"),
            self.run_check("antivirus"),
            self.run_check("listening_ports"),
            self.run_check("wifi_security"),
            self.run_check("disk_encryption"),
            self.run_check("automatic_updates"),
            self.run_check("dns_configuration"),
            self.run_check("secure_boot"),
            self.run_check("remote_access"),
        ]
        return {
            "tool": "Sentinella",
            "read_only": True,
            "system": f"{self.system} {self.release}",
            "findings": [asdict(finding) for finding in findings],
        }

    @staticmethod
    def format_report(report: dict[str, Any]) -> str:
        return TerminalRenderer().render_audit(report)

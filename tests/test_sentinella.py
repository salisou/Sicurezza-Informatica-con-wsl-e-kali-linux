import json
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from src.sentinella import (
    CommandRunner,
    DomainIntelligence,
    Finding,
    IPIntelligence,
    LinuxInspector,
    MacOSInspector,
    Sentinella,
    ReportWriter,
    WindowsInspector,
    main,
)
from src.sentinella.cli import interactive_menu
from src.sentinella.renderer import TerminalRenderer


class SentinellaTests(unittest.TestCase):
    @patch("src.sentinella.linux_inspector.shutil.which", return_value="/usr/bin/nmcli")
    def test_wifi_check_shows_security_and_network_without_requesting_password(self, _which):
        commands = Mock(spec=CommandRunner)
        commands.run.side_effect = [
            "wlan0:wifi:connected:HomeNet",
            "HomeNet",
            "sae",
            "IP4.GATEWAY:192.168.1.1\nIP4.DNS[1]:192.168.1.1",
        ]

        finding = LinuxInspector(commands).check_wifi()

        self.assertEqual(finding.check, "wifi_security")
        self.assertEqual(finding.status, "info")
        self.assertIn("SSID: HomeNet", finding.details)
        self.assertIn("Protezione: WPA3-Personal", finding.details)
        self.assertIn("Gateway: 192.168.1.1", finding.details)
        self.assertIn("DNS: 192.168.1.1", finding.details)
        requested_fields = " ".join(
            " ".join(call.args[0]) for call in commands.run.call_args_list
        ).casefold()
        self.assertNotIn("password", requested_fields)
        self.assertNotIn("psk", requested_fields)

    @patch("src.sentinella.linux_inspector.shutil.which", return_value="/usr/bin/nmcli")
    def test_wifi_check_warns_for_open_active_network(self, _which):
        commands = Mock(spec=CommandRunner)
        commands.run.side_effect = [
            "wlan0:wifi:connected:OpenNet",
            "OpenNet",
            "",
            "",
        ]

        finding = LinuxInspector(commands).check_wifi()

        self.assertEqual(finding.status, "warning")
        self.assertIn("Protezione: Rete aperta", finding.details)

    @patch("src.sentinella.linux_inspector.shutil.which", return_value="/usr/bin/lsblk")
    def test_disk_encryption_check_recognizes_encrypted_root(self, _which):
        commands = Mock(spec=CommandRunner)
        commands.run.return_value = json.dumps({
            "blockdevices": [
                {
                    "name": "nvme0n1",
                    "type": "disk",
                    "children": [
                        {
                            "name": "nvme0n1p3",
                            "type": "part",
                            "fstype": "crypto_LUKS",
                            "children": [
                                {
                                    "name": "dm-0",
                                    "type": "crypt",
                                    "fstype": "ext4",
                                    "mountpoints": ["/"],
                                }
                            ],
                        }
                    ],
                }
            ]
        })

        finding = LinuxInspector(commands).check_disk_encryption()

        self.assertEqual(finding.status, "ok")
        self.assertIn("partizione di root", finding.summary)

    @patch("src.sentinella.linux_inspector.shutil.which", return_value="/usr/bin/systemctl")
    def test_automatic_updates_check_reports_enabled_common_service(self, _which):
        commands = Mock(spec=CommandRunner)
        commands.run.return_value = (
            "unattended-upgrades.service enabled enabled\n"
            "dnf-automatic.timer disabled disabled"
        )

        finding = LinuxInspector(commands).check_automatic_updates()

        self.assertEqual(finding.status, "ok")
        self.assertEqual(finding.details, ["unattended-upgrades.service"])

    def test_dns_check_reports_configured_local_resolvers(self):
        with tempfile.TemporaryDirectory() as directory:
            resolver_file = Path(directory) / "resolv.conf"
            resolver_file.write_text(
                "# local resolver\nnameserver 127.0.0.53\nnameserver 2001:4860:4860::8888\n",
                encoding="utf-8",
            )
            with patch.object(
                LinuxInspector,
                "_read_resolvers",
                return_value=LinuxInspector._read_resolvers(resolver_file),
            ):
                finding = LinuxInspector(CommandRunner()).check_dns_configuration()

        self.assertEqual(finding.status, "info")
        self.assertEqual(
            finding.details,
            ["Resolver: 127.0.0.53", "Resolver: 2001:4860:4860::8888"],
        )
        self.assertIn("non è determinata", finding.summary)

    @patch(
        "src.sentinella.linux_inspector.shutil.which",
        side_effect=["/usr/bin/mokutil", "/usr/bin/systemctl"],
    )
    def test_secure_boot_and_ssh_checks_report_local_status(self, _which):
        commands = Mock(spec=CommandRunner)
        commands.run.side_effect = [
            "SecureBoot enabled",
            "loaded\nactive",
            "not-found\ninactive",
        ]
        inspector = LinuxInspector(commands)

        secure_boot = inspector.check_secure_boot()
        remote_access = inspector.check_remote_access()

        self.assertEqual(secure_boot.status, "ok")
        self.assertIn("Secure Boot", secure_boot.summary)
        self.assertEqual(remote_access.status, "info")
        self.assertEqual(remote_access.details, ["ssh.service"])

    def test_decodes_linux_ipv4_listener(self):
        self.assertEqual(
            LinuxInspector._decode_proc_address("0100007F", False), "127.0.0.1"
        )

    def test_decodes_linux_ipv6_listener(self):
        self.assertEqual(
            LinuxInspector._decode_proc_address(
                "00000000000000000000000000000000", True
            ),
            "::",
        )

    def test_rejects_malformed_proc_address(self):
        with self.assertRaises(ValueError):
            LinuxInspector._decode_proc_address("0100", False)

    def test_reads_only_tcp_listeners_from_proc_tables(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "net").mkdir()
            (root / "net/tcp").write_text(
                "sl local_address rem_address st\n"
                "0: 00000000:1F90 00000000:0000 0A\n"
                "1: 0100007F:0050 00000000:0000 01\n",
                encoding="ascii",
            )
            listeners = LinuxInspector.read_listeners(root)
        self.assertEqual(listeners, [{"address": "0.0.0.0", "port": 8080}])

    def test_returns_unknown_for_malformed_proc_listener(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "net").mkdir()
            (root / "net/tcp").write_text(
                "sl local_address rem_address st\n"
                "0: malformed 00000000:0000 0A\n",
                encoding="ascii",
            )
            self.assertIsNone(LinuxInspector.read_listeners(root))

    @patch("src.sentinella.CommandRunner.powershell", return_value=json.dumps([
        {"Name": "Domain", "Enabled": True},
        {"Name": "Public", "Enabled": False},
    ]))
    def test_warns_when_a_windows_firewall_profile_is_disabled(self, _powershell):
        finding = WindowsInspector(CommandRunner()).check_firewall()
        self.assertEqual(finding.status, "warning")
        self.assertEqual(finding.details, ["Public"])

    @patch("src.sentinella.CommandRunner.powershell", return_value=json.dumps([
        {"Name": "Public"},
    ]))
    def test_unknown_when_windows_firewall_response_is_incomplete(self, _powershell):
        finding = WindowsInspector(CommandRunner()).check_firewall()
        self.assertEqual(finding.status, "unknown")

    @patch("src.sentinella.CommandRunner.powershell", return_value=json.dumps({
        "AntivirusEnabled": True,
        "RealTimeProtectionEnabled": False,
        "AntispywareEnabled": True,
    }))
    def test_reports_disabled_defender_realtime_protection(self, _powershell):
        finding = WindowsInspector(CommandRunner()).check_antivirus()
        self.assertEqual(finding.status, "warning")
        self.assertIn("protezione in tempo reale", finding.details)

    @patch("src.sentinella.CommandRunner.powershell", return_value=json.dumps({
        "AntivirusEnabled": True,
    }))
    def test_unknown_when_defender_response_is_incomplete(self, _powershell):
        finding = WindowsInspector(CommandRunner()).check_antivirus()
        self.assertEqual(finding.status, "unknown")

    @patch("src.sentinella.CommandRunner.powershell", return_value="not json")
    def test_unknown_when_windows_listener_response_is_invalid(self, _powershell):
        self.assertIsNone(WindowsInspector(CommandRunner()).get_listeners())

    @patch("src.sentinella.LinuxInspector.read_listeners", return_value=[
        {"address": "0.0.0.0", "port": 22}
    ])
    def test_flags_listener_bound_to_all_interfaces(self, _listeners):
        finding = LinuxInspector(CommandRunner()).check_listeners()
        self.assertEqual(finding.status, "warning")
        self.assertIn("0.0.0.0:22 (tutte le interfacce)", finding.details)

    @patch(
        "src.sentinella.command_runner.subprocess.run",
        return_value=SimpleNamespace(returncode=0, stdout="ok"),
    )
    def test_system_commands_do_not_read_stdin_or_use_shell(self, run):
        self.assertEqual(CommandRunner.run(["safe-command"]), "ok")
        self.assertIs(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertFalse(run.call_args.kwargs["shell"])

    @patch("src.sentinella.CommandRunner.run", return_value="Firewall is enabled")
    def test_macos_firewall_status_is_detected(self, _run):
        finding = MacOSInspector(CommandRunner()).check_firewall()
        self.assertEqual(finding.status, "ok")

    @patch("src.sentinella.CommandRunner.run", return_value="unexpected response")
    def test_unknown_macos_firewall_response_is_not_reported_as_disabled(self, _run):
        finding = MacOSInspector(CommandRunner()).check_firewall()
        self.assertEqual(finding.status, "unknown")

    def test_audit_selects_the_matching_platform_inspector(self):
        commands = Mock(spec=CommandRunner)
        commands.powershell.return_value = None
        commands.run.return_value = None
        audit = Sentinella(
            system="Windows",
            release="test",
            commands=commands,
        ).run_audit()
        self.assertEqual(audit["system"], "Windows test")
        self.assertEqual(len(audit["findings"]), 9)
        self.assertIsInstance(Sentinella(system="Windows").inspector, WindowsInspector)

    def test_report_and_json_cli(self):
        report = {
            "tool": "Sentinella",
            "read_only": True,
            "system": "Linux test",
            "findings": [
                {
                    "check": "firewall",
                    "status": "ok",
                    "summary": "Firewall attivo.",
                    "details": [],
                    "recommendation": "",
                }
            ],
        }
        self.assertIn("sola lettura", Sentinella.format_report(report))
        formatted = Sentinella.format_report(report)
        self.assertIn("RIEPILOGO", formatted)
        self.assertIn("GRAFICO ESITI", formatted)
        with patch.object(Sentinella, "run_audit", return_value=report):
            with patch("builtins.print") as print_mock:
                self.assertEqual(main(["--json"]), 0)
        self.assertIn('"read_only": true', print_mock.call_args.args[0])

    def test_cli_prints_human_readable_report_by_default(self):
        report = {
            "tool": "Sentinella",
            "read_only": True,
            "system": "Linux test",
            "findings": [
                {
                    "check": "firewall",
                    "status": "ok",
                    "summary": "Firewall attivo.",
                    "details": [],
                    "recommendation": "",
                }
            ],
        }
        with patch.object(Sentinella, "run_audit", return_value=report):
            with patch("builtins.print") as print_mock:
                self.assertEqual(main([]), 0)
        self.assertIn("controllo locale", print_mock.call_args.args[0].lower())

    def test_interactive_menu_runs_the_selected_check_and_exits(self):
        scanner = Mock(spec=Sentinella)
        scanner.system = "Linux"
        scanner.release = "test"
        scanner.run_check.return_value = Finding(
            "antivirus",
            "unknown",
            "Verifica antivirus non disponibile.",
        )
        input_mock = Mock(side_effect=["3", "", "0"])
        with patch("builtins.print") as print_mock:
            self.assertEqual(interactive_menu(scanner, input_mock), 0)
        scanner.run_check.assert_called_once_with("antivirus")
        scanner.run_audit.assert_not_called()
        self.assertTrue(
            any(
                call.args and "ANTIVIRUS" in call.args[0]
                for call in print_mock.call_args_list
            )
        )

    def test_interactive_menu_runs_a_new_linux_check(self):
        scanner = Mock(spec=Sentinella)
        scanner.system = "Linux"
        scanner.release = "test"
        scanner.run_check.return_value = Finding(
            "wifi_security",
            "info",
            "Connessione Wi-Fi locale verificata.",
        )
        input_mock = Mock(side_effect=["8", "", "0"])

        with patch("builtins.print"):
            self.assertEqual(interactive_menu(scanner, input_mock), 0)

        scanner.run_check.assert_called_once_with("wifi_security")

    def test_interactive_menu_rejects_invalid_choice(self):
        scanner = Mock(spec=Sentinella)
        input_mock = Mock(side_effect=["x", "0"])
        with patch("builtins.print") as print_mock:
            self.assertEqual(interactive_menu(scanner, input_mock), 0)
        scanner.run_check.assert_not_called()
        scanner.run_audit.assert_not_called()
        self.assertTrue(
            any(
                call.args and "Opzione non valida" in call.args[0]
                for call in print_mock.call_args_list
            )
        )

    def test_ip_lookup_accepts_public_ips_and_rejects_private_ips(self):
        self.assertEqual(
            IPIntelligence.normalize_public_ip("8.8.8.8"),
            "8.8.8.8",
        )
        self.assertEqual(
            IPIntelligence.normalize_public_ip("2001:4860:4860::8888"),
            "2001:4860:4860::8888",
        )
        with self.assertRaises(ValueError):
            IPIntelligence.normalize_public_ip("192.168.1.1")

    @patch("src.sentinella.ip_intelligence.urlopen")
    def test_ip_lookup_uses_https_and_keeps_coordinates_out_of_report(self, urlopen):
        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = json.dumps({
            "ip": "8.8.8.8",
            "city": "Mountain View",
            "loc": "37.4056,-122.0775",
            "org": "AS15169 Google LLC",
        }).encode()
        urlopen.return_value = response

        service = IPIntelligence(token="example-token")
        result = service.lookup("8.8.8.8")
        request = urlopen.call_args.args[0]
        report = service.format_report(result)

        self.assertEqual(request.full_url, "https://ipinfo.io/8.8.8.8/json")
        self.assertEqual(request.get_header("Authorization"), "Bearer example-token")
        self.assertIn("Mountain View", report)
        self.assertIn("AS15169", report)
        self.assertIn("Google LLC", report)
        self.assertNotIn("37.4056", report)

    @patch("src.sentinella.ip_intelligence.urlopen")
    def test_ip_lookup_rejects_provider_response_for_another_address(self, urlopen):
        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = b'{"ip":"1.1.1.1"}'
        urlopen.return_value = response
        with self.assertRaisesRegex(ValueError, "non corrisponde"):
            IPIntelligence().lookup("8.8.8.8")

    def test_ip_lookup_requires_user_consent_in_menu(self):
        service = Mock(spec=IPIntelligence)
        input_mock = Mock(side_effect=["5", "8.8.8.8", "n", "0"])
        with patch("builtins.print"):
            self.assertEqual(
                interactive_menu(input_fn=input_mock, ip_intelligence=service),
                0,
            )
        service.lookup.assert_not_called()
        service.lookup_my_public_ip.assert_not_called()

    def test_consented_ip_lookup_uses_selected_public_address(self):
        service = Mock(spec=IPIntelligence)
        service.lookup.return_value = {"ip": "8.8.8.8"}
        service.format_report.return_value = "IP report"
        input_mock = Mock(side_effect=["5", "8.8.8.8", "s", "n", "", "0"])
        with patch("builtins.print") as print_mock:
            self.assertEqual(
                interactive_menu(input_fn=input_mock, ip_intelligence=service),
                0,
            )
        service.lookup.assert_called_once_with("8.8.8.8")
        self.assertTrue(
            any(
                call.args and "IP report" in call.args[0]
                for call in print_mock.call_args_list
            )
        )

    def test_ip_report_uses_a_table_without_exact_coordinates(self):
        ip_data = {
            "ip": "8.8.8.8",
            "city": "Mountain View",
            "loc": "37.4056,-122.0775",
        }
        rendered = TerminalRenderer().render_ip_report(ip_data)
        export_data = IPIntelligence.report_data(ip_data)
        self.assertIn("DATO", rendered)
        self.assertIn("VALORE", rendered)
        self.assertIn("COPERTURA METADATI", rendered)
        self.assertNotIn("37.4056", rendered)
        self.assertNotIn("loc", export_data)

    def test_ip_report_includes_passive_asn_carrier_and_privacy_metadata(self):
        ip_data = {
            "ip": "8.8.8.8",
            "org": "AS15169 Google LLC",
            "asn": {
                "asn": "AS15169",
                "name": "Google LLC",
                "domain": "google.com",
            },
            "company": {"name": "Google LLC", "domain": "google.com"},
            "mobile": {"name": "Example Mobile", "mcc": "310", "mnc": "260"},
            "privacy": {
                "vpn": False,
                "proxy": True,
                "tor": False,
                "hosting": True,
            },
            "loc": "37.4056,-122.0775",
        }

        report_data = IPIntelligence.report_data(ip_data)
        rendered = IPIntelligence.format_report(ip_data)

        self.assertEqual(report_data["asn"], "AS15169")
        self.assertEqual(report_data["organization"], "Google LLC")
        self.assertEqual(report_data["provider_domain"], "google.com")
        self.assertEqual(report_data["carrier"], "Example Mobile")
        self.assertEqual(report_data["mcc"], "310")
        self.assertEqual(report_data["mnc"], "260")
        self.assertTrue(report_data["mobile"])
        self.assertNotIn("loc", report_data)
        self.assertIn("VPN: no", rendered)
        self.assertIn("proxy: sì", rendered)
        self.assertIn("Tor: no", rendered)
        self.assertIn("hosting: sì", rendered)
        self.assertNotIn("37.4056", rendered)

    def test_terminal_renderer_strips_control_sequences_from_provider_data(self):
        rendered = TerminalRenderer().render_ip_report({
            "ip": "8.8.8.8",
            "org": "\x1b[2JFake Org\nInjected line",
        })
        self.assertNotIn("\x1b[2J", rendered)
        self.assertIn("Fake Org Injected line", rendered)

    def test_own_public_ip_lookup_requires_consent(self):
        service = Mock(spec=IPIntelligence)
        input_mock = Mock(side_effect=["6", "1", "n", "0"])
        with patch("builtins.print"):
            self.assertEqual(
                interactive_menu(input_fn=input_mock, ip_intelligence=service),
                0,
            )
        service.lookup_my_public_ip.assert_not_called()

    def test_consented_own_ip_lookup_uses_ipinfo(self):
        service = Mock(spec=IPIntelligence)
        service.lookup_my_public_ip.return_value = {"ip": "8.8.8.8"}
        service.format_report.return_value = "IP report"
        input_mock = Mock(side_effect=["6", "1", "s", "n", "", "0"])
        with patch("builtins.print"):
            self.assertEqual(
                interactive_menu(input_fn=input_mock, ip_intelligence=service),
                0,
            )
        service.lookup_my_public_ip.assert_called_once_with()

    def test_choice_six_can_lookup_another_ip(self):
        service = Mock(spec=IPIntelligence)
        service.lookup.return_value = {"ip": "8.8.8.8"}
        service.format_report.return_value = "IP report"
        input_mock = Mock(side_effect=["6", "2", "8.8.8.8", "s", "n", "", "0"])
        with patch("builtins.print"):
            self.assertEqual(
                interactive_menu(input_fn=input_mock, ip_intelligence=service),
                0,
            )
        service.lookup.assert_called_once_with("8.8.8.8")
        service.lookup_my_public_ip.assert_not_called()

    def test_domain_validation_supports_idna_and_rejects_urls(self):
        self.assertEqual(
            DomainIntelligence.normalize_domain("BÜCHER.DE."),
            "xn--bcher-kva.de",
        )
        with self.assertRaises(ValueError):
            DomainIntelligence.normalize_domain("https://example.com/path")
        with self.assertRaises(ValueError):
            DomainIntelligence.normalize_domain("192.0.2.1")

    @patch("src.sentinella.domain_intelligence.socket.getaddrinfo")
    def test_domain_lookup_returns_deduplicated_a_and_aaaa_records(self, getaddrinfo):
        getaddrinfo.return_value = [
            (socket.AF_INET, 1, 6, "", ("203.0.113.8", 0)),
            (socket.AF_INET, 1, 6, "", ("203.0.113.8", 0)),
            (socket.AF_INET6, 1, 6, "", ("2001:db8::8", 0, 0, 0)),
        ]
        result = DomainIntelligence().lookup("Example.COM")
        self.assertEqual(result["status"], "resolved")
        self.assertEqual(
            result["addresses"],
            [
                {"address": "203.0.113.8", "version": 4},
                {"address": "2001:db8::8", "version": 6},
            ],
        )
        getaddrinfo.assert_called_once()

    @patch(
        "src.sentinella.domain_intelligence.socket.getaddrinfo",
        side_effect=socket.gaierror("DNS unavailable"),
    )
    def test_domain_lookup_surfaces_dns_resolution_failure(self, _getaddrinfo):
        result = DomainIntelligence().lookup("example.com")
        self.assertEqual(result["status"], "unresolved")
        self.assertEqual(result["error"], "DNS unavailable")

    def test_domain_report_contains_dns_table_and_address_graph(self):
        result = {
            "domain": "example.com",
            "status": "resolved",
            "addresses": [{"address": "93.184.216.34", "version": 4}],
            "error": "",
        }
        rendered = DomainIntelligence.format_report(result)
        self.assertIn("RISULTATO", rendered)
        self.assertIn("GRAFICO RECORD DNS", rendered)
        self.assertIn("93.184.216.34", rendered)

    def test_domain_lookup_requires_consent(self):
        service = Mock(spec=DomainIntelligence)
        input_mock = Mock(side_effect=["7", "example.com", "n", "0"])
        with patch("builtins.print"):
            self.assertEqual(
                interactive_menu(input_fn=input_mock, domain_intelligence=service),
                0,
            )
        service.lookup.assert_not_called()

    def test_domain_lookup_can_save_optional_report(self):
        service = Mock(spec=DomainIntelligence)
        service.lookup.return_value = {
            "domain": "example.com",
            "status": "resolved",
            "addresses": [{"address": "93.184.216.34", "version": 4}],
            "error": "",
        }
        service.format_report.return_value = "Domain report"
        writer = Mock(spec=ReportWriter)
        writer.save.return_value = Path("reports/domain-example.com.json")
        input_mock = Mock(side_effect=["7", "example.com", "s", "s", "", "0"])
        with patch("builtins.print"):
            self.assertEqual(
                interactive_menu(
                    input_fn=input_mock,
                    domain_intelligence=service,
                    report_writer=writer,
                ),
                0,
            )
        service.lookup.assert_called_once_with("example.com")
        writer.save.assert_called_once_with("domain", "example.com", service.lookup.return_value)

    def test_report_writer_saves_json_without_overwriting(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = ReportWriter(Path(directory))
            first = writer.save("domain", "../example.com", {"domain": "example.com"})
            second = writer.save("domain", "../example.com", {"domain": "example.com"})
            self.assertNotEqual(first, second)
            saved = json.loads(first.read_text(encoding="utf-8"))
        self.assertEqual(saved["report_type"], "domain")
        self.assertEqual(saved["data"]["domain"], "example.com")
        self.assertNotIn("/", first.name)

    def test_cli_opens_menu_when_terminal_is_interactive(self):
        with patch("src.sentinella.cli.sys.stdin") as stdin:
            with patch("src.sentinella.cli.sys.stdout") as stdout:
                stdin.isatty.return_value = True
                stdout.isatty.return_value = True
                with patch("src.sentinella.cli.interactive_menu", return_value=0) as menu:
                    self.assertEqual(main([]), 0)
        menu.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()

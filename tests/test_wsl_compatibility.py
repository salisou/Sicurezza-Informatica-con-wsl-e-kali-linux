import os
import unittest
from unittest.mock import patch

from src.sentinella import CommandRunner
from src.sentinella.sentinella import Sentinella
from src.sentinella.wsl_inspector import WSLInspector


class WSLCompatibilityTests(unittest.TestCase):
    def test_detects_wsl_from_environment(self):
        with patch.dict(os.environ, {"WSL_DISTRO_NAME": "kali-linux"}, clear=True):
            self.assertTrue(WSLInspector.is_wsl())

    def test_detects_wsl_from_kernel_version(self):
        with patch.dict(os.environ, {}, clear=True):
            with patch("src.sentinella.wsl_inspector.Path.read_text", return_value="Linux version 6.6.0-microsoft-standard-WSL2"):
                self.assertTrue(WSLInspector.is_wsl())

    def test_does_not_detect_wsl_when_no_indicator_exists(self):
        with patch.dict(os.environ, {}, clear=True):
            with patch("src.sentinella.wsl_inspector.Path.read_text", return_value="Linux version 6.8.0-generic"):
                self.assertFalse(WSLInspector.is_wsl())

    def test_sentinella_selects_wsl_inspector(self):
        with patch.object(WSLInspector, "is_wsl", return_value=True):
            scanner = Sentinella(system="Linux", release="WSL2", commands=CommandRunner())
        self.assertIsInstance(scanner.inspector, WSLInspector)

    def test_wsl_firewall_result_does_not_claim_host_status(self):
        finding = WSLInspector(CommandRunner()).check_firewall()
        self.assertEqual(finding.status, "info")
        self.assertIn("host Windows", finding.summary)

    def test_wsl_disk_and_secure_boot_are_unknown(self):
        inspector = WSLInspector(CommandRunner())
        self.assertEqual(inspector.check_disk_encryption().status, "unknown")
        self.assertEqual(inspector.check_secure_boot().status, "unknown")

    def test_wsl_wifi_is_not_mistaken_for_physical_wifi(self):
        finding = WSLInspector(CommandRunner()).check_wifi()
        self.assertEqual(finding.status, "unknown")
        self.assertIn("Wi-Fi fisica", finding.summary)


if __name__ == "__main__":
    unittest.main()

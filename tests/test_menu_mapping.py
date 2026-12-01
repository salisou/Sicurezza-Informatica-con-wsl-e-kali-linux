import unittest
from unittest.mock import Mock, patch

from src.sentinella import Finding, Sentinella
from src.sentinella.cli import interactive_menu


class MenuMappingTests(unittest.TestCase):
    def test_each_local_menu_option_maps_to_the_expected_check(self):
        mapping = {
            "2": "firewall",
            "3": "antivirus",
            "4": "listening_ports",
            "8": "wifi_security",
            "9": "disk_encryption",
            "10": "automatic_updates",
            "11": "dns_configuration",
            "12": "secure_boot",
            "13": "remote_access",
        }
        for option, expected_check in mapping.items():
            with self.subTest(option=option):
                scanner = Mock(spec=Sentinella)
                scanner.system = "Linux"
                scanner.release = "test"
                scanner.run_check.return_value = Finding(expected_check, "info", "Test")
                input_fn = Mock(side_effect=[option, "", "0"])
                with patch("builtins.print"):
                    self.assertEqual(interactive_menu(scanner=scanner, input_fn=input_fn), 0)
                scanner.run_check.assert_called_once_with(expected_check)
                scanner.run_audit.assert_not_called()

    def test_exit_option_does_not_run_any_check(self):
        scanner = Mock(spec=Sentinella)
        scanner.system = "Linux"
        scanner.release = "test"
        with patch("builtins.print"):
            self.assertEqual(interactive_menu(scanner=scanner, input_fn=Mock(return_value="0")), 0)
        scanner.run_check.assert_not_called()
        scanner.run_audit.assert_not_called()


if __name__ == "__main__":
    unittest.main()

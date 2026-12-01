import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from src.sentinella import CommandRunner


class CommandRunnerSafetyTests(unittest.TestCase):
    @patch("src.sentinella.command_runner.subprocess.run")
    def test_returns_trimmed_stdout_when_command_succeeds(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout="  result\n")
        self.assertEqual(CommandRunner.run(["safe-command"]), "result")
        self.assertFalse(run.call_args.kwargs["shell"])
        self.assertIs(run.call_args.kwargs["stdin"], subprocess.DEVNULL)

    @patch("src.sentinella.command_runner.subprocess.run")
    def test_returns_none_for_nonzero_exit_code(self, run):
        run.return_value = SimpleNamespace(returncode=1, stdout="partial output")
        self.assertIsNone(CommandRunner.run(["safe-command"]))

    @patch("src.sentinella.command_runner.subprocess.run", side_effect=subprocess.TimeoutExpired("safe-command", 1))
    def test_returns_none_when_command_times_out(self, _run):
        self.assertIsNone(CommandRunner.run(["safe-command"], timeout=1))

    @patch("src.sentinella.command_runner.subprocess.run", side_effect=OSError("not found"))
    def test_returns_none_when_executable_cannot_start(self, _run):
        self.assertIsNone(CommandRunner.run(["missing-command"]))

    @patch("src.sentinella.command_runner.shutil.which", side_effect=[None, "/usr/bin/pwsh"])
    @patch("src.sentinella.command_runner.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="ok"))
    def test_powershell_uses_noninteractive_no_profile_arguments(self, run, _which):
        self.assertEqual(CommandRunner.powershell("Get-Date"), "ok")
        args = run.call_args.args[0]
        self.assertEqual(args[0], "/usr/bin/pwsh")
        self.assertIn("-NoProfile", args)
        self.assertIn("-NonInteractive", args)
        self.assertEqual(args[-2:], ["-Command", "Get-Date"])
        self.assertFalse(run.call_args.kwargs["shell"])


if __name__ == "__main__":
    unittest.main()

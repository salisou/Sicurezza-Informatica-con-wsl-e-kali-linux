import shutil
import subprocess


class CommandRunner:
    """Runs fixed, read-only system commands without a shell."""

    @staticmethod
    def run(args: list[str], timeout: int = 8) -> str | None:
        try:
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                shell=False,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        return result.stdout.strip()

    @classmethod
    def powershell(cls, command: str) -> str | None:
        executable = shutil.which("powershell.exe") or shutil.which("pwsh")
        if not executable:
            return None
        return cls.run(
            [executable, "-NoProfile", "-NonInteractive", "-Command", command]
        )

import subprocess
from typing import Any, Dict
from .base import Plugin, DeclarationResult


class ShellCheckPlugin(Plugin):
    """
    type: shell_check
    Required keys: command (absolute path to a script/binary, no shell
                    interpolation of untrusted strings), expect_exit_code (default 0)
    Never accepts free-form shell text from the manifest -- only a path to
    execute -- so a compromised/malformed manifest can at worst point at an
    unexpected (but locally pre-approved) binary, not inject shell syntax.
    No apply(): remediation for arbitrary checks is intentionally not supported.
    """

    type_name = "shell_check"

    def check(self, decl: Dict[str, Any]) -> DeclarationResult:
        command = decl.get("command")
        expect_exit_code = decl.get("expect_exit_code", 0)

        if not command:
            return self._result(decl, "error", "missing 'command'")

        try:
            proc = subprocess.run([command], capture_output=True, text=True, timeout=30, shell=False)
        except (FileNotFoundError, PermissionError) as e:
            return self._result(decl, "error", f"could not execute {command}: {e}")
        except subprocess.TimeoutExpired:
            return self._result(decl, "error", f"{command} timed out")

        if proc.returncode == expect_exit_code:
            return self._result(decl, "compliant", proc.stdout.strip()[-300:] or "ok")
        return self._result(
            decl, "drifted",
            f"exit code {proc.returncode}, expected {expect_exit_code}: {proc.stderr.strip()[-300:]}",
        )

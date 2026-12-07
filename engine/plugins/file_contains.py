import re
import os
from typing import Any, Dict
from .base import Plugin, DeclarationResult


class FileContainsPlugin(Plugin):
    """
    type: file_contains
    Required keys: path, pattern
    Optional: negate (bool, default False) -> if True, compliant means the
              pattern must NOT be found (useful for "must not contain" rules).
    Read-only check by design; no apply() -- editing config files
    automatically is high-risk and left to a dedicated plugin if ever needed.
    """

    type_name = "file_contains"

    def check(self, decl: Dict[str, Any]) -> DeclarationResult:
        path = decl.get("path")
        pattern = decl.get("pattern")
        negate = bool(decl.get("negate", False))

        if not path or not pattern:
            return self._result(decl, "error", "missing 'path' or 'pattern'")

        if not os.path.isfile(path):
            return self._result(decl, "error", f"file not found: {path}")

        try:
            with open(path, "r", errors="replace") as f:
                content = f.read()
        except OSError as e:
            return self._result(decl, "error", f"could not read {path}: {e}")

        found = re.search(pattern, content, re.MULTILINE) is not None
        compliant = (not found) if negate else found

        if compliant:
            return self._result(decl, "compliant", f"pattern {'absent' if negate else 'present'} as expected")
        return self._result(
            decl, "drifted",
            f"pattern '{pattern}' {'found but should be absent' if negate else 'not found'} in {path}",
        )

    def apply(self, decl: Dict[str, Any]) -> Dict[str, Any]:
        return {"success": False, "error": "file_contains has no auto-remediation by design"}

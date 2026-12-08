import os
import re
from typing import Any, Dict, Optional
from .base import Plugin, DeclarationResult


class PwqualityMinlenPlugin(Plugin):
    """
    type: pwquality_minlen
    Required keys: minlen (int) -- minimum password length to require.

    Reads the effective minlen from /etc/security/pwquality.conf, falling
    back to pam_unix's minlen= option in /etc/pam.d/common-password.
    remediate: true writes/updates `minlen = <N>` in pwquality.conf.

    This only ever affects a FUTURE password change made through
    PAM/pwquality -- it cannot retroactively invalidate an already-set
    short password. It also does not install libpam-pwquality or edit
    the PAM stack itself: if pwquality.conf's minlen is set but
    pam_pwquality.so isn't referenced in common-password, the setting has
    no effect, and check() reports that as an error rather than silently
    treating the value as meaningful.
    """

    type_name = "pwquality_minlen"
    CONF_PATH = "/etc/security/pwquality.conf"
    PAM_PATH = "/etc/pam.d/common-password"

    def _configured_minlen(self) -> Optional[int]:
        if os.path.isfile(self.CONF_PATH):
            with open(self.CONF_PATH) as f:
                for line in f:
                    m = re.match(r"\s*minlen\s*=\s*(\d+)", line)
                    if m:
                        return int(m.group(1))
        if os.path.isfile(self.PAM_PATH):
            with open(self.PAM_PATH) as f:
                m = re.search(r"minlen=(\d+)", f.read())
                if m:
                    return int(m.group(1))
        return None

    def _pwquality_enforced(self) -> bool:
        if not os.path.isfile(self.PAM_PATH):
            return False
        with open(self.PAM_PATH) as f:
            return "pam_pwquality.so" in f.read()

    def check(self, decl: Dict[str, Any]) -> DeclarationResult:
        required = decl.get("minlen")
        if not isinstance(required, int):
            return self._result(decl, "error", "missing/invalid 'minlen' (must be an integer)")

        current = self._configured_minlen()
        if current is None:
            return self._result(
                decl, "drifted",
                f"no minlen setting found in {self.CONF_PATH} or {self.PAM_PATH}",
            )

        if not self._pwquality_enforced():
            return self._result(
                decl, "error",
                f"minlen={current} is configured but pam_pwquality.so is not referenced "
                f"in {self.PAM_PATH} -- the setting has no effect until pwquality is wired into PAM",
            )

        if current >= required:
            return self._result(decl, "compliant", f"minlen={current} meets required {required}")
        return self._result(decl, "drifted", f"minlen={current}, required >= {required}")

    def apply(self, decl: Dict[str, Any]) -> Dict[str, Any]:
        required = decl.get("minlen")
        if not isinstance(required, int):
            return {"success": False, "error": "missing/invalid 'minlen'"}

        try:
            lines = []
            found = False
            if os.path.isfile(self.CONF_PATH):
                with open(self.CONF_PATH) as f:
                    for line in f:
                        if re.match(r"\s*#?\s*minlen\s*=", line):
                            lines.append(f"minlen = {required}\n")
                            found = True
                        else:
                            lines.append(line)
            if not found:
                lines.append(f"minlen = {required}\n")

            tmp_path = self.CONF_PATH + ".declare-tmp"
            with open(tmp_path, "w") as f:
                f.writelines(lines)
            os.replace(tmp_path, self.CONF_PATH)
        except OSError as e:
            return {"success": False, "error": str(e)}

        return {"success": True, "error": None}

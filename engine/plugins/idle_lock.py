import os
import re
import subprocess
from typing import Any, Dict, Optional, Tuple
from .base import Plugin, DeclarationResult


class IdleLockPlugin(Plugin):
    """
    type: idle_lock
    Optional key: idle_seconds (default 900) -- maximum allowed idle time,
    in seconds, before the screen must lock.

    Checks/enforces the SYSTEM-WIDE GNOME dconf default under
    /etc/dconf/db/local.d/ -- not a live user session's current setting.
    remediate: true writes both a dconf DEFAULT and a dconf LOCK for
    idle-delay and lock-enabled: a default alone can be overridden by any
    user's own settings, and "require" means locked, not just defaulted.
    Needs the dconf-cli package (`dconf update`) to take effect -- not
    installed by this plugin, since most server endpoints in a fleet
    won't have (or need) a GNOME session at all.
    """

    type_name = "idle_lock"
    DB_DIR = "/etc/dconf/db/local.d"
    LOCKS_DIR = "/etc/dconf/db/local.d/locks"
    PROFILE_FILE = "00-declare-idle-lock"

    def _dconf_values(self) -> Tuple[Optional[int], Optional[bool]]:
        idle_delay = None
        lock_enabled = None
        if os.path.isdir(self.DB_DIR):
            try:
                session = subprocess.run(
                    ["grep", "-h", "-A2", "-r", r"^\[org/gnome/desktop/session\]", self.DB_DIR],
                    capture_output=True, text=True, timeout=10,
                )
                m = re.search(r"idle-delay=uint32 (\d+)", session.stdout)
                if m:
                    idle_delay = int(m.group(1))
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
            try:
                screensaver = subprocess.run(
                    ["grep", "-h", "-A2", "-r", r"^\[org/gnome/desktop/screensaver\]", self.DB_DIR],
                    capture_output=True, text=True, timeout=10,
                )
                m = re.search(r"lock-enabled=(true|false)", screensaver.stdout)
                if m:
                    lock_enabled = m.group(1) == "true"
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        return idle_delay, lock_enabled

    def check(self, decl: Dict[str, Any]) -> DeclarationResult:
        required = decl.get("idle_seconds", 900)
        idle_delay, lock_enabled = self._dconf_values()

        if idle_delay is None or lock_enabled is None:
            return self._result(
                decl, "drifted",
                f"idle-delay/lock-enabled not set in {self.DB_DIR}",
            )

        if lock_enabled and 0 < idle_delay <= required:
            return self._result(decl, "compliant", f"idle lock at {idle_delay}s (<= {required}s required)")
        return self._result(
            decl, "drifted",
            f"lock-enabled={lock_enabled}, idle-delay={idle_delay}s, required <= {required}s",
        )

    def apply(self, decl: Dict[str, Any]) -> Dict[str, Any]:
        required = decl.get("idle_seconds", 900)
        try:
            os.makedirs(self.DB_DIR, exist_ok=True)
            os.makedirs(self.LOCKS_DIR, exist_ok=True)

            with open(os.path.join(self.DB_DIR, self.PROFILE_FILE), "w") as f:
                f.write(
                    "[org/gnome/desktop/session]\n"
                    f"idle-delay=uint32 {required}\n\n"
                    "[org/gnome/desktop/screensaver]\n"
                    "lock-enabled=true\n"
                )

            with open(os.path.join(self.LOCKS_DIR, self.PROFILE_FILE), "w") as f:
                f.write(
                    "/org/gnome/desktop/session/idle-delay\n"
                    "/org/gnome/desktop/screensaver/lock-enabled\n"
                )

            proc = subprocess.run(["dconf", "update"], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"success": False, "error": str(e)}
        if proc.returncode != 0:
            return {"success": False, "error": proc.stderr.strip()[-500:]}

        return {"success": True, "error": None}

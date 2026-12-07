import subprocess
from typing import Any, Dict
from .base import Plugin, DeclarationResult

VALID_STATES = {"active", "inactive"}


class ServiceStatePlugin(Plugin):
    """
    type: service_state
    Required keys: service, desired ("active" | "inactive")
    remediate: true -> will systemctl start/stop (and enable/disable) the unit.
    """

    type_name = "service_state"

    def _active(self, service: str) -> bool:
        try:
            out = subprocess.run(
                ["systemctl", "is-active", service],
                capture_output=True, text=True, timeout=10,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            raise RuntimeError(f"systemctl unavailable: {e}")
        return out.stdout.strip() == "active"

    def check(self, decl: Dict[str, Any]) -> DeclarationResult:
        service = decl.get("service")
        desired = decl.get("desired", "active")

        if not service:
            return self._result(decl, "error", "missing 'service'")
        if desired not in VALID_STATES:
            return self._result(decl, "error", f"invalid 'desired': {desired}")

        try:
            active = self._active(service)
        except RuntimeError as e:
            return self._result(decl, "error", str(e))

        compliant = active if desired == "active" else not active
        if compliant:
            return self._result(decl, "compliant", f"{service} is {'active' if active else 'inactive'} as desired")
        return self._result(
            decl, "drifted",
            f"{service} is {'active' if active else 'inactive'}, desired '{desired}'",
        )

    def apply(self, decl: Dict[str, Any]) -> Dict[str, Any]:
        service = decl.get("service")
        desired = decl.get("desired", "active")
        verb = "start" if desired == "active" else "stop"
        try:
            proc = subprocess.run(["systemctl", verb, service], capture_output=True, text=True, timeout=60)
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            return {"success": False, "error": str(e)}
        if proc.returncode != 0:
            return {"success": False, "error": proc.stderr.strip()[-500:]}
        return {"success": True, "error": None}

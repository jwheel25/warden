import subprocess
from typing import Any, Dict
from .base import Plugin, DeclarationResult


class PackageInstalledPlugin(Plugin):
    """
    type: package_installed
    Required keys: package, desired ("present" | "absent")
    remediate: true -> will apt-get install/remove -y the package.
    """

    type_name = "package_installed"

    def _is_installed(self, package: str) -> bool:
        try:
            out = subprocess.run(
                ["dpkg-query", "-W", "-f=${Status}", package],
                capture_output=True, text=True, timeout=10,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            raise RuntimeError(f"dpkg-query unavailable: {e}")
        return out.returncode == 0 and "install ok installed" in out.stdout

    def check(self, decl: Dict[str, Any]) -> DeclarationResult:
        package = decl.get("package")
        desired = decl.get("desired", "present")

        if not package:
            return self._result(decl, "error", "missing 'package'")
        if desired not in ("present", "absent"):
            return self._result(decl, "error", f"invalid 'desired': {desired}")

        try:
            installed = self._is_installed(package)
        except RuntimeError as e:
            return self._result(decl, "error", str(e))

        compliant = installed if desired == "present" else not installed
        if compliant:
            return self._result(decl, "compliant", f"{package} is {'installed' if installed else 'absent'} as desired")
        return self._result(
            decl, "drifted",
            f"{package} is {'installed' if installed else 'absent'}, desired '{desired}'",
        )

    def apply(self, decl: Dict[str, Any]) -> Dict[str, Any]:
        package = decl.get("package")
        desired = decl.get("desired", "present")
        action = ["apt-get", "install", "-y", package] if desired == "present" else ["apt-get", "remove", "-y", package]
        try:
            proc = subprocess.run(action, capture_output=True, text=True, timeout=300)
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            return {"success": False, "error": str(e)}
        if proc.returncode != 0:
            return {"success": False, "error": proc.stderr.strip()[-500:]}
        return {"success": True, "error": None}

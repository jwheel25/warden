import os
import re
from typing import Any, Dict
from .base import Plugin, DeclarationResult


class AptPeriodicDownloadPlugin(Plugin):
    """
    type: apt_periodic_download
    No declaration-specific keys.

    Checks/enforces that APT's periodic config
    (/etc/apt/apt.conf.d/20auto-upgrades) refreshes the package list and
    downloads upgradeable packages automatically -- i.e. "automatically
    download updates". This is download-only: it never touches the
    separate, higher-risk "Unattended-Upgrade" directive that would
    actually auto-install those updates.
    """

    type_name = "apt_periodic_download"
    CONF_PATH = "/etc/apt/apt.conf.d/20auto-upgrades"
    REQUIRED = {
        "APT::Periodic::Update-Package-Lists": "1",
        "APT::Periodic::Download-Upgradeable-Packages": "1",
    }

    def _current_values(self) -> Dict[str, str]:
        values: Dict[str, str] = {}
        if os.path.isfile(self.CONF_PATH):
            with open(self.CONF_PATH) as f:
                for line in f:
                    stripped = line.strip()
                    for key in self.REQUIRED:
                        if stripped.startswith(key):
                            m = re.search(r'"(\d+)"', stripped)
                            if m:
                                values[key] = m.group(1)
        return values

    def check(self, decl: Dict[str, Any]) -> DeclarationResult:
        current = self._current_values()
        missing = [k for k, v in self.REQUIRED.items() if current.get(k) != v]
        if not missing:
            return self._result(decl, "compliant", f"{self.CONF_PATH} enables automatic update downloads")
        return self._result(decl, "drifted", f"{self.CONF_PATH} missing/incorrect: {', '.join(missing)}")

    def apply(self, decl: Dict[str, Any]) -> Dict[str, Any]:
        try:
            lines = []
            if os.path.isfile(self.CONF_PATH):
                with open(self.CONF_PATH) as f:
                    lines = f.readlines()

            remaining = dict(self.REQUIRED)
            new_lines = []
            for line in lines:
                matched_key = next((k for k in remaining if line.strip().startswith(k)), None)
                if matched_key:
                    new_lines.append(f'{matched_key} "{remaining.pop(matched_key)}";\n')
                else:
                    new_lines.append(line)
            for key, value in remaining.items():
                new_lines.append(f'{key} "{value}";\n')

            os.makedirs(os.path.dirname(self.CONF_PATH), exist_ok=True)
            tmp_path = self.CONF_PATH + ".declare-tmp"
            with open(tmp_path, "w") as f:
                f.writelines(new_lines)
            os.replace(tmp_path, self.CONF_PATH)
        except OSError as e:
            return {"success": False, "error": str(e)}

        return {"success": True, "error": None}

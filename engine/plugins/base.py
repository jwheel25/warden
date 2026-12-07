"""
Base plugin interface for declaration types.

Every plugin maps to a `type:` value in the manifest YAML. To add a new
declaration type, subclass Plugin, implement check() (and optionally apply()),
and register it in PLUGIN_REGISTRY at the bottom of engine.py's plugin loader.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class DeclarationResult:
    id: str
    status: str  # "compliant" | "drifted" | "error"
    detail: str = ""
    remediated: bool = False
    remediation_error: Optional[str] = None


class Plugin:
    """Base class for a declaration-type plugin."""

    type_name: str = "base"

    def check(self, decl: Dict[str, Any]) -> DeclarationResult:
        """Evaluate current state vs desired state. Must not mutate the system."""
        raise NotImplementedError

    def apply(self, decl: Dict[str, Any]) -> Dict[str, Any]:
        """
        Attempt remediation. Only ever called when:
          - decl.get("remediate") is truthy, AND
          - remediation is allowed locally (see engine.remediation_allowed()).
        Return {"success": bool, "error": Optional[str]}.
        """
        return {"success": False, "error": "remediation not implemented for this plugin"}

    def _result(self, decl: Dict[str, Any], status: str, detail: str = "") -> DeclarationResult:
        return DeclarationResult(id=decl["id"], status=status, detail=detail)

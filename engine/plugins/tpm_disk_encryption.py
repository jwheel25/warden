import re
import subprocess
from typing import Any, Dict, Optional
from .base import Plugin, DeclarationResult


class TpmDiskEncryptionPlugin(Plugin):
    """
    type: tpm_disk_encryption

    Verifies a LUKS-encrypted block device has a TPM2-backed unlock token
    enrolled (a systemd-cryptenroll tpm2 slot) -- i.e. the disk isn't just
    encrypted, it's unlockable via the TPM rather than requiring a manual
    passphrase at every boot.

    Required keys:
      device: an absolute block device path (e.g. "/dev/nvme0n1p3"), or the
              literal string "auto" to resolve the LUKS device backing the
              root filesystem automatically.

    Deliberately read-only: no apply(). Auto-enrolling a TPM2 token carries
    real risk of an unbootable machine if the PCR policy or firmware state
    is wrong, so this is not something to automate blindly. A manifest that
    sets remediate: true on this type is treated as a configuration error,
    not silently ignored, so misconfiguration is visible rather than quiet.
    """

    type_name = "tpm_disk_encryption"

    def _resolve_device(self, requested: str) -> Optional[str]:
        if requested != "auto":
            return requested

        try:
            out = subprocess.run(
                ["findmnt", "-no", "SOURCE", "/"],
                capture_output=True, text=True, timeout=10,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None
        if out.returncode != 0 or not out.stdout.strip():
            return None

        mapper_source = out.stdout.strip()  # e.g. /dev/mapper/vgubuntu-root or /dev/dm-0

        try:
            status = subprocess.run(
                ["cryptsetup", "status", mapper_source],
                capture_output=True, text=True, timeout=10,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None
        if status.returncode != 0:
            # Root isn't on a dm-crypt mapping at all -- nothing to resolve.
            return None

        for line in status.stdout.splitlines():
            line = line.strip()
            if line.startswith("device:"):
                return line.split(":", 1)[1].strip()
        return None

    def _is_luks(self, device: str) -> bool:
        try:
            out = subprocess.run(["cryptsetup", "isLuks", device], capture_output=True, timeout=10)
        except FileNotFoundError:
            raise RuntimeError("cryptsetup is not installed")
        except subprocess.TimeoutExpired:
            raise RuntimeError("cryptsetup isLuks timed out")
        return out.returncode == 0

    # Known token type names that indicate a TPM2-backed unlock path.
    # - "systemd-tpm2": plain `systemd-cryptenroll --tpm2-device=...`
    # - "ubuntu-fde": Ubuntu's native Full Disk Encryption feature's TPM-bound
    #   unlock token (Desktop installer FDE, Dell/OEM images, etc.)
    # Deliberately NOT included: "ubuntu-fde-recovery" -- that's the
    # passphrase-based recovery fallback Ubuntu FDE also enrolls alongside
    # the real TPM token, not itself a TPM binding. Its presence alone
    # shouldn't count as compliant.
    TPM_TOKEN_TYPES = {"systemd-tpm2", "ubuntu-fde"}

    def _enrolled_token_types(self, device: str) -> set:
        try:
            out = subprocess.run(
                ["cryptsetup", "luksDump", device],
                capture_output=True, text=True, timeout=15,
            )
        except FileNotFoundError:
            raise RuntimeError("cryptsetup is not installed")
        except subprocess.TimeoutExpired:
            raise RuntimeError("cryptsetup luksDump timed out")
        if out.returncode != 0:
            raise RuntimeError(f"luksDump failed (needs root): {out.stderr.strip()[-300:]}")

        types = set()
        in_tokens_section = False
        token_line = re.compile(r"^\s+\d+:\s+(\S+)\s*$")

        for line in out.stdout.splitlines():
            if line.rstrip() == "Tokens:":
                in_tokens_section = True
                continue
            if in_tokens_section:
                if line and not line[0].isspace():
                    # a new top-level section (e.g. "Digests:") ends the block
                    in_tokens_section = False
                    continue
                match = token_line.match(line)
                if match:
                    types.add(match.group(1))

        return types

    def _has_tpm2_token(self, device: str) -> bool:
        return bool(self._enrolled_token_types(device) & self.TPM_TOKEN_TYPES)

    def check(self, decl: Dict[str, Any]) -> DeclarationResult:
        if decl.get("remediate"):
            return self._result(
                decl, "error",
                "tpm_disk_encryption does not support remediate: true -- "
                "TPM enrollment must be done deliberately, not automated. "
                "Remove 'remediate' from this declaration.",
            )

        requested = decl.get("device")
        if not requested:
            return self._result(decl, "error", "missing 'device' (absolute path, or 'auto')")

        device = self._resolve_device(requested)
        if not device:
            return self._result(decl, "error", f"could not resolve a block device from '{requested}'")

        try:
            if not self._is_luks(device):
                return self._result(decl, "drifted", f"{device} is not a LUKS-encrypted volume")
            enrolled = self._enrolled_token_types(device)
        except RuntimeError as e:
            return self._result(decl, "error", str(e))

        matched = enrolled & self.TPM_TOKEN_TYPES
        if matched:
            return self._result(
                decl, "compliant",
                f"{device} is LUKS-encrypted with a TPM2-backed unlock token enrolled ({', '.join(sorted(matched))})",
            )
        if enrolled:
            return self._result(
                decl, "drifted",
                f"{device} is LUKS-encrypted but no enrolled token is TPM2-backed "
                f"(found: {', '.join(sorted(enrolled)) or 'none'})",
            )
        return self._result(decl, "drifted", f"{device} is LUKS-encrypted but has no TPM2 token enrolled")

    def apply(self, decl: Dict[str, Any]) -> Dict[str, Any]:
        return {"success": False, "error": "tpm_disk_encryption has no auto-remediation by design"}

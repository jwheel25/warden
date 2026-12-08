#!/usr/bin/env python3
"""
declare-runner engine.

Loads declaration manifests from a directory, evaluates each declaration
via a plugin, optionally remediates, persists local state, and reports
per-declaration + rollup status back to Canonical Landscape via annotation
files (which the landscape-client watches and syncs automatically).

Usage:
    engine.py --run                 # normal periodic run
    engine.py --run --apply         # allow remediation this run (still gated,
                                     # see remediation_allowed())
    engine.py --apply --id <decl>   # on-demand remediation of a single
                                     # declaration (e.g. triggered via
                                     # Landscape ExecuteScript)
    engine.py --dry-run             # evaluate + print, write nothing
    engine.py --run --allow-unsigned   # bypass provenance verification --
                                     # LOCAL TESTING ONLY, never in production
                                     # (see verify_signature() docstring)

Exit codes:
    0  ran successfully (regardless of drift found -- drift is data, not
       an engine failure)
    1  could not load/validate manifests at all
    2  one or more declarations raised an evaluation error (distinct from
       "drifted" -- this means the *check itself* was broken, e.g. missing
       binary, unreadable file)
"""

from __future__ import annotations
import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from plugins import PLUGIN_REGISTRY  # noqa: E402
from notify import notify_newly_noncompliant  # noqa: E402

# ---------------------------------------------------------------------------
# Configuration (overridable via /etc/declare/config.yaml if present)
# ---------------------------------------------------------------------------

DEFAULT_CONFIG = {
    "manifests_dir": "/etc/declare/manifests.d",
    "quarantine_dir": "/etc/declare/manifests.d/.rejected",
    "state_path": "/var/lib/declare/state.json",
    "annotations_dir": "/var/lib/landscape/client/annotations.d",
    "manifest_pubkey_path": "/etc/declare/manifest_pub.pem",
    "remediate_allowed_marker": "/etc/declare/remediate-allowed",
    "state_history_limit": 20,
    "notify_enabled": True,
}
CONFIG_PATH = "/etc/declare/config.yaml"

log = logging.getLogger("declare-runner")


def load_config() -> Dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH) as f:
                user_cfg = yaml.safe_load(f) or {}
            cfg.update(user_cfg)
        except (OSError, yaml.YAMLError) as e:
            log.warning("could not load %s, using defaults: %s", CONFIG_PATH, e)
    return cfg


# ---------------------------------------------------------------------------
# Manifest loading + provenance verification
# ---------------------------------------------------------------------------
#
# Trust model: manifests are signed with an Ed25519 KEYPAIR, not a shared
# secret. The PRIVATE key never touches any endpoint -- it lives only
# wherever manifests are authored/published for Landscape to push (see
# admin/sign_manifest.py, run off-box). Endpoints only ever hold the PUBLIC
# key, which can verify a signature but cannot produce one. This means no
# process on the endpoint -- including root -- can forge a manifest that
# will pass verification, without also having compromised the private key
# itself, which was never deployed here. Compare this to the old symmetric
# HMAC scheme, where the same secret lived on the endpoint and could sign
# as well as verify, i.e. anything with local root and access to that file
# could forge acceptable content -- exactly what this replaces.
#
# Concretely: only content that was signed off-box and delivered here can
# ever be trusted, and "delivered here" should mean "written by a script
# Landscape told this client to run" (a Script Profile/attachment) and
# nothing else. A manifest.yaml that shows up without a valid matching
# .sig -- however it got here -- is verification-rejected AND deleted
# (quarantined with a timestamp), not just skipped, so a bad or spoofed
# drop can never linger silently and get mistaken for live config.


def verify_signature(manifest_path: str, pubkey_path: str) -> bool:
    """
    Ed25519 signature check via the `openssl pkeyutl` CLI (no extra Python
    dependency beyond what's already on every Ubuntu box). Expects a
    sibling `<manifest>.sig` file containing the raw signature bytes
    produced by admin/sign_manifest.py against the matching private key.
    """
    sig_path = manifest_path + ".sig"
    if not os.path.isfile(pubkey_path):
        log.error("no public key at %s -- refusing to trust any manifest", pubkey_path)
        return False
    if not os.path.isfile(sig_path):
        log.error("missing signature file %s", sig_path)
        return False

    try:
        proc = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify",
                "-pubin", "-inkey", pubkey_path,
                "-rawin", "-in", manifest_path,
                "-sigfile", sig_path,
            ],
            capture_output=True, text=True, timeout=15,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        log.error("could not run openssl to verify signature: %s", e)
        return False

    return proc.returncode == 0


def quarantine_file(path: Path, quarantine_dir: str) -> None:
    """
    'Trash' a manifest that failed verification: move it (and its .sig, if
    present) out of the active manifests_dir entirely, timestamped, rather
    than leaving it in place merely un-loaded. A directory listing of
    manifests_dir should only ever show content that's currently trusted
    and in effect.
    """
    try:
        os.makedirs(quarantine_dir, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        for candidate in (path, Path(str(path) + ".sig")):
            if candidate.is_file():
                dest = Path(quarantine_dir) / f"{candidate.name}.{stamp}.rejected"
                os.replace(candidate, dest)
                log.warning("quarantined %s -> %s", candidate, dest)
    except OSError as e:
        log.error("could not quarantine %s: %s (left in place -- treat as untrusted regardless)", path, e)


def load_manifests(
    manifests_dir: str,
    pubkey_path: str,
    quarantine_dir: str,
    require_signature: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Merge all *.yaml files in manifests_dir into one declaration list.
    Returns None if nothing valid could be loaded. Highest `version` found
    across files is reported as the effective manifest_version.

    Any file that fails signature verification is quarantined (moved out
    of manifests_dir, not just skipped) so that only currently-trusted
    content is ever visible in that directory.
    """
    manifests_path = Path(manifests_dir)
    if not manifests_path.is_dir():
        log.error("manifests dir does not exist: %s", manifests_dir)
        return None

    all_declarations: List[Dict[str, Any]] = []
    seen_ids = set()
    max_version = 0
    any_loaded = False

    for yaml_file in sorted(manifests_path.glob("*.yaml")):
        if require_signature and not verify_signature(str(yaml_file), pubkey_path):
            log.error(
                "signature verification FAILED for %s -- this did not "
                "originate from a trusted publish and will be discarded",
                yaml_file,
            )
            quarantine_file(yaml_file, quarantine_dir)
            continue

        try:
            with open(yaml_file) as f:
                doc = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError) as e:
            log.error("could not parse %s: %s", yaml_file, e)
            continue

        version = doc.get("version", 0)
        declarations = doc.get("declarations", [])
        if not isinstance(declarations, list):
            log.error("%s: 'declarations' is not a list, skipping", yaml_file)
            continue

        for decl in declarations:
            decl_id = decl.get("id")
            if not decl_id:
                log.error("%s: declaration missing 'id', skipping entry", yaml_file)
                continue
            if decl_id in seen_ids:
                log.error("duplicate declaration id '%s' (from %s), skipping duplicate", decl_id, yaml_file)
                continue
            seen_ids.add(decl_id)
            all_declarations.append(decl)

        max_version = max(max_version, version)
        any_loaded = True

    if not any_loaded:
        return None

    return {"version": max_version, "declarations": all_declarations}


# ---------------------------------------------------------------------------
# Remediation gating
# ---------------------------------------------------------------------------

def remediation_allowed(cfg: Dict[str, Any]) -> bool:
    """
    Local safety valve: even if a declaration says remediate: true, nothing
    actually applies unless this marker file exists on the box. Intended to
    be managed out-of-band (e.g. dropped only onto machines carrying a
    'remediate-allowed' Landscape tag), so a manifest author alone can never
    grant themselves write access to machines they weren't scoped to.
    """
    return os.path.isfile(cfg["remediate_allowed_marker"])


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def evaluate_declaration(decl: Dict[str, Any], cfg: Dict[str, Any], do_apply: bool) -> Dict[str, Any]:
    decl_type = decl.get("type")
    plugin = PLUGIN_REGISTRY.get(decl_type)

    if plugin is None:
        return {
            "id": decl.get("id", "<unknown>"),
            "status": "error",
            "detail": f"unknown declaration type '{decl_type}'",
            "remediated": False,
        }

    result = plugin.check(decl)
    result_dict = asdict(result)

    if (
        result.status == "drifted"
        and decl.get("remediate")
        and do_apply
        and remediation_allowed(cfg)
    ):
        outcome = plugin.apply(decl)
        result_dict["remediated"] = bool(outcome.get("success"))
        result_dict["remediation_error"] = outcome.get("error")
        if outcome.get("success"):
            # re-check post-apply so reported status reflects reality, not intent
            recheck = plugin.check(decl)
            result_dict["status"] = recheck.status
            result_dict["detail"] = recheck.detail

    return result_dict


def evaluate_all(manifest: Dict[str, Any], cfg: Dict[str, Any], do_apply: bool) -> List[Dict[str, Any]]:
    return [evaluate_declaration(decl, cfg, do_apply) for decl in manifest["declarations"]]


# ---------------------------------------------------------------------------
# Local state persistence
# ---------------------------------------------------------------------------

def atomic_write(path: str, content: str) -> None:
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def load_previous_status(cfg: Dict[str, Any]) -> Dict[str, str]:
    """{declaration_id: status} from the most recent run, before this one
    overwrites it -- call this BEFORE persist_state()."""
    state_path = cfg["state_path"]
    if not os.path.isfile(state_path):
        return {}
    try:
        with open(state_path) as f:
            history = json.load(f).get("history", [])
    except (OSError, json.JSONDecodeError):
        return {}
    if not history:
        return {}
    return {r["id"]: r["status"] for r in history[-1].get("results", [])}


def persist_state(cfg: Dict[str, Any], manifest_version: int, results: List[Dict[str, Any]]) -> None:
    state_path = cfg["state_path"]
    history: List[Dict[str, Any]] = []
    if os.path.isfile(state_path):
        try:
            with open(state_path) as f:
                history = json.load(f).get("history", [])
        except (OSError, json.JSONDecodeError):
            history = []

    entry = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "manifest_version": manifest_version,
        "results": results,
    }
    history.append(entry)
    history = history[-cfg["state_history_limit"]:]

    atomic_write(state_path, json.dumps({"history": history}, indent=2))


# ---------------------------------------------------------------------------
# Landscape annotation reporting
# ---------------------------------------------------------------------------

def write_annotation(cfg: Dict[str, Any], key: str, value: str) -> None:
    annotations_dir = cfg["annotations_dir"]
    try:
        os.makedirs(annotations_dir, exist_ok=True)
        path = os.path.join(annotations_dir, key)
        atomic_write(path, value)
        # The Landscape client process runs as the 'landscape' user, not
        # root -- files written by this engine (running as root, via
        # systemd) need to be readable by it or they'll sit here silently
        # unpicked-up. Best-effort: don't fail the whole run over this,
        # e.g. in local testing environments where the 'landscape' user
        # doesn't exist at all.
        try:
            shutil.chown(path, user="landscape", group="landscape")
        except (LookupError, PermissionError, OSError) as e:
            log.debug("could not chown %s to landscape:landscape (ok in local testing): %s", path, e)
        try:
            os.chmod(path, 0o644)
        except OSError as e:
            log.debug("could not chmod %s: %s", path, e)
    except OSError as e:
        log.warning("could not write annotation '%s': %s (is %s writable by this user?)", key, e, annotations_dir)


def report_to_landscape(cfg: Dict[str, Any], manifest_version: int, results: List[Dict[str, Any]]) -> None:
    counts = {"compliant": 0, "drifted": 0, "error": 0}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
        write_annotation(cfg, f"declare.{r['id']}", r["status"])

    summary = {**counts, "version": manifest_version}
    write_annotation(cfg, "declare.summary", json.dumps(summary))
    write_annotation(cfg, "declare.manifest_version", str(manifest_version))
    write_annotation(cfg, "declare.last_run", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="Declarative state runner for Landscape-managed Ubuntu fleets")
    parser.add_argument("--run", action="store_true", help="evaluate all declarations and report")
    parser.add_argument("--apply", action="store_true", help="allow remediation for drifted declarations that have remediate: true")
    parser.add_argument("--id", dest="single_id", help="restrict to a single declaration id (used for on-demand remediation)")
    parser.add_argument("--dry-run", action="store_true", help="evaluate and print, write nothing to disk or Landscape")
    parser.add_argument(
        "--allow-unsigned", action="store_true",
        help=(
            "bypass Ed25519 provenance verification entirely. LOCAL TESTING ONLY. "
            "In this mode any manifest present is trusted regardless of origin -- "
            "the whole point of this project's trust model is that this flag is "
            "never set in the systemd unit that runs in production."
        ),
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    cfg = load_config()
    manifest = load_manifests(
        cfg["manifests_dir"], cfg["manifest_pubkey_path"], cfg["quarantine_dir"],
        require_signature=not args.allow_unsigned,
    )

    if manifest is None:
        log.error("no valid, verified manifest available -- writing failure annotation and exiting")
        if not args.dry_run:
            write_annotation(cfg, "declare.manifest_version", "INVALID")
            write_annotation(cfg, "declare.manifest_rejected_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        return 1

    if args.single_id:
        manifest["declarations"] = [d for d in manifest["declarations"] if d.get("id") == args.single_id]
        if not manifest["declarations"]:
            log.error("no declaration with id '%s' found in manifest", args.single_id)
            return 1

    results = evaluate_all(manifest, cfg, do_apply=args.apply)

    for r in results:
        line = f"[{r['status'].upper():9}] {r['id']}: {r['detail']}"
        if r.get("remediated"):
            line += " (remediated)"
        if r.get("remediation_error"):
            line += f" (remediation failed: {r['remediation_error']})"
        log.info(line)

    if args.dry_run:
        return 0

    previous_status = load_previous_status(cfg)
    persist_state(cfg, manifest["version"], results)
    report_to_landscape(cfg, manifest["version"], results)

    if cfg.get("notify_enabled", True):
        notify_newly_noncompliant(results, previous_status)

    error_count = sum(1 for r in results if r["status"] == "error")
    return 2 if error_count else 0


if __name__ == "__main__":
    sys.exit(main())

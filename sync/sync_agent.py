#!/usr/bin/env python3
"""
sync-agent: pulls the latest manifest + signature down from an internal
source and writes them into /etc/declare/manifests.d/, atomically, only if
the content actually changed. Intended to be invoked by Landscape as a
recurring Script Profile (e.g. every 15 min) targeted at the relevant tag.

This intentionally does NOT verify the signature itself -- verification
happens in engine.py at evaluation time, so a bad fetch here just means a
stale-until-next-successful-sync manifest, never a silently-trusted one.

Two source modes:
  --source-url BASE_URL   fetches BASE_URL/manifest.yaml and
                           BASE_URL/manifest.yaml.sig over HTTPS
  --source-file PATH       copies from a local path (e.g. a Script
                            attachment already dropped on disk by Landscape
                            for this run -- see architecture doc section 4.2)

Exits non-zero on fetch failure so a failed run is visible in Landscape's
Activities log when triggered via ExecuteScript.
"""

import argparse
import hashlib
import logging
import os
import shutil
import sys
import tempfile
import urllib.request

log = logging.getLogger("sync-agent")

MANIFEST_NAME = "manifest.yaml"
DEST_DIR = "/etc/declare/manifests.d"


def atomic_write_bytes(path: str, content: bytes) -> None:
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def fetch_url(url: str, timeout: int = 30) -> bytes:
    # NOTE: pin this to an internal, access-controlled HTTPS endpoint only.
    # Never point --source-url at an arbitrary internet host.
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.read()


def already_current(dest_path: str, new_content: bytes) -> bool:
    if not os.path.isfile(dest_path):
        return False
    with open(dest_path, "rb") as f:
        existing = f.read()
    return hashlib.sha256(existing).digest() == hashlib.sha256(new_content).digest()


def sync_from_url(base_url: str) -> int:
    manifest_url = base_url.rstrip("/") + "/" + MANIFEST_NAME
    sig_url = manifest_url + ".sig"

    try:
        manifest_bytes = fetch_url(manifest_url)
        sig_bytes = fetch_url(sig_url)
    except (urllib.error.URLError, TimeoutError) as e:
        log.error("fetch failed: %s", e)
        return 1

    return _write_if_changed(manifest_bytes, sig_bytes)


def sync_from_file(source_path: str) -> int:
    manifest_file = os.path.join(source_path, MANIFEST_NAME)
    sig_file = manifest_file + ".sig"

    if not os.path.isfile(manifest_file) or not os.path.isfile(sig_file):
        log.error("expected %s and %s to both exist", manifest_file, sig_file)
        return 1

    with open(manifest_file, "rb") as f:
        manifest_bytes = f.read()
    with open(sig_file, "rb") as f:
        sig_bytes = f.read()

    return _write_if_changed(manifest_bytes, sig_bytes)


def _write_if_changed(manifest_bytes: bytes, sig_bytes: bytes) -> int:
    dest_manifest = os.path.join(DEST_DIR, MANIFEST_NAME)

    if already_current(dest_manifest, manifest_bytes):
        log.info("manifest unchanged, nothing to do")
        return 0

    atomic_write_bytes(dest_manifest, manifest_bytes)
    atomic_write_bytes(dest_manifest + ".sig", sig_bytes)
    log.info("wrote new manifest to %s (%d bytes)", dest_manifest, len(manifest_bytes))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--source-url", help="internal HTTPS base URL serving manifest.yaml + manifest.yaml.sig")
    group.add_argument("--source-file", help="local directory containing manifest.yaml + manifest.yaml.sig (e.g. a script attachment path)")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    if args.source_url:
        return sync_from_url(args.source_url)
    return sync_from_file(args.source_file)


if __name__ == "__main__":
    sys.exit(main())

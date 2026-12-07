#!/usr/bin/env python3
"""
Run this on the admin/publishing side (NEVER on an endpoint) whenever a
manifest is edited, using manifest_priv.pem from generate_keys.sh.
Produces a <manifest>.sig file alongside it, ready to be handed to
Landscape as a Script attachment (or whatever your delivery path is).

Usage:
    sign_manifest.py path/to/manifest.yaml path/to/manifest_priv.pem

The private key never travels with the manifest or its signature -- it
stays on this machine (or wherever your publishing pipeline lives) only.
"""

import subprocess
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <manifest.yaml> <manifest_priv.pem>", file=sys.stderr)
        return 1

    manifest_path, priv_key_path = sys.argv[1], sys.argv[2]
    sig_path = manifest_path + ".sig"

    proc = subprocess.run(
        [
            "openssl", "pkeyutl", "-sign",
            "-inkey", priv_key_path,
            "-rawin", "-in", manifest_path,
            "-out", sig_path,
        ],
        capture_output=True, text=True,
    )

    if proc.returncode != 0:
        print(f"signing failed: {proc.stderr.strip()}", file=sys.stderr)
        return 1

    print(f"wrote {sig_path}")
    print("Deliver both files together to Landscape (e.g. as Script attachments) --")
    print("the manifest is meaningless to the engine without its matching .sig.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

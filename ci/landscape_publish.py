#!/usr/bin/env python3
"""
CI-side publisher: signs manifests.d/manifest.yaml with the Ed25519 private
key supplied via LANDSCAPE_SIGNING_KEY, then delivers it to Landscape by
refreshing the attachments on a pre-created Script and executing that
script against a target query (tag). Run from the GitHub Actions workflow
at .github/workflows/publish-manifest.yml, not by hand.

SECURITY NOTE: this moves the Ed25519 private signing key into CI (as the
LANDSCAPE_SIGNING_KEY secret). The README's original trust model assumed
the private key only ever lived on an admin's local workstation -- treat
the CI environment (secret scoping, required-reviewer gate, who has push
access to the branch that triggers this) as part of that same trust
boundary now.

One-time setup (run by hand, NOT by CI):
    python3 ci/landscape_publish.py --bootstrap
Creates the "declare: publish manifest" Script in Landscape from
landscape-scripts/publish-manifest.sh and prints its script_id. Set that
as the LANDSCAPE_SCRIPT_ID repo variable so every CI run after that
reuses the same script instead of creating a new one each push.

Required env vars (normal runs):
    LANDSCAPE_API_URI       e.g. https://landscape.example.org/api/
    LANDSCAPE_API_KEY
    LANDSCAPE_API_SECRET
    LANDSCAPE_SIGNING_KEY   PEM contents of manifest_priv.pem
    LANDSCAPE_SCRIPT_ID     integer id of the pre-created publish script
Optional:
    LANDSCAPE_TARGET_QUERY     default "tag:Declarative"
    LANDSCAPE_SCRIPT_USERNAME  default "root"

Required env vars (--bootstrap run):
    LANDSCAPE_API_URI, LANDSCAPE_API_KEY, LANDSCAPE_API_SECRET

Known limitation (undocumented upstream): Landscape's API has no atomic
"replace attachment" call, so refreshing means remove-then-create. The
docs don't say what happens on a same-name re-upload without a prior
remove. Verify this against a real Landscape server before trusting it
unattended -- see the readthedocs page for landscape_api.base.API.
"""

import argparse
import os
import subprocess
import sys
import tempfile

from landscape_api.base import API, HTTPError

MANIFEST_PATH = "manifests.d/manifest.yaml"
SIGNATURE_PATH = MANIFEST_PATH + ".sig"
PUBLISH_SCRIPT_PATH = "landscape-scripts/publish-manifest.sh"
SCRIPT_TITLE = "declare: publish manifest"


def sign_manifest(priv_key_pem: str) -> None:
    fd, key_path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(priv_key_pem)
        subprocess.run(
            [sys.executable, "admin/sign_manifest.py", MANIFEST_PATH, key_path],
            check=True,
        )
    finally:
        os.remove(key_path)


def api_client() -> API:
    return API(
        os.environ["LANDSCAPE_API_URI"],
        os.environ["LANDSCAPE_API_KEY"],
        os.environ["LANDSCAPE_API_SECRET"],
    )


def bootstrap(api: API) -> int:
    script = api.create_script(
        title=SCRIPT_TITLE,
        time_limit=120,
        code=PUBLISH_SCRIPT_PATH,
        username=os.environ.get("LANDSCAPE_SCRIPT_USERNAME", "root"),
    )
    script_id = script["id"]
    print(
        f"created script id={script_id} -- set LANDSCAPE_SCRIPT_ID={script_id} "
        "as a repo variable, then run this (without --bootstrap) from CI"
    )
    return 0


def refresh_attachments(api: API, script_id: int) -> None:
    for filename in (os.path.basename(MANIFEST_PATH), os.path.basename(SIGNATURE_PATH)):
        try:
            api.remove_script_attachment(script_id, filename)
        except HTTPError:
            pass  # fine if nothing was attached yet (e.g. first-ever publish)

    for path in (MANIFEST_PATH, SIGNATURE_PATH):
        with open(path, "rb") as f:
            api.create_script_attachment(script_id, f)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--bootstrap", action="store_true",
        help="one-time: create the Landscape script, print its id, exit (run by hand, not CI)",
    )
    args = parser.parse_args()

    api = api_client()

    if args.bootstrap:
        return bootstrap(api)

    script_id = int(os.environ["LANDSCAPE_SCRIPT_ID"])
    sign_manifest(os.environ["LANDSCAPE_SIGNING_KEY"])
    refresh_attachments(api, script_id)

    query = os.environ.get("LANDSCAPE_TARGET_QUERY", "tag:Declarative")
    username = os.environ.get("LANDSCAPE_SCRIPT_USERNAME", "root")
    api.execute_script(query=query, script_id=script_id, username=username)
    print(f"executed script id={script_id} against query='{query}'")
    return 0


if __name__ == "__main__":
    sys.exit(main())

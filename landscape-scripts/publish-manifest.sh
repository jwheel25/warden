#!/bin/bash
# Paste this as the body of a Landscape Script (e.g. named "declare: publish
# manifest"). Attach the signed manifest.yaml + manifest.yaml.sig from your
# admin/ signing workflow to this script before running it.
#
# Run it from the Scripts page (Actions -> Run script) targeted at the
# machine/tag you want to update. This is the ONLY sanctioned way a
# manifest should ever reach /etc/declare/manifests.d/ -- engine.py will
# quarantine and discard anything that shows up there without a valid
# signature regardless of how it arrived, so this script is a delivery
# convenience, not a trust boundary in itself; the signature is.
set -euo pipefail
python3 /opt/declare/sync_agent.py --source-file "$LANDSCAPE_ATTACHMENTS"

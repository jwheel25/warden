#!/bin/bash
# Paste this as the body of a Landscape Script (e.g. named "declare: enable
# timers"). Run it once per new machine, after install.sh has been applied
# (via package/repository profile) and manifest_pub.pem is in place.
#
# Safe to run more than once -- systemctl enable --now is idempotent.
#
# NOTE: declare-sync.timer is intentionally NOT enabled here. It polls a
# fixed on-disk path for a fresh manifest, which only stays populated if
# something keeps re-delivering it there on a schedule (e.g. a Landscape
# Script Profile). This account's instance doesn't have Script Profiles
# (see README), so manifest delivery today is the one-shot
# landscape-scripts/publish-manifest.sh run from the Scripts page -- an
# enabled declare-sync.timer would just fail every cycle with nothing to
# sync. Enable it yourself only once you have a recurring delivery
# mechanism actually feeding that path.
set -euo pipefail
systemctl daemon-reload
systemctl enable --now declare-runner.timer
echo "--- timers ---"
systemctl list-timers | grep declare || true
echo "--- first evaluation ---"
python3 /opt/declare/engine.py --run -v

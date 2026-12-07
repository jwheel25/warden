#!/bin/bash
# Paste this as the body of a Landscape Script (e.g. named "declare: enable
# timers"). Run it once per new machine, after install.sh has been applied
# (via package/repository profile) and manifest_pub.pem is in place.
#
# Safe to run more than once -- systemctl enable --now is idempotent.
set -euo pipefail
systemctl daemon-reload
systemctl enable --now declare-runner.timer
systemctl enable --now declare-sync.timer
echo "--- timers ---"
systemctl list-timers | grep declare || true
echo "--- first evaluation ---"
python3 /opt/declare/engine.py --run -v

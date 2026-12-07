#!/bin/bash
# Installs the declare-runner engine + sync agent onto an endpoint.
# Run as root. This is what you'd wrap into the .deb postinst, or run
# once by hand / via a one-time Landscape script for initial bootstrap.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> ensuring dependencies (engine.py needs PyYAML, not on stock Ubuntu)"
if ! python3 -c "import yaml" >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y python3-yaml
fi

echo "==> creating directories"
install -d -m 755 /opt/declare
install -d -m 755 /opt/declare/checks
install -d -m 700 /etc/declare
install -d -m 700 /etc/declare/manifests.d
install -d -m 700 /var/lib/declare
# NOTE: annotations.d lives at /var/lib/landscape/client/annotations.d for
# the deb client (NOT /etc/landscape/annotations.d -- that path doesn't
# exist and silently goes nowhere). landscape-client normally creates this
# itself; this line just ensures it's present even if the client hasn't
# started yet at install time.
install -d -m 755 /var/lib/landscape/client/annotations.d

echo "==> installing engine + plugins"
cp -r "$REPO_DIR/engine/"* /opt/declare/
cp "$REPO_DIR/sync/sync_agent.py" /opt/declare/sync_agent.py
cp "$REPO_DIR/checks/disk_headroom.sh" /opt/declare/checks/disk_headroom.sh
chmod +x /opt/declare/checks/disk_headroom.sh

echo "==> installing systemd units"
cp "$REPO_DIR/systemd/"*.service "$REPO_DIR/systemd/"*.timer /etc/systemd/system/
systemctl daemon-reload

echo "==> IMPORTANT manual steps before enabling:"
echo "  1. Place the Ed25519 PUBLIC key at /etc/declare/manifest_pub.pem"
echo "     (generated once, off-box, via admin/generate_keys.sh -- the"
echo "     PRIVATE key must never be copied here or anywhere near an endpoint)"
echo "  2. Set up manifest delivery via Landscape -- the proven approach is"
echo "     a Landscape Script using landscape-scripts/publish-manifest.sh"
echo "     as its body, with your signed manifest.yaml + .sig attached, run"
echo "     from the Scripts page (Actions -> Run script) targeted at this"
echo "     machine/tag. If this Landscape instance has Script Profiles"
echo "     available, that's the recurring alternative -- check the Scripts"
echo "     page for a Profiles tab before assuming it's absent."
echo "  3. Only if this machine should be allowed to self-remediate:"
echo "     touch /etc/declare/remediate-allowed"
echo
echo "Signature verification is REQUIRED by default -- a manifest with no"
echo "valid matching .sig against manifest_pub.pem will be quarantined and"
echo "discarded, not applied. This is intentional: it's what makes 'only"
echo "Landscape can change declaration state' actually true rather than"
echo "just conventional."
echo
echo "Then enable (or run landscape-scripts/enable-declare-timers.sh via"
echo "Landscape instead, to keep this traceable through Activities):"
echo "  systemctl enable --now declare-runner.timer"

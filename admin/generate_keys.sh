#!/bin/bash
# Run ONCE, on your admin/publishing workstation -- never on an endpoint.
#
# Produces:
#   manifest_priv.pem  -- KEEP THIS OFF EVERY ENDPOINT. This is the only
#                          thing capable of producing a signature the
#                          engine will accept. Treat it like any other
#                          production signing key: restrict who can read
#                          it, back it up somewhere access-controlled,
#                          and never let it travel alongside a manifest.
#   manifest_pub.pem   -- Deploy this to every endpoint at
#                          /etc/declare/manifest_pub.pem via the engine's
#                          PACKAGE (not the manifest delivery path). It
#                          can only verify, never sign, so it's safe to
#                          have this stored and version-controlled on
#                          endpoints.
set -euo pipefail

if [ -f manifest_priv.pem ]; then
    echo "manifest_priv.pem already exists -- refusing to overwrite an existing key." >&2
    echo "If you really intend to rotate keys, move the old one aside first," >&2
    echo "and remember every endpoint's manifest_pub.pem needs updating too" >&2
    echo "(via the package channel) before any new signature will verify." >&2
    exit 1
fi

openssl genpkey -algorithm ed25519 -out manifest_priv.pem
openssl pkey -in manifest_priv.pem -pubout -out manifest_pub.pem
chmod 600 manifest_priv.pem
chmod 644 manifest_pub.pem

echo "Generated:"
echo "  manifest_priv.pem  (keep off every endpoint, chmod 600 already set)"
echo "  manifest_pub.pem   (ship this to endpoints, via the package)"

# Warden

Declarative state engine for Landscape-managed Ubuntu fleets, reporting
compliance status into Landscape via annotations. Confirmed working
end-to-end on real hardware (Ubuntu 26.04 LTS, landscape-client
26.02.2-0ubuntu1, registered via Ubuntu Pro).

## Layout

```
engine/
  engine.py              the runner (CLI entrypoint)
  plugins/
    base.py                Plugin interface (check/apply)
    file_contains.py        type: file_contains
    package_installed.py    type: package_installed
    service_state.py        type: service_state
    shell_check.py           type: shell_check (escape hatch, no remediation)
    tpm_disk_encryption.py   type: tpm_disk_encryption (LUKS + TPM2 token,
                             recognizes both plain systemd-tpm2 and Ubuntu's
                             native FDE "ubuntu-fde" token type; read-only,
                             no auto-remediation by design)
sync/
  sync_agent.py           writes a manifest+sig pair delivered by Landscape
                          into manifests_dir, idempotently
admin/
  generate_keys.sh        run ONCE, off-box: creates the Ed25519 keypair
  sign_manifest.py        run on the authoring side to sign a manifest
checks/
  disk_headroom.sh        example target for a shell_check declaration
systemd/
  declare-runner.service/.timer   evaluates + reports, every 10 min
  declare-sync.service/.timer     syncs manifest, every 15 min (not
                          enabled by default -- see
                          landscape-scripts/enable-declare-timers.sh)
landscape-scripts/
  publish-manifest.sh     paste as a Landscape Script body to deliver a
                          signed manifest via attachment (proven working)
  enable-declare-timers.sh   paste as a Landscape Script body to onboard
                          a new endpoint (enable timers + first run)
manifests.d/
  example.yaml            sample manifest, all five declaration types
install.sh                deploys everything above onto a real endpoint
```

## How it fits together

1. **Author** edits `manifest.yaml`, signs it with `admin/sign_manifest.py`
   against the **private** key (generated once via `admin/generate_keys.sh`,
   kept off every endpoint), and attaches both files to a Landscape Script
   (see `landscape-scripts/publish-manifest.sh`).
2. **Run that script from the Landscape Scripts page**, targeted at the
   machine/tag you want updated. Its body just runs `sync_agent.py`, which
   writes the attachment pair into `/etc/declare/manifests.d/` if the
   content actually changed. This should be the *only* path anything ever
   writes into that directory.

   Note: this account's Landscape instance doesn't have **Script Profiles**
   (recurring script scheduling) available, so delivery today is triggered
   manually via **Run script** in the portal, or via an external cron job
   calling the `execute-script` REST/CLI API on a schedule if you want it
   automatic. Either way, the endpoint-side trust guarantee (see below) is
   unchanged — only the *trigger* differs.
3. **engine.py** runs on its own timer (`declare-runner.timer`, every 10
   min by default). Each run: verify the `.sig` against the **public** key
   at `/etc/declare/manifest_pub.pem` — **if it doesn't verify, the file is
   deleted from the active directory and moved into `.rejected/` with a
   timestamp, not just skipped** — then load declarations, dispatch each to
   its plugin, optionally remediate (gated by
   `/etc/declare/remediate-allowed`), persist to
   `/var/lib/declare/state.json`, and write Landscape annotations under
   `/var/lib/landscape/client/annotations.d/`.
4. Landscape's client picks up those annotation files on its normal
   exchange cycle and syncs them to the server, visible at
   **Instances → select instance → Info tab**.

### The annotations directory gotcha (learned the hard way)

The correct directory for the **deb** client is
`/var/lib/landscape/client/annotations.d/` — **not**
`/etc/landscape/annotations.d/`, which doesn't exist and won't error, it'll
just silently go nowhere. `engine.py`'s `DEFAULT_CONFIG` already points at
the right path. Files also need to be readable by the `landscape` user the
client runs as; `write_annotation()` best-effort `chown`s each file to
`landscape:landscape` and `chmod 644`s it after writing, since it runs as
root via systemd. If annotations still don't show up after confirming the
directory and ownership are correct, check `/var/log/landscape/broker.log`
and `/var/log/landscape/monitor.log` for exchange activity before assuming
anything is broken client-side — in our case, a stale client registration
was the actual blocker, resolved by a fresh `landscape-config` registration.

### Trust model: only Landscape can change declaration state

Signature verification is **required by default** (there's a local-testing
escape hatch, `--allow-unsigned` — never use it in the production systemd
unit). Signing uses an **Ed25519 keypair**, not a shared secret:

- The **private** key (`manifest_priv.pem`) never touches any endpoint. It
  lives only on whatever machine authors/publishes manifests for Landscape
  to push — an admin workstation, a CI pipeline, wherever your publishing
  process runs.
- Endpoints only ever hold the **public** key (`manifest_pub.pem`),
  deployed once via the engine's package — not via the manifest delivery
  path. A public key can verify a signature but cannot produce one.

This is the important difference from a shared-secret scheme: since the
signing key never exists on the endpoint, **no process running there —
including root — can forge a manifest that will pass verification.** The
only way to produce something the engine accepts is to have the private
key, which only exists on the publishing side. Verified live: appending an
unsigned declaration directly to the manifest on an endpoint got the whole
file deleted and quarantined on the next run, not silently ignored.

Generate the keypair once:
```bash
cd admin && ./generate_keys.sh
```
Sign a manifest:
```bash
python3 admin/sign_manifest.py manifests.d/manifest.yaml admin/manifest_priv.pem
```

## Testing locally without a real endpoint or Landscape

Everything reads its paths from `/etc/declare/config.yaml`, so you can
point it entirely at a scratch directory:

```bash
mkdir -p testroot/etc/declare/manifests.d testroot/var/lib/declare testroot/annotations testroot/keys
openssl genpkey -algorithm ed25519 -out testroot/keys/manifest_priv.pem
openssl pkey -in testroot/keys/manifest_priv.pem -pubout -out testroot/keys/manifest_pub.pem

cp manifests.d/example.yaml testroot/etc/declare/manifests.d/manifest.yaml
python3 admin/sign_manifest.py testroot/etc/declare/manifests.d/manifest.yaml testroot/keys/manifest_priv.pem

cat > /etc/declare/config.yaml << EOF
manifests_dir: $(pwd)/testroot/etc/declare/manifests.d
quarantine_dir: $(pwd)/testroot/etc/declare/manifests.d/.rejected
state_path: $(pwd)/testroot/var/lib/declare/state.json
annotations_dir: $(pwd)/testroot/annotations
manifest_pubkey_path: $(pwd)/testroot/keys/manifest_pub.pem
remediate_allowed_marker: $(pwd)/testroot/etc/declare/remediate-allowed
state_history_limit: 20
EOF

python3 engine/engine.py --run -v
cat testroot/annotations/declare.summary
```

(This is exactly what was run to validate the code in this repo — valid
signature acceptance, tamper detection with actual quarantine of the
rejected files, the `--allow-unsigned` local-testing bypass, remediation
gating, and idempotent sync were all exercised this way.)

## Deploying for real (the proven sequence)

1. `install.sh` on the endpoint (or package `engine/`, `sync/`, `checks/`
   as a `.deb` and distribute via a Landscape repository/package profile
   once you're past single-machine testing).
2. Generate the Ed25519 keypair once, off-box (`admin/generate_keys.sh`).
   Copy only `manifest_pub.pem` to the endpoint at
   `/etc/declare/manifest_pub.pem`. `manifest_priv.pem` never leaves the
   publishing side.
3. Sign your manifest and set up a Landscape Script using
   `landscape-scripts/publish-manifest.sh` as the body, with the signed
   `manifest.yaml` + `manifest.yaml.sig` attached. Run it from the Scripts
   page targeted at your endpoint/tag.
4. Run `landscape-scripts/enable-declare-timers.sh` (as its own Script, or
   folded into onboarding) to enable both systemd timers and do a first
   evaluation.
5. Confirm in the portal: **Instances → your machine → Info tab** should
   show `declare.summary`, `declare.manifest_version`, `declare.last_run`,
   and one `declare.<id>` entry per declaration. If nothing shows up after
   a few exchange cycles, work through the annotations-directory gotcha
   above before assuming something else is wrong.
6. Roll out to a canary tag first; confirm annotations look right there
   before widening.
7. Only `touch /etc/declare/remediate-allowed` on machines where
   auto-remediation is actually wanted — off by default everywhere.

## Adding a new declaration type

Write a new plugin module in `engine/plugins/`, subclassing `Plugin` from
`base.py`, implement `check()` (and `apply()` if remediation makes sense
for that type), and register it in `engine/plugins/__init__.py`'s
`PLUGIN_REGISTRY`. No changes to `engine.py` itself are needed. This ships
via the package channel, not the manifest channel — it's a code change.

## Adding a new declaration *instance* (the dynamic part)

Just add an entry to the manifest YAML, re-sign it, and publish. No engine
redeploy needed — this is exactly the "push new fields down dynamically"
requirement from the original ask.

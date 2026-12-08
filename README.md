# Warden

Declarative state engine for Landscape-managed Ubuntu fleets, reporting
compliance status into Landscape via annotations. Confirmed working
end-to-end on real hardware (Ubuntu 26.04 LTS, landscape-client
26.02.2-0ubuntu1, registered via Ubuntu Pro).

## Layout

```
engine/
  engine.py              the runner (CLI entrypoint)
  notify.py              on-device notification for newly-drifted/errored
                         declarations (desktop popup + syslog/wall fallback,
                         see "On-device notifications" below)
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
    pwquality_minlen.py      type: pwquality_minlen (minimum password length
                             via /etc/security/pwquality.conf; remediate: true
                             only affects future password changes)
    apt_periodic_download.py type: apt_periodic_download (APT periodic
                             package-list refresh + upgradeable-package
                             download; never enables auto-install)
    idle_lock.py             type: idle_lock (system-wide GNOME dconf
                             idle-delay + lock-enabled, written as both a
                             default AND a lock so users can't override it;
                             needs dconf-cli on the endpoint)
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

(On macOS, the system `openssl` is LibreSSL and doesn't support Ed25519 --
use Homebrew's real OpenSSL instead, e.g.
`PATH="/opt/homebrew/opt/openssl@3/bin:$PATH"` prepended to the commands
above. Real Ubuntu endpoints ship real OpenSSL by default, so this is a
macOS-workstation-only concern.)

## On-device notifications

Landscape's annotations are the system of record for admins watching the
portal, but that assumes someone's actively watching. `engine/notify.py`
adds a second, local signal: when a declaration's status flips to
`drifted` or `error` and *wasn't* on the previous run, the engine tries a
desktop popup (`notify-send`, via `loginctl`-discovered active graphical
sessions) and always also logs via `logger`/`wall` as a fallback that
works on headless boxes too. It only fires on that state **transition**,
not every periodic run -- a declaration that stays drifted for a week
notifies once, not every 10 minutes forever.

Set `notify_enabled: false` in `/etc/declare/config.yaml` to disable it
entirely. Desktop delivery needs `libnotify-bin` on the endpoint (not
installed by `install.sh` -- most fleet machines are headless servers
that don't need it); when it's missing, notification silently falls back
to the logger/wall path rather than failing the run.

## Remediation: what actually auto-fixes vs. report-only

Of the four plugins introduced for password/idle-lock/encryption/updates
policy, three support `remediate: true` (still gated by the existing
per-machine `/etc/declare/remediate-allowed` marker -- nothing fires
without that too):

- `pwquality_minlen` -- writes `minlen = N` into
  `/etc/security/pwquality.conf`. Low risk: only affects a *future*
  password change, can't retroactively invalidate an already-set short
  password.
- `apt_periodic_download` -- writes the two periodic-APT directives into
  `/etc/apt/apt.conf.d/20auto-upgrades`. Low risk, download-only, never
  touches the separate "Unattended-Upgrade" (auto-install) directive.
- `idle_lock` -- writes both a dconf default AND a dconf **lock** for
  `idle-delay`/`lock-enabled` under `/etc/dconf/db/local.d/`. Medium
  risk: locking it means end users can no longer override their own
  screensaver timeout -- that's the point of "require", but worth
  knowing explicitly. Needs `dconf-cli` on the endpoint to take effect.

`tpm_disk_encryption` stays report-only on purpose, unchanged: auto-
enrolling a TPM2 token risks an unbootable machine if the PCR policy or
firmware state is wrong, so `remediate: true` on it is treated as a
config error rather than something to automate.

The shipped `manifests.d/manifest.yaml` sets `remediate: false` on all
four -- flip individual declarations to `true` deliberately, per
declaration, once you've confirmed `check()` reports correctly on your
fleet.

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
6. Roll out to a Declarative tag first; confirm annotations look right there
   before widening.
7. Only `touch /etc/declare/remediate-allowed` on machines where
   auto-remediation is actually wanted — off by default everywhere.

## Automated publishing from CI (git push → Landscape)

`ci/landscape_publish.py` + `.github/workflows/publish-manifest.yml` let a
push to `main` that touches `manifests.d/**` sign the manifest and deliver
it to Landscape automatically, targeted at a Declarative tag — no manual trip
through the Scripts page for routine manifest edits.

**This changes the trust model**: the README above assumes
`manifest_priv.pem` only ever lives on an admin's local workstation. The
CI pipeline instead holds it as a GitHub Actions secret
(`LANDSCAPE_SIGNING_KEY`). Treat the CI environment — secret scoping, who
can push to `main`, the required-reviewer gate below — as part of the
same trust boundary from here on.

One-time setup:
1. Generate the keypair as before (`admin/generate_keys.sh`) if you
   haven't already.
2. **Register a self-hosted runner.** Landscape here is internally
   hosted, so GitHub's own hosted runners (`ubuntu-latest`) have no
   network path to it -- the workflow needs a runner that does, i.e. one
   running on your network (or with VPN/private connectivity to it).
   - In GitHub: repo (or org) **Settings → Actions → Runners → New
     self-hosted runner**, follow the generated `config.sh` command on a
     machine with network access to Landscape, and install it as a
     service (`svc.sh install && svc.sh start`) so it survives reboots.
   - Give it labels matching what the workflow expects —
     `.github/workflows/publish-manifest.yml` targets
     `[self-hosted, linux, landscape]` by default; adjust both sides to
     match if you use different labels.
   - That machine needs `python3` and network access to your Landscape
     API endpoint. It does NOT need the Ed25519 private key baked in —
     that arrives at runtime via the `LANDSCAPE_SIGNING_KEY` secret.
   - Security note: a self-hosted runner executes this workflow's code
     with that machine's privileges. Scope it to this repo only (not an
     org-wide runner group shared with other repos), and treat the
     machine it runs on as part of the same trust boundary as the
     signing key itself — don't put it somewhere with looser access
     control than you'd want for `manifest_priv.pem`.
3. In GitHub repo settings, create an **Environment** named
   `landscape-declarative` with required reviewers — this is what gates every
   automatic push behind a human approval click before it reaches real
   endpoints.
4. Add these as **Environment secrets** on `landscape-declarative`:
   `LANDSCAPE_API_URI`, `LANDSCAPE_API_KEY`, `LANDSCAPE_API_SECRET` (your
   Landscape API credentials), and `LANDSCAPE_SIGNING_KEY` (the full
   contents of `manifest_priv.pem`).
5. Bootstrap the Landscape Script once, by hand, from a machine with the
   API credentials and `pip install landscape-api-py3`:
   ```bash
   LANDSCAPE_API_URI=... LANDSCAPE_API_KEY=... LANDSCAPE_API_SECRET=... \
       python3 ci/landscape_publish.py --bootstrap
   ```
   This creates the "declare: publish manifest" Script in Landscape and
   prints its `script_id`. Set that as the **`LANDSCAPE_SCRIPT_ID`**
   repository **variable** (not secret — it's just an id) so every CI run
   after this reuses the same script instead of creating a new one per
   push.
6. Push a change under `manifests.d/` to `main` — the workflow signs it
   and, after the environment's required-reviewer approval, calls
   Landscape's API to refresh the script's attachments and execute it
   against `tag:Declarative`.

**Known limitation, confirmed against upstream docs, not yet verified
against a live server**: Landscape's API has no atomic "replace
attachment" call — refreshing means `remove_script_attachment` then
`create_script_attachment`, and the docs don't document same-name
re-upload behavior. `ci/landscape_publish.py` does remove-then-create and
tolerates a missing attachment on the very first run, but **test this
against your real Landscape instance before relying on it unattended**,
and watch the first few runs in the portal's Activities log.

Widening beyond the Declarative tag (editing `LANDSCAPE_TARGET_QUERY` in the workflow,
or adding a second job/environment) is a deliberate follow-up step, not
something this workflow does on its own.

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

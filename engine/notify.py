"""
On-device notification for newly-drifted/errored declarations.

Landscape's annotations remain the system of record for admins watching
the portal; this is a separate, local, same-machine signal so a
non-compliant box doesn't rely on someone actively checking Landscape.
Tries a desktop popup (notify-send) in any active graphical session
found via loginctl, and always also logs via syslog/wall as a fallback
that works on headless servers too -- never lets notification delivery
fail loudly enough to affect the actual compliance run.

Only fires on a STATE CHANGE (previous run's status was neither drifted
nor error, this run's is), not on every periodic run -- otherwise a
declaration that stays drifted for a week would notify every 10 minutes
forever.
"""

import logging
import os
import subprocess
from typing import Dict, List

log = logging.getLogger("declare-runner.notify")

BAD_STATUSES = ("drifted", "error")


def _graphical_sessions():
    """Yield (username, uid) for each active local graphical login session."""
    try:
        listing = subprocess.run(
            ["loginctl", "list-sessions", "--no-legend"],
            capture_output=True, text=True, timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return
    if listing.returncode != 0:
        return

    for line in listing.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        session_id = parts[0]
        try:
            show = subprocess.run(
                ["loginctl", "show-session", session_id, "-p", "Type", "-p", "Name", "-p", "State", "-p", "User"],
                capture_output=True, text=True, timeout=10,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        if show.returncode != 0:
            continue
        info = dict(entry.split("=", 1) for entry in show.stdout.splitlines() if "=" in entry)
        if info.get("Type") in ("x11", "wayland") and info.get("State") == "active":
            user, uid = info.get("Name"), info.get("User")
            if user and uid:
                yield user, uid


def _notify_desktop(user: str, uid: str, title: str, body: str) -> bool:
    env = dict(os.environ)
    env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path=/run/user/{uid}/bus"
    env["XDG_RUNTIME_DIR"] = f"/run/user/{uid}"
    try:
        proc = subprocess.run(
            ["runuser", "-u", user, "--", "notify-send", "--urgency=critical", title, body],
            capture_output=True, text=True, timeout=10, env=env,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        log.debug("notify-send unavailable for %s: %s", user, e)
        return False
    return proc.returncode == 0


def _notify_fallback(title: str, body: str) -> None:
    message = f"{title}: {body}"
    try:
        subprocess.run(["logger", "-p", "auth.warning", "-t", "declare-runner", message], timeout=10)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    try:
        subprocess.run(["wall", message], capture_output=True, timeout=10)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass


def notify_newly_noncompliant(results: List[Dict], previous_status: Dict[str, str]) -> None:
    newly_bad = [
        r for r in results
        if r["status"] in BAD_STATUSES and previous_status.get(r["id"]) not in BAD_STATUSES
    ]
    if not newly_bad:
        return

    title = "Compliance check failed" if len(newly_bad) == 1 else f"{len(newly_bad)} compliance checks failed"
    body = "; ".join(f"{r['id']}: {r['detail']}" for r in newly_bad)[:400]

    delivered_desktop = False
    for user, uid in _graphical_sessions():
        if _notify_desktop(user, uid, title, body):
            delivered_desktop = True

    # Always log too, even after a successful desktop popup -- it's the
    # only trace on a headless box, and cheap insurance everywhere else.
    _notify_fallback(title, body)
    log.info(
        "notified newly non-compliant: %s (desktop delivery: %s)",
        [r["id"] for r in newly_bad], delivered_desktop,
    )

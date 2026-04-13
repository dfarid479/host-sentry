"""
Persistence watcher — diffs cron jobs and systemd user units between runs.

Detects:
  - New crontab entries (user crontab + /etc/cron*)
  - New enabled systemd --user units

State is stored in the KV table so diffs survive restarts.
"""
from __future__ import annotations

import json
import logging
import subprocess
from typing import Callable, Coroutine, List

from app.database import storage
from app.models.schemas import Alert, AlertCategory, Severity

logger = logging.getLogger(__name__)

_STATE_KEY_CRON = "persistence_watcher.cron_snapshot"
_STATE_KEY_SYSTEMD = "persistence_watcher.systemd_snapshot"

# Units that are expected and should never alert
_SYSTEMD_ALLOWLIST = {
    "host-sentry.service",
    "dbus.service",
    "dbus-broker.service",
    "dbus.socket",
    "gpg-agent.service",
    "gpg-agent-browser.socket",
    "gpg-agent-extra.socket",
    "gpg-agent-ssh.socket",
    "gpg-agent.socket",
    "pipewire.service",
    "pipewire.socket",
    "pipewire-pulse.service",
    "pipewire-pulse.socket",
    "wireplumber.service",
    "xdg-document-portal.service",
    "xdg-permission-store.service",
    "at-spi-dbus-bus.service",
    "tracker-miner-fs-3.service",
    "tracker-xdg-portal-3.service",
    "p11-kit-server.service",
    "p11-kit-server.socket",
    "gcr-ssh-agent.service",
    "gcr-ssh-agent.socket",
}


def _get_cron_entries() -> List[str]:
    """Return all active crontab lines from user crontab and /etc/cron* dirs."""
    lines = []

    # User crontab
    try:
        out = subprocess.check_output(
            ["crontab", "-l"], text=True, stderr=subprocess.DEVNULL
        )
        for line in out.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                lines.append(f"[user] {line}")
    except subprocess.CalledProcessError:
        pass  # no crontab installed
    except Exception as e:
        logger.warning("crontab -l failed: %s", e)

    # /etc/cron* system jobs
    import glob
    for pattern in ("/etc/cron.d/*", "/etc/cron.daily/*", "/etc/cron.hourly/*",
                    "/etc/cron.weekly/*", "/etc/cron.monthly/*"):
        for path in glob.glob(pattern):
            try:
                with open(path) as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            lines.append(f"[{path}] {line}")
            except (PermissionError, OSError):
                pass

    return sorted(lines)


def _get_systemd_units() -> List[str]:
    """Return enabled/active systemd --user units."""
    units = []
    try:
        out = subprocess.check_output(
            ["systemctl", "--user", "list-units", "--state=enabled,active",
             "--no-legend", "--no-pager", "--plain"],
            text=True, stderr=subprocess.DEVNULL,
        )
        for line in out.splitlines():
            parts = line.split()
            if parts:
                unit = parts[0]
                if unit not in _SYSTEMD_ALLOWLIST:
                    units.append(unit)
    except Exception as e:
        logger.warning("systemctl list-units failed: %s", e)
    return sorted(units)


async def run_persistence_check(
    raise_alert: Callable[[Alert], Coroutine],
) -> int:
    alerts_raised = 0

    # ── Cron diff ────────────────────────────────────────────────────────────
    current_cron = _get_cron_entries()
    prev_cron_raw = await storage.get_state(_STATE_KEY_CRON)
    prev_cron = json.loads(prev_cron_raw) if prev_cron_raw else None

    if prev_cron is None:
        # First run — seed baseline silently
        logger.info("Persistence watcher: seeding cron baseline (%d entries)", len(current_cron))
    else:
        prev_set = set(prev_cron)
        curr_set = set(current_cron)
        added = curr_set - prev_set
        removed = prev_set - curr_set

        for entry in sorted(added):
            alert = Alert(
                severity=Severity.high,
                category=AlertCategory.persistence,
                title=f"New cron entry detected",
                detail=f"Entry: {entry}\n\nThis cron job was not present in the previous scan.",
                raw={"entry": entry, "event": "cron_added"},
            )
            await raise_alert(alert)
            alerts_raised += 1

        for entry in sorted(removed):
            alert = Alert(
                severity=Severity.low,
                category=AlertCategory.persistence,
                title=f"Cron entry removed",
                detail=f"Entry: {entry}\n\nThis cron job is no longer present.",
                raw={"entry": entry, "event": "cron_removed"},
            )
            await raise_alert(alert)
            alerts_raised += 1

    await storage.set_state(_STATE_KEY_CRON, json.dumps(current_cron))

    # ── Systemd diff ─────────────────────────────────────────────────────────
    current_units = _get_systemd_units()
    prev_units_raw = await storage.get_state(_STATE_KEY_SYSTEMD)
    prev_units = json.loads(prev_units_raw) if prev_units_raw else None

    if prev_units is None:
        logger.info("Persistence watcher: seeding systemd baseline (%d units)", len(current_units))
    else:
        prev_set = set(prev_units)
        curr_set = set(current_units)
        added = curr_set - prev_set
        removed = prev_set - curr_set

        for unit in sorted(added):
            alert = Alert(
                severity=Severity.high,
                category=AlertCategory.persistence,
                title=f"New systemd unit enabled: {unit}",
                detail=(
                    f"Unit: {unit}\n"
                    "This systemd user unit was not enabled/active in the previous scan.\n"
                    "Verify this is an expected service."
                ),
                raw={"unit": unit, "event": "systemd_added"},
            )
            await raise_alert(alert)
            alerts_raised += 1

        for unit in sorted(removed):
            alert = Alert(
                severity=Severity.info,
                category=AlertCategory.persistence,
                title=f"Systemd unit no longer active: {unit}",
                detail=f"Unit: {unit}\nThis unit was present in the previous scan but is no longer enabled/active.",
                raw={"unit": unit, "event": "systemd_removed"},
            )
            await raise_alert(alert)
            alerts_raised += 1

    await storage.set_state(_STATE_KEY_SYSTEMD, json.dumps(current_units))

    logger.info("Persistence check complete: %d alerts raised", alerts_raised)
    return alerts_raised

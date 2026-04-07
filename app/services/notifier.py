"""
Notifier — local-only alert delivery.

Backends (all optional, configured via settings):
  1. Structured JSONL log  (always enabled)
  2. Human-readable text log  (always enabled)
  3. Windows toast notification via powershell.exe  (toast_enabled=True)
  4. Discord webhook  (discord_webhook_url set in .env)

Adding a new backend: implement async def _send_<name>(alert) and call it
from notify(). Caller contract is unchanged.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import aiofiles  # type: ignore
import aiohttp  # type: ignore

from app.config import settings
from app.models.schemas import Alert, Severity

logger = logging.getLogger(__name__)

# Toast rate-limiter: title_hash → last_fired epoch. Suppresses repeat toasts for
# the same finding title within TOAST_COOLDOWN_HOURS hours.
_TOAST_COOLDOWN_HOURS = 24
_toast_last_fired: dict[str, float] = {}


def _toast_key(title: str) -> str:
    return hashlib.sha256(title.encode()).hexdigest()[:16]


def _toast_is_suppressed(title: str) -> bool:
    key = _toast_key(title)
    last = _toast_last_fired.get(key, 0.0)
    return (time.time() - last) < (_TOAST_COOLDOWN_HOURS * 3600)


def _toast_mark_fired(title: str) -> None:
    _toast_last_fired[_toast_key(title)] = time.time()


_SEVERITY_EMOJI = {
    Severity.info: "ℹ",
    Severity.low: "🔵",
    Severity.medium: "🟡",
    Severity.high: "🔴",
    Severity.critical: "🚨",
}

_SEVERITY_ICON = {
    Severity.info: "[INFO]",
    Severity.low: "[LOW]",
    Severity.medium: "[MED]",
    Severity.high: "[HIGH]",
    Severity.critical: "[CRIT]",
}


async def notify(alert: Alert) -> None:
    """Dispatch alert to JSONL log, text log, and Discord (if configured).

    Toast is NOT fired here — scheduled scan jobs fire one summary toast via
    notify_scan_summary(), and real-time events fire via notify_realtime_toast().
    This prevents per-alert notification storms.
    """
    await asyncio.gather(
        _write_jsonl(alert),
        _write_log(alert),
        _send_discord(alert) if settings.discord_webhook_url else asyncio.sleep(0),
    )


async def notify_realtime_toast(alert: Alert) -> None:
    """Fire an immediate toast for a real-time (inotify) event.

    Only fires for Critical/High — lower severities are noise at real-time rates.
    Rate-limited: same title toasts at most once per TOAST_COOLDOWN_HOURS.
    """
    if not settings.toast_enabled:
        return
    if alert.severity not in (Severity.critical, Severity.high):
        return
    if _toast_is_suppressed(alert.title):
        return
    _toast_mark_fired(alert.title)
    await _fire_toast(
        f"host-sentry {_SEVERITY_ICON.get(alert.severity, '')} {alert.severity.value.upper()}",
        alert.title[:100],
    )


async def _write_jsonl(alert: Alert) -> None:
    path = Path(settings.alert_jsonl_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    line = alert.model_dump_json() + "\n"
    async with aiofiles.open(path, "a") as f:
        await f.write(line)


async def _write_log(alert: Alert) -> None:
    path = Path(settings.alert_log_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    icon = _SEVERITY_ICON.get(alert.severity, "[???]")
    ts = alert.ts.strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        f"\n{'='*70}",
        f"{icon} {ts}  [{alert.category.value.upper()}]",
        f"  {alert.title}",
        f"  {alert.detail.replace(chr(10), chr(10) + '  ')}",
    ]
    if alert.ai_classification:
        lines.append(f"  AI: {alert.ai_classification} — {alert.ai_reasoning}")
    lines.append("")
    text = "\n".join(lines)
    async with aiofiles.open(path, "a") as f:
        await f.write(text)
    # Also echo to stdout so systemd journal captures it
    print(text, flush=True)


async def notify_scan_summary(job: str, new_count: int, highest: "str | None") -> None:
    """Fire a single summary toast at the end of a scan job if findings were raised.

    Call this once per scan run instead of relying on per-alert toasts for scan jobs.
    Individual per-alert toasts for real-time inotify events are still sent normally.
    `highest` is a severity string ("critical", "high", etc.) or None.
    """
    if not settings.toast_enabled or new_count == 0:
        return
    _icons = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED]", "low": "[LOW]", "info": "[INFO]"}
    icon = _icons.get(highest or "", "[!]")
    await _fire_toast(
        f"host-sentry — {job}",
        f"{new_count} new finding{'s' if new_count != 1 else ''} {icon}",
    )


async def _fire_toast(title: str, body: str) -> None:
    if sys.platform != "linux":
        return
    try:
        title = title.replace("'", "`'")
        body = body.replace("'", "`'")
        cmd = [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "$n = New-Object System.Windows.Forms.NotifyIcon; "
                "$n.Icon = [System.Drawing.SystemIcons]::Warning; "
                "$n.Visible = $True; "
                f"$n.ShowBalloonTip(8000, '{title}', '{body}', [System.Windows.Forms.ToolTipIcon]::Warning);"
            ),
        ]
        await asyncio.get_event_loop().run_in_executor(
            None,
            lambda: subprocess.run(cmd, capture_output=True, timeout=10),
        )
    except Exception as e:
        logger.debug("Toast notification failed (non-fatal): %s", e)


async def _send_discord(alert: Alert) -> None:
    """Optional Discord webhook — only active if discord_webhook_url is set."""
    if not settings.discord_webhook_url:
        return
    emoji = _SEVERITY_EMOJI.get(alert.severity, "")
    payload = {
        "embeds": [
            {
                "title": f"{emoji} {alert.title}",
                "description": alert.detail[:2000],
                "color": _discord_color(alert.severity),
                "fields": [
                    {"name": "Category", "value": alert.category.value, "inline": True},
                    {"name": "Severity", "value": alert.severity.value, "inline": True},
                ],
                "timestamp": alert.ts.isoformat(),
            }
        ]
    }
    if alert.ai_classification:
        payload["embeds"][0]["fields"].append(
            {"name": "AI Triage", "value": f"{alert.ai_classification}\n{alert.ai_reasoning or ''}"}
        )
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(settings.discord_webhook_url, json=payload, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status not in (200, 204):
                    logger.warning("Discord webhook returned %d", resp.status)
    except Exception as e:
        logger.warning("Discord notification failed: %s", e)


def _discord_color(severity: Severity) -> int:
    return {
        Severity.info: 0x95A5A6,
        Severity.low: 0x3498DB,
        Severity.medium: 0xF39C12,
        Severity.high: 0xE74C3C,
        Severity.critical: 0x8E44AD,
    }.get(severity, 0x95A5A6)

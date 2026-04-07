"""
APScheduler job definitions — mirrors the pattern in kalshi-trader/scheduler.py.

Jobs:
  integrity_check   — hourly, configurable
  secret_scan       — daily, configurable
  process_check     — hourly, configurable
  claude_audit      — every 30 min, configurable
  yara_scan         — nightly, configurable
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Optional

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

from app.config import settings
from app.database import storage
from app.models.schemas import Alert
from app.services import (
    ai_triage,
    claude_audit,
    integrity_watcher,
    notifier,
    process_watcher,
    secret_scanner,
    yara_host,
)

logger = logging.getLogger(__name__)

_scheduler: Optional[AsyncIOScheduler] = None

# Timestamps of last successful runs (in-memory for health endpoint)
last_runs: dict = {
    "integrity": None,
    "secret_scan": None,
    "process_check": None,
    "claude_audit": None,
    "yara_scan": None,
}


async def _raise_alert(alert: Alert) -> None:
    """Save alert to DB, optionally AI-triage it, then notify."""
    alert = await ai_triage.triage_alert(alert)
    await storage.save_alert(alert)
    await notifier.notify(alert)


_SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def _higher_sev(a, b):
    """Return whichever severity string ranks higher."""
    if a is None:
        return b
    if b is None:
        return a
    return a if _SEV_ORDER.index(a) >= _SEV_ORDER.index(b) else b


def _make_counting_raiser():
    """Return a (raise_fn, get_count_fn, get_highest_fn) triple.

    raise_fn wraps _raise_alert and counts calls + tracks highest severity.
    Call get_count_fn() / get_highest_fn() after the scan to read totals.
    """
    state = {"count": 0, "highest": None}

    async def raise_fn(alert: Alert) -> None:
        state["count"] += 1
        state["highest"] = _higher_sev(state["highest"], alert.severity.value)
        await _raise_alert(alert)

    return raise_fn, lambda: state["count"], lambda: state["highest"]


# ── Job functions ─────────────────────────────────────────────────────────────

async def job_integrity_check() -> None:
    logger.info("Running scheduled integrity check")
    try:
        raise_fn, get_count, get_highest = _make_counting_raiser()
        await integrity_watcher.run_integrity_check(raise_fn)
        last_runs["integrity"] = datetime.utcnow()
        await notifier.notify_scan_summary("Integrity", get_count(), get_highest())
    except Exception as e:
        logger.error("Integrity check failed: %s", e)


async def job_secret_scan() -> None:
    logger.info("Running scheduled secret scan")
    try:
        raise_fn, get_count, get_highest = _make_counting_raiser()
        await secret_scanner.run_secret_scan(raise_fn)
        last_runs["secret_scan"] = datetime.utcnow()
        await notifier.notify_scan_summary("Secret Scan", get_count(), get_highest())
    except Exception as e:
        logger.error("Secret scan failed: %s", e)


async def job_process_check() -> None:
    logger.info("Running scheduled process check")
    try:
        raise_fn, get_count, get_highest = _make_counting_raiser()
        await process_watcher.run_process_check(raise_fn)
        last_runs["process_check"] = datetime.utcnow()
        await notifier.notify_scan_summary("Process Check", get_count(), get_highest())
    except Exception as e:
        logger.error("Process check failed: %s", e)


async def job_claude_audit() -> None:
    logger.info("Running scheduled Claude audit")
    try:
        raise_fn, get_count, get_highest = _make_counting_raiser()
        await claude_audit.run_claude_audit(raise_fn)
        last_runs["claude_audit"] = datetime.utcnow()
        await notifier.notify_scan_summary("Claude Audit", get_count(), get_highest())
    except Exception as e:
        logger.error("Claude audit failed: %s", e)


async def job_yara_scan() -> None:
    logger.info("Running scheduled YARA scan")
    try:
        raise_fn, get_count, get_highest = _make_counting_raiser()
        await yara_host.run_yara_scan(raise_fn)
        last_runs["yara_scan"] = datetime.utcnow()
        await notifier.notify_scan_summary("YARA Scan", get_count(), get_highest())
    except Exception as e:
        logger.error("YARA scan failed: %s", e)


# ── Scheduler lifecycle ───────────────────────────────────────────────────────

def get_scheduler() -> AsyncIOScheduler:
    global _scheduler
    if _scheduler is None:
        _scheduler = AsyncIOScheduler(timezone="UTC")
        _scheduler.add_job(
            job_integrity_check,
            trigger=IntervalTrigger(seconds=settings.integrity_interval_seconds),
            id="integrity_check",
            replace_existing=True,
        )
        _scheduler.add_job(
            job_secret_scan,
            trigger=IntervalTrigger(seconds=settings.secret_scan_interval_seconds),
            id="secret_scan",
            replace_existing=True,
        )
        _scheduler.add_job(
            job_process_check,
            trigger=IntervalTrigger(seconds=settings.process_check_interval_seconds),
            id="process_check",
            replace_existing=True,
        )
        _scheduler.add_job(
            job_claude_audit,
            trigger=IntervalTrigger(seconds=settings.claude_audit_interval_seconds),
            id="claude_audit",
            replace_existing=True,
        )
        _scheduler.add_job(
            job_yara_scan,
            trigger=IntervalTrigger(seconds=settings.yara_scan_interval_seconds),
            id="yara_scan",
            replace_existing=True,
        )
    return _scheduler


JOB_MAP = {
    "integrity": job_integrity_check,
    "secrets": job_secret_scan,
    "process": job_process_check,
    "claude": job_claude_audit,
    "yara": job_yara_scan,
}

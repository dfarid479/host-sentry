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

_LAST_RUN_KEY_PREFIX = "last_run_"
from app.services import (
    ai_triage,
    auth_monitor,
    claude_audit,
    integrity_watcher,
    notifier,
    persistence_watcher,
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
    "persistence_check": None,
    "auth_monitor": None,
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

async def _run_job(name: str, run_fn, summary_label: str) -> None:
    """Shared wrapper: counts alerts, persists last_run, records scan_jobs row."""
    job_id = await storage.start_scan_job(name)
    raise_fn, get_count, get_highest = _make_counting_raiser()
    try:
        await run_fn(raise_fn)
        last_runs[name] = datetime.utcnow()
        await storage.set_state(_LAST_RUN_KEY_PREFIX + name, last_runs[name].isoformat())
        await storage.finish_scan_job(job_id, get_count())
        await notifier.notify_scan_summary(summary_label, get_count(), get_highest())
    except Exception as e:
        logger.error("%s failed: %s", summary_label, e)
        await storage.finish_scan_job(job_id, get_count(), status="failed", error=str(e))


async def job_integrity_check() -> None:
    logger.info("Running scheduled integrity check")
    await _run_job("integrity", integrity_watcher.run_integrity_check, "Integrity")


async def job_secret_scan() -> None:
    logger.info("Running scheduled secret scan")
    await _run_job("secret_scan", secret_scanner.run_secret_scan, "Secret Scan")


async def job_process_check() -> None:
    logger.info("Running scheduled process check")
    await _run_job("process_check", process_watcher.run_process_check, "Process Check")


async def job_claude_audit() -> None:
    logger.info("Running scheduled Claude audit")
    await _run_job("claude_audit", claude_audit.run_claude_audit, "Claude Audit")


async def job_yara_scan() -> None:
    logger.info("Running scheduled YARA scan")
    await _run_job("yara_scan", yara_host.run_yara_scan, "YARA Scan")


async def job_persistence_check() -> None:
    logger.info("Running scheduled persistence check")
    await _run_job("persistence_check", persistence_watcher.run_persistence_check, "Persistence Check")


async def job_auth_monitor() -> None:
    logger.info("Running scheduled auth monitor")
    await _run_job("auth_monitor", auth_monitor.run_auth_monitor, "Auth Monitor")


async def job_db_purge() -> None:
    logger.info("Running weekly DB purge")
    try:
        deleted = await storage.purge_old_alerts(settings.alert_retention_days)
        logger.info("DB purge: deleted %d acknowledged alerts older than %d days", deleted, settings.alert_retention_days)
    except Exception as e:
        logger.error("DB purge failed: %s", e)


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
        _scheduler.add_job(
            job_db_purge,
            trigger=IntervalTrigger(weeks=1),
            id="db_purge",
            replace_existing=True,
        )
        _scheduler.add_job(
            job_persistence_check,
            trigger=IntervalTrigger(seconds=settings.persistence_check_interval_seconds),
            id="persistence_check",
            replace_existing=True,
        )
        _scheduler.add_job(
            job_auth_monitor,
            trigger=IntervalTrigger(seconds=settings.auth_monitor_interval_seconds),
            id="auth_monitor",
            replace_existing=True,
        )
    return _scheduler


async def load_last_runs_from_db() -> None:
    """Restore last_runs from the persistent state table on startup."""
    for key in last_runs:
        stored = await storage.get_state(_LAST_RUN_KEY_PREFIX + key)
        if stored:
            try:
                last_runs[key] = datetime.fromisoformat(stored)
            except ValueError:
                pass


JOB_MAP = {
    "integrity": job_integrity_check,
    "secrets": job_secret_scan,
    "process": job_process_check,
    "claude": job_claude_audit,
    "yara": job_yara_scan,
    "persistence": job_persistence_check,
    "auth": job_auth_monitor,
}

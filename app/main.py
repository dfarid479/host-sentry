"""
host-sentry — standalone workstation security monitoring daemon.

Modes:
  daemon    FastAPI + APScheduler + watchdog (default when run as service)
  oneshot   Run a single job and exit (for systemd timers / manual invocation)
"""
from __future__ import annotations

import asyncio
import logging
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Dict, List, Optional

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Security
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.config import settings
from app.database import storage
from app.models.schemas import (
    Alert,
    AlertAckRequest,
    AlertSuppressRequest,
    AlertCategory,
    HealthResponse,
    ScanJobResult,
    ScanRequest,
    Severity,
)
from app.scheduler import JOB_MAP, get_scheduler, last_runs, load_last_runs_from_db
from app.services import notifier
from app.services.ai_triage import triage_alert
from app.services.integrity_watcher import RealtimeWatcher, run_integrity_check
from app.services.yara_host import emit_degradation_alert as yara_emit_degradation

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-8s %(name)s — %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("host-sentry")

_start_time = time.monotonic()
_realtime_watcher: Optional[RealtimeWatcher] = None


# ── Auth ──────────────────────────────────────────────────────────────────────

_bearer = HTTPBearer(auto_error=True)


def _verify_token(creds: HTTPAuthorizationCredentials = Security(_bearer)) -> None:
    if creds.credentials != settings.api_secret_key:
        raise HTTPException(status_code=401, detail="Invalid API key")


# ── Startup / shutdown ────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _realtime_watcher

    await storage.init_db()
    await load_last_runs_from_db()

    from app.database.storage import get_baseline
    baseline = await get_baseline()
    if not baseline:
        logger.info("First run — seeding integrity baseline (no alerts this pass)")
        await run_integrity_check(_raise_alert, seed_only=True)
    else:
        logger.info("Integrity baseline loaded: %d files", len(baseline))

    await yara_emit_degradation(_raise_alert)

    scheduler = get_scheduler()
    scheduler.start()
    logger.info("Scheduler started with %d jobs", len(scheduler.get_jobs()))

    try:
        _realtime_watcher = RealtimeWatcher(_raise_alert)
        _realtime_watcher.start()
    except Exception as e:
        logger.warning("Real-time watcher failed to start: %s", e)

    logger.info("host-sentry running on %s:%d", settings.host, settings.port)
    yield

    if _realtime_watcher:
        _realtime_watcher.stop()
    scheduler.shutdown(wait=False)
    logger.info("host-sentry shut down cleanly")


async def _raise_alert(alert: Alert) -> None:
    alert = await triage_alert(alert)
    await storage.save_alert(alert)
    await notifier.notify(alert)
    # Real-time events (inotify, Windows companion) get an immediate toast
    # for Critical/High only. Scheduled scan toasts come via notify_scan_summary.
    await notifier.notify_realtime_toast(alert)


# ── FastAPI app ───────────────────────────────────────────────────────────────

app = FastAPI(title="host-sentry", version="1.0.0", lifespan=lifespan)


# ── Health (no auth) ──────────────────────────────────────────────────────────

@app.get("/health")
async def health() -> HealthResponse:
    total = await storage.count_alerts()
    unacked = await storage.count_alerts(unacknowledged_only=True)

    # Determine if any scheduled job is overdue (last run > 2× its interval ago).
    # Jobs with no run yet are only flagged overdue after 2× their interval has
    # elapsed since service start — they haven't had a chance to run yet.
    now = datetime.utcnow()
    uptime = time.monotonic() - _start_time
    overdue = []
    job_intervals = {
        "integrity":          settings.integrity_interval_seconds,
        "secret_scan":        settings.secret_scan_interval_seconds,
        "process_check":      settings.process_check_interval_seconds,
        "claude_audit":       settings.claude_audit_interval_seconds,
        "yara_scan":          settings.yara_scan_interval_seconds,
        "persistence_check":  settings.persistence_check_interval_seconds,
        "auth_monitor":       settings.auth_monitor_interval_seconds,
    }
    for job_key, interval in job_intervals.items():
        last = last_runs.get(job_key)
        if last is None:
            if uptime > interval * 2:
                overdue.append(job_key)
        else:
            elapsed = (now - last).total_seconds()
            if elapsed > interval * 2:
                overdue.append(job_key)

    status = "degraded" if overdue else "ok"
    return HealthResponse(
        status=status,
        uptime_seconds=round(uptime, 1),
        last_integrity_check=last_runs["integrity"],
        last_secret_scan=last_runs["secret_scan"],
        last_process_check=last_runs["process_check"],
        last_yara_scan=last_runs["yara_scan"],
        total_alerts=total,
        unacknowledged_alerts=unacked,
        overdue_jobs=overdue,
    )


# ── Live dashboard (no auth — localhost only, read-only view) ─────────────────

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard():
    """
    Self-contained live dashboard. Polls /dashboard-data every 30s.
    Open at http://127.0.0.1:8765/dashboard
    """
    return HTMLResponse(_DASHBOARD_HTML)


@app.get("/dashboard-data")
async def dashboard_data():
    """
    Unauthenticated read-only summary for the dashboard.
    Returns no raw secret values — only titles, severities, categories.
    """
    total = await storage.count_alerts()
    unacked = await storage.count_alerts(unacknowledged_only=True)
    recent = await storage.get_alerts(unacknowledged_only=True, limit=50)
    all_recent = await storage.get_alerts(limit=50)

    # Pull next_run_time from APScheduler for each job
    sched = get_scheduler()
    job_id_map = {
        "integrity": "integrity_check",
        "secret_scan": "secret_scan",
        "process_check": "process_check",
        "yara_scan": "yara_scan",
    }
    next_run_times: dict = {}
    for lr_key, job_id in job_id_map.items():
        job = sched.get_job(job_id)
        if job and job.next_run_time:
            next_run_times[lr_key] = job.next_run_time.isoformat()
        else:
            next_run_times[lr_key] = None

    # Reuse overdue logic from /health
    now_dt = datetime.utcnow()
    uptime_s = time.monotonic() - _start_time
    job_intervals_map = {
        "integrity":         settings.integrity_interval_seconds,
        "secret_scan":       settings.secret_scan_interval_seconds,
        "process_check":     settings.process_check_interval_seconds,
        "claude_audit":      settings.claude_audit_interval_seconds,
        "yara_scan":         settings.yara_scan_interval_seconds,
        "persistence_check": settings.persistence_check_interval_seconds,
        "auth_monitor":      settings.auth_monitor_interval_seconds,
    }
    overdue_jobs = []
    for jk, iv in job_intervals_map.items():
        last = last_runs.get(jk)
        if last is None:
            if uptime_s > iv * 2:
                overdue_jobs.append(jk)
        elif (now_dt - last).total_seconds() > iv * 2:
            overdue_jobs.append(jk)

    # Alert trend (last 24h by severity)
    trend_24h = await storage.get_alert_trend(hours=24)

    # Windows companion heartbeat status
    hb_val = await storage.get_state(_WINDOWS_HEARTBEAT_KEY)
    if not hb_val:
        windows_hb = {"status": "never", "last_heartbeat": None, "stale": True}
    else:
        try:
            hb_last = datetime.fromisoformat(hb_val)
            hb_stale = (now_dt - hb_last).total_seconds() > _WINDOWS_HEARTBEAT_STALE_HOURS * 3600
            windows_hb = {"status": "stale" if hb_stale else "ok", "last_heartbeat": hb_val, "stale": hb_stale}
        except ValueError:
            windows_hb = {"status": "error", "last_heartbeat": hb_val, "stale": True}

    return {
        "status": "degraded" if overdue_jobs else "ok",
        "uptime_seconds": round(uptime_s, 1),
        "last_runs": {k: (v.isoformat() if v else None) for k, v in last_runs.items()},
        "next_run_times": next_run_times,
        "overdue_jobs": overdue_jobs,
        "windows_heartbeat": windows_hb,
        "trend_24h": trend_24h,
        "total_alerts": total,
        "unacknowledged_alerts": unacked,
        "scan_intervals": {
            "integrity":         settings.integrity_interval_seconds,
            "secret_scan":       settings.secret_scan_interval_seconds,
            "process_check":     settings.process_check_interval_seconds,
            "claude_audit":      settings.claude_audit_interval_seconds,
            "yara_scan":         settings.yara_scan_interval_seconds,
            "persistence_check": settings.persistence_check_interval_seconds,
            "auth_monitor":      settings.auth_monitor_interval_seconds,
        },
        "unacked_alerts": [
            {
                "id": a.id,
                "ts": a.ts.isoformat(),
                "severity": a.severity.value,
                "category": a.category.value,
                "title": a.title,
                "detail": a.detail,
                "ai_classification": a.ai_classification,
                "ai_reasoning": a.ai_reasoning,
                "suppressed_until": a.suppressed_until.isoformat() if a.suppressed_until else None,
            }
            for a in recent
            if not (a.suppressed_until and a.suppressed_until > now_dt)
        ],
        "recent_all": [
            {
                "id": a.id,
                "ts": a.ts.isoformat(),
                "severity": a.severity.value,
                "category": a.category.value,
                "title": a.title,
                "acknowledged": a.acknowledged,
            }
            for a in all_recent
        ],
    }


# ── Alerts ────────────────────────────────────────────────────────────────────

@app.get("/alerts", dependencies=[Depends(_verify_token)])
async def list_alerts(
    unacked_only: bool = False,
    category: Optional[AlertCategory] = None,
    severity: Optional[Severity] = None,
    limit: int = 100,
) -> List[Alert]:
    return await storage.get_alerts(
        unacknowledged_only=unacked_only,
        category=category,
        severity=severity,
        limit=limit,
    )


@app.post("/alerts/ack", dependencies=[Depends(_verify_token)])
async def ack_alerts(req: AlertAckRequest) -> dict:
    await storage.acknowledge_alerts(req.alert_ids)
    return {"acknowledged": len(req.alert_ids)}


@app.post("/alerts/suppress", dependencies=[Depends(_verify_token)])
async def suppress_alerts(req: AlertSuppressRequest) -> dict:
    from datetime import timedelta
    until = datetime.utcnow() + timedelta(hours=req.hours)
    await storage.suppress_alerts(req.alert_ids, until)
    return {"suppressed": len(req.alert_ids), "until": until.isoformat()}


@app.post("/alerts/ack-all", dependencies=[Depends(_verify_token)])
async def ack_all_alerts() -> dict:
    count = await storage.acknowledge_all_alerts()
    return {"acknowledged": count}


@app.get("/history")
async def history_data(
    search: Optional[str] = None,
    severity: Optional[Severity] = None,
    category: Optional[AlertCategory] = None,
    limit: int = 50,
):
    """Unauthenticated history endpoint with search and pagination support."""
    limit = min(limit, 500)  # cap at 500 to avoid huge payloads
    alerts = await storage.get_alerts(
        search=search,
        severity=severity,
        category=category,
        limit=limit,
    )
    total = await storage.count_alerts()
    return {
        "total_alerts": total,
        "returned": len(alerts),
        "limit": limit,
        "alerts": [
            {
                "id": a.id,
                "ts": a.ts.isoformat(),
                "severity": a.severity.value,
                "category": a.category.value,
                "title": a.title,
                "acknowledged": a.acknowledged,
            }
            for a in alerts
        ],
    }


# ── Scans ─────────────────────────────────────────────────────────────────────

@app.post("/scan/{job}", dependencies=[Depends(_verify_token)])
async def trigger_scan(job: str, req: Optional[ScanRequest] = None) -> ScanJobResult:
    if job not in JOB_MAP and job != "full":
        raise HTTPException(status_code=404, detail=f"Unknown job: {job}. Valid: {list(JOB_MAP)} + full")

    started = datetime.utcnow()
    result = ScanJobResult(job=job, started_at=started)
    jobs = list(JOB_MAP.values()) if job == "full" else [JOB_MAP[job]]

    total_alerts = 0
    try:
        for j in jobs:
            n = await j()
            if isinstance(n, int):
                total_alerts += n
        result.status = "completed"
        result.alerts_raised = total_alerts
        result.finished_at = datetime.utcnow()
    except Exception as e:
        result.status = "failed"
        result.error = str(e)
        logger.error("On-demand scan %s failed: %s", job, e)

    return result


@app.get("/alerts/daily-counts")
async def daily_counts(days: int = 7):
    """Per-day per-category alert counts for the last N days."""
    days = min(days, 30)
    rows = await storage.get_daily_counts(days=days)
    trend_1h = await storage.get_alert_trend(hours=1)
    trend_24h = await storage.get_alert_trend(hours=24)
    return {"daily": rows, "trend_1h": trend_1h, "trend_24h": trend_24h}


@app.get("/alerts/{alert_id}")
async def get_alert(alert_id: int):
    """Fetch full detail for a single alert (for history row expand)."""
    alert = await storage.get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {
        "id": alert.id,
        "ts": alert.ts.isoformat(),
        "severity": alert.severity.value,
        "category": alert.category.value,
        "title": alert.title,
        "detail": alert.detail,
        "ai_classification": alert.ai_classification,
        "ai_reasoning": alert.ai_reasoning,
        "acknowledged": alert.acknowledged,
    }


@app.post("/db/purge", dependencies=[Depends(_verify_token)])
async def trigger_purge() -> dict:
    """Immediately purge acknowledged alerts older than the configured retention period."""
    deleted = await storage.purge_old_alerts(settings.alert_retention_days)
    return {"deleted": deleted, "retention_days": settings.alert_retention_days}


@app.get("/scan-history")
async def scan_history(limit: int = 50) -> dict:
    """Recent scan job runs — no auth required (read-only, no secrets)."""
    limit = min(limit, 200)
    jobs = await storage.get_scan_jobs(limit=limit)
    return {"jobs": jobs}


@app.get("/baseline/refresh", dependencies=[Depends(_verify_token)])
async def refresh_baseline() -> dict:
    await run_integrity_check(_raise_alert, seed_only=True)
    baseline = await storage.get_baseline()
    return {"status": "reseeded", "files": len(baseline)}


# ── Windows companion heartbeat ──────────────────────────────────────────────

_WINDOWS_HEARTBEAT_KEY = "windows_companion.last_heartbeat"
_WINDOWS_HEARTBEAT_STALE_HOURS = 2


@app.post("/heartbeat/windows", dependencies=[Depends(_verify_token)])
async def windows_heartbeat() -> dict:
    """Called by windows-scan.ps1 on each run to confirm the companion is alive."""
    ts = datetime.utcnow().isoformat()
    await storage.set_state(_WINDOWS_HEARTBEAT_KEY, ts)
    return {"recorded": ts}


@app.get("/heartbeat/windows")
async def windows_heartbeat_status() -> dict:
    """Dashboard-readable — no auth required (only exposes a timestamp)."""
    val = await storage.get_state(_WINDOWS_HEARTBEAT_KEY)
    if not val:
        return {"status": "never", "last_heartbeat": None, "stale": True}
    try:
        last = datetime.fromisoformat(val)
        stale = (datetime.utcnow() - last).total_seconds() > _WINDOWS_HEARTBEAT_STALE_HOURS * 3600
        return {"status": "stale" if stale else "ok", "last_heartbeat": val, "stale": stale}
    except ValueError:
        return {"status": "error", "last_heartbeat": val, "stale": True}


# ── Windows companion ingestion ───────────────────────────────────────────────

@app.post("/windows-scan", dependencies=[Depends(_verify_token)])
async def ingest_windows_scan(payload: Dict[str, Any]) -> dict:
    """
    Receives findings from the PowerShell windows-scan.ps1 companion script.
    Fires one summary toast at the end — not a toast per finding.
    """
    findings = payload.get("findings", [])
    ingested = 0
    highest: Optional[Severity] = None
    _sev_order = [Severity.info, Severity.low, Severity.medium, Severity.high, Severity.critical]

    for f in findings:
        try:
            sev_map = {"critical": Severity.critical, "high": Severity.high,
                       "medium": Severity.medium, "low": Severity.low, "info": Severity.info}
            sev = sev_map.get(f.get("severity", "medium").lower(), Severity.medium)
            alert = Alert(
                severity=sev,
                category=AlertCategory.process,
                title=f"[Windows] {f.get('title', 'Finding')}",
                detail=f.get("detail", ""),
                raw=f,
            )
            # Dedup: skip if we raised this exact Windows finding title in the last 24h
            already = await storage.windows_finding_exists(alert.title)
            if already:
                continue
            # Save + log only — no per-finding toast
            alert = await triage_alert(alert)
            await storage.save_alert(alert)
            await notifier.notify(alert)
            ingested += 1
            if highest is None or _sev_order.index(sev) > _sev_order.index(highest):
                highest = sev
        except Exception as e:
            logger.warning("Failed to ingest Windows finding: %s", e)

    # One summary toast for the whole Windows scan batch
    if ingested > 0 and highest is not None:
        await notifier.notify_scan_summary("Windows Scan", ingested, highest.value)

    logger.info("Windows scan ingested: %d findings", ingested)
    return {"ingested": ingested, "ts": datetime.utcnow().isoformat()}


# ── Oneshot entrypoint ────────────────────────────────────────────────────────

async def _oneshot(job_name: str) -> None:
    await storage.init_db()
    if job_name not in JOB_MAP:
        print(f"Unknown job '{job_name}'. Valid: {list(JOB_MAP)}", file=sys.stderr)
        sys.exit(1)
    await JOB_MAP[job_name]()


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "oneshot":
        job = sys.argv[2] if len(sys.argv) > 2 else "integrity"
        asyncio.run(_oneshot(job))
    else:
        uvicorn.run("app.main:app", host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()


# ── Dashboard HTML (self-contained, polls /dashboard-data every 30s) ──────────

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>host-sentry</title>
<style>
  :root {
    --bg:#0d1117;--surface:#161b22;--surface2:#1c2128;--border:#30363d;
    --text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;
    --critical:#ff7b72;--high:#f0883e;--medium:#d29922;--low:#3fb950;--info:#58a6ff;
    --green:#3fb950;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;font-size:14px;line-height:1.6}
  .header{background:var(--surface);border-bottom:1px solid var(--border);padding:16px 28px;display:flex;align-items:center;gap:12px;position:sticky;top:0;z-index:100}
  .logo{font-size:18px;font-weight:700}
  .logo span{color:var(--accent)}
  .status-dot{width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 6px var(--green);flex-shrink:0}
  .status-dot.dead{background:#ff7b72;box-shadow:0 0 6px #ff7b72}
  .last-update{color:var(--muted);font-size:12px;margin-left:auto}
  .main{max-width:1100px;margin:0 auto;padding:24px}
  /* Summary cards */
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:28px}
  .card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px;text-align:center}
  .card .num{font-size:32px;font-weight:700;line-height:1}
  .card .lbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;margin-top:4px}
  .card.red .num{color:var(--critical)}
  .card.orange .num{color:var(--high)}
  .card.yellow .num{color:var(--medium)}
  .card.green .num{color:var(--green)}
  /* Scan status */
  .scans{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin-bottom:28px}
  .scan{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
  .scan-name{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);margin-bottom:4px}
  .scan-time{font-size:12px;color:var(--text)}
  .scan-next{font-size:11px;color:var(--muted);margin-top:2px}
  .scan-badge{display:inline-block;padding:1px 7px;border-radius:10px;font-size:10px;font-weight:600;text-transform:uppercase}
  .ok{background:rgba(63,185,80,.15);color:var(--green);border:1px solid rgba(63,185,80,.3)}
  .overdue{background:rgba(210,153,34,.15);color:var(--medium);border:1px solid rgba(210,153,34,.3)}
  .never{background:rgba(139,148,158,.15);color:var(--muted);border:1px solid rgba(139,148,158,.3)}
  /* Section headings */
  h2{font-size:14px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:12px;display:flex;align-items:center;gap:8px}
  h2 .count{background:var(--surface2);border:1px solid var(--border);border-radius:10px;padding:0 7px;font-size:11px;color:var(--text)}
  /* Alert table */
  .alert-wrap{background:var(--surface);border:1px solid var(--border);border-radius:8px;overflow:hidden;margin-bottom:28px}
  .alert-row{display:grid;grid-template-columns:80px 90px 110px 1fr 90px 36px;gap:8px;padding:10px 14px;border-bottom:1px solid var(--border);align-items:start;cursor:pointer}
  .alert-row:last-child{border-bottom:none}
  .alert-row:hover{background:var(--surface2)}
  .alert-row.header{background:var(--surface2);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);cursor:default}
  .ack-btn{background:none;border:1px solid var(--border);border-radius:4px;color:var(--muted);cursor:pointer;font-size:13px;padding:2px 6px;line-height:1;transition:all .15s}
  .ack-btn:hover{border-color:var(--green);color:var(--green);background:rgba(63,185,80,.1)}
  /* API key modal */
  .modal-bg{display:none;position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:200;align-items:center;justify-content:center}
  .modal-bg.show{display:flex}
  .modal{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:24px;width:360px}
  .modal h3{font-size:14px;font-weight:600;margin-bottom:8px}
  .modal p{font-size:12px;color:var(--muted);margin-bottom:14px;line-height:1.6}
  .modal input{width:100%;background:var(--bg);border:1px solid var(--border);color:var(--text);padding:8px 10px;border-radius:6px;font-size:12px;font-family:monospace;margin-bottom:12px}
  .modal-btns{display:flex;gap:8px;justify-content:flex-end}
  .alert-title{font-size:13px;color:var(--text)}
  .alert-detail{font-size:12px;color:var(--muted);white-space:pre-wrap;grid-column:1/-1;padding:8px 0 4px;display:none}
  .alert-row.open .alert-detail{display:block}
  .alert-ts{font-size:11px;color:var(--muted)}
  .badge{display:inline-block;padding:1px 7px;border-radius:10px;font-size:10px;font-weight:600;text-transform:uppercase}
  .critical{background:rgba(255,123,114,.15);color:var(--critical);border:1px solid rgba(255,123,114,.3)}
  .high{background:rgba(240,136,62,.15);color:var(--high);border:1px solid rgba(240,136,62,.3)}
  .medium{background:rgba(210,153,34,.15);color:var(--medium);border:1px solid rgba(210,153,34,.3)}
  .low{background:rgba(63,185,80,.15);color:var(--low);border:1px solid rgba(63,185,80,.3)}
  .info{background:rgba(88,166,255,.15);color:var(--info);border:1px solid rgba(88,166,255,.3)}
  .cat{background:var(--surface2);color:var(--muted);border:1px solid var(--border)}
  .acked{opacity:.45}
  /* Empty state */
  .empty{padding:40px;text-align:center;color:var(--muted);font-size:13px}
  .empty .icon{font-size:32px;margin-bottom:8px}
  /* Controls */
  .controls{display:flex;gap:8px;margin-bottom:16px;align-items:center;flex-wrap:wrap}
  .btn{padding:6px 14px;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer;border:1px solid var(--border);background:var(--surface);color:var(--text)}
  .btn:hover{background:var(--surface2)}
  .btn.primary{background:var(--accent);border-color:var(--accent);color:#000}
  .btn.primary:hover{opacity:.85}
  select{background:var(--surface);border:1px solid var(--border);color:var(--text);padding:5px 10px;border-radius:6px;font-size:12px}
  .spacer{flex:1}
  /* Windows section */
  .windows-note{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:28px;color:var(--muted);font-size:13px;line-height:1.7}
  .windows-note code{background:var(--surface2);padding:1px 5px;border-radius:4px;font-size:11px;color:#c9d1d9;font-family:monospace}
  .windows-note pre{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:10px 12px;font-size:11px;color:#c9d1d9;font-family:monospace;overflow-x:auto;margin-top:8px;line-height:1.6}
  /* Trend badge */
  .trend{font-size:11px;color:var(--muted);margin-top:4px}
  .trend .up{color:var(--critical)}
  .trend .ok{color:var(--green)}
  /* Suppress button */
  .sup-btn{background:none;border:1px solid var(--border);border-radius:4px;color:var(--muted);cursor:pointer;font-size:11px;padding:2px 6px;line-height:1;transition:all .15s;margin-left:4px}
  .sup-btn:hover{border-color:var(--medium);color:var(--medium);background:rgba(210,153,34,.1)}
  /* Mini bar chart in scan tiles */
  .mini-bars{display:flex;align-items:flex-end;gap:2px;height:28px;margin-top:6px}
  .mini-bar{flex:1;min-width:4px;border-radius:2px 2px 0 0;background:var(--accent);opacity:.6;transition:opacity .2s}
  .mini-bar:hover{opacity:1}
  .mini-bar-wrap{position:relative;display:flex;flex-direction:column;align-items:center;flex:1}
  .mini-bar-label{font-size:8px;color:var(--muted);margin-top:2px;white-space:nowrap}
  /* History detail loading */
  .detail-loading{color:var(--muted);font-size:12px;font-style:italic}
</style>
</head>
<body>

<div class="header">
  <div class="logo">host-<span>sentry</span></div>
  <div class="status-dot" id="dot"></div>
  <span id="status-text" style="font-size:12px;color:var(--muted)">connecting...</span>
  <div class="last-update" id="last-update"></div>
  <button class="btn" id="key-btn" onclick="showKeyModal()" title="Set API key for acknowledge">🔑</button>
</div>

<!-- API key modal -->
<div class="modal-bg" id="key-modal">
  <div class="modal">
    <h3>API Key</h3>
    <p>Required to acknowledge alerts. Stored in your browser's localStorage — never sent anywhere except your local host-sentry API on 127.0.0.1:8765.</p>
    <input type="password" id="key-input" placeholder="Paste API_SECRET_KEY from .env" />
    <div class="modal-btns">
      <button class="btn" onclick="closeKeyModal()">Cancel</button>
      <button class="btn primary" onclick="saveKey()">Save</button>
    </div>
  </div>
</div>

<div class="main">

  <!-- Summary cards -->
  <div class="cards" id="cards">
    <div class="card"><div class="num" id="c-unacked">—</div><div class="lbl">Unacknowledged</div></div>
    <div class="card red"><div class="num" id="c-critical">—</div><div class="lbl">Critical</div><div class="trend" id="t-critical"></div></div>
    <div class="card orange"><div class="num" id="c-high">—</div><div class="lbl">High</div><div class="trend" id="t-high"></div></div>
    <div class="card green"><div class="num" id="c-uptime">—</div><div class="lbl">Uptime (hrs)</div><div class="trend" id="t-windows"></div></div>
  </div>

  <!-- Scan status -->
  <h2>Scan Status</h2>
  <div class="scans" id="scans"></div>

  <!-- Unacknowledged alerts -->
  <div class="controls">
    <h2 style="margin:0">Active Alerts <span class="count" id="unacked-count">0</span></h2>
    <div class="spacer"></div>
    <select id="filter-sev" onchange="render()">
      <option value="">All severities</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
    </select>
    <select id="filter-cat" onchange="render()">
      <option value="">All categories</option>
      <option value="integrity">Integrity</option>
      <option value="secret">Secret</option>
      <option value="process">Process</option>
      <option value="claude_audit">Claude Audit</option>
      <option value="yara">YARA</option>
      <option value="persistence">Persistence</option>
      <option value="auth">Auth</option>
    </select>
    <button class="btn" onclick="suppressSelected()" title="Suppress selected for 24h">⏸ Suppress 24h</button>
    <button class="btn" onclick="ackAll()" title="Acknowledge all visible alerts">✓ Ack All</button>
  </div>

  <div class="alert-wrap" id="unacked-table"></div>

  <!-- Recent history -->
  <div class="controls" style="margin-bottom:10px">
    <h2 style="margin:0">Recent History <span class="count" id="history-count">0</span></h2>
    <div class="spacer"></div>
    <input type="text" id="history-search" placeholder="Search title or detail…"
      style="background:var(--surface);border:1px solid var(--border);color:var(--text);padding:5px 10px;border-radius:6px;font-size:12px;width:200px"
      oninput="onHistorySearch()" />
    <select id="history-filter-sev" onchange="fetchHistory()">
      <option value="">All severities</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
    </select>
    <select id="history-filter-cat" onchange="fetchHistory()">
      <option value="">All categories</option>
      <option value="integrity">Integrity</option>
      <option value="secret">Secret</option>
      <option value="process">Process</option>
      <option value="claude_audit">Claude Audit</option>
      <option value="yara">YARA</option>
    </select>
  </div>
  <div id="history-table-wrap">
  <div class="alert-wrap" id="history-table"></div>
  <div style="text-align:center;margin-top:10px;margin-bottom:28px" id="history-more-wrap">
    <button class="btn" id="history-more-btn" onclick="loadMoreHistory()" style="display:none">Load More</button>
  </div>

  <!-- Maintenance -->
  <div class="controls" style="margin-bottom:28px">
    <h2 style="margin:0">Maintenance</h2>
    <div class="spacer"></div>
    <button class="btn" onclick="runPurge()" id="purge-btn" title="Delete acknowledged alerts older than 30 days">🗑 Purge Old Alerts</button>
  </div>

  <!-- Windows section -->
  <h2>Windows Host</h2>
  <div class="windows-note">
    <strong style="color:var(--text)">Automatic Windows scanning is enabled</strong> via a PowerShell companion script
    (<code>scripts/windows-scan.ps1</code>) scheduled hourly via Windows Task Scheduler.
    It checks Defender, listening ports, scheduled tasks, startup items, local admins, and WSL config,
    then POSTs findings here. Windows alerts appear in the Active Alerts table above tagged
    <span class="badge cat">[Windows]</span>.<br><br>
    To import the scheduled task (run once from Windows PowerShell):<br>
    <pre>schtasks /Create /XML "C:\\Users\\dfaridhtu\\projects\\host-sentry\\windows-scan-task.xml" /TN "host-sentry-windows-scan"</pre>
    To run manually from Windows PowerShell:<br>
    <pre>powershell.exe -ExecutionPolicy Bypass -File "C:\\Users\\dfaridhtu\\projects\\host-sentry\\scripts\\windows-scan.ps1"</pre>
  </div>

</div>

<script>
let _data = null;
let _dailyCounts = null;

const SCAN_LABELS = {
  integrity: 'Integrity',
  secret_scan: 'Secrets',
  process_check: 'Process',
  claude_audit: 'Claude Audit',
  yara_scan: 'YARA',
  persistence_check: 'Persistence',
  auth_monitor: 'Auth'
};

async function poll() {
  try {
    const [r, r2] = await Promise.all([
      fetch('/dashboard-data'),
      fetch('/alerts/daily-counts?days=7'),
    ]);
    if (!r.ok) throw new Error(r.status);
    _data = await r.json();
    if (r2.ok) _dailyCounts = await r2.json();
    const degraded = _data.status === 'degraded';
    document.getElementById('dot').className = 'status-dot' + (degraded ? ' dead' : '');
    document.getElementById('status-text').textContent = degraded ? 'degraded — ' + (_data.overdue_jobs||[]).join(', ') : 'running';
    document.getElementById('last-update').textContent = 'Last update: ' + new Date().toLocaleTimeString();
    updateCards();
    updateScans();
    render();
  } catch(e) {
    document.getElementById('dot').className = 'status-dot dead';
    document.getElementById('status-text').textContent = 'unreachable — is host-sentry running?';
  }
}

function updateCards() {
  const d = _data;
  const unacked = d.unacked_alerts || [];
  const bySev = s => unacked.filter(a => a.severity === s).length;
  document.getElementById('c-unacked').textContent = d.unacknowledged_alerts;
  document.getElementById('c-critical').textContent = bySev('critical');
  document.getElementById('c-high').textContent = bySev('high');
  document.getElementById('c-uptime').textContent = (d.uptime_seconds / 3600).toFixed(1);
  // Colour unacked card
  const card = document.getElementById('c-unacked').parentElement;
  card.className = 'card' + (d.unacknowledged_alerts > 0 ? ' red' : ' green');
  // Trend badges (24h counts)
  const t = d.trend_24h || {};
  const showTrend = (elId, sev) => {
    const n = t[sev] || 0;
    const el = document.getElementById(elId);
    if (!el) return;
    el.innerHTML = n > 0
      ? `<span class="up">+${n} in 24h</span>`
      : `<span class="ok">None in 24h</span>`;
  };
  showTrend('t-critical', 'critical');
  showTrend('t-high', 'high');
  // Windows heartbeat in uptime card
  const hb = d.windows_heartbeat || {};
  const twEl = document.getElementById('t-windows');
  if (twEl) {
    if (hb.status === 'ok') twEl.innerHTML = '<span class="ok">Win companion OK</span>';
    else if (hb.status === 'never') twEl.innerHTML = '<span class="up">Win companion: never</span>';
    else twEl.innerHTML = '<span class="up">Win companion stale</span>';
  }
}

function buildMiniChart(categoryKey) {
  if (!_dailyCounts) return '';
  const daily = _dailyCounts.daily || [];
  // Get last 7 days date strings
  const days = [];
  for (let i = 6; i >= 0; i--) {
    const d = new Date(Date.now() - i * 86400000);
    days.push(d.toISOString().slice(0, 10));
  }
  // Map category keys to alert category values
  const catMap = {
    integrity: 'integrity', secret_scan: 'secret', process_check: 'process',
    claude_audit: 'claude_audit', yara_scan: 'yara',
    persistence_check: 'process', auth_monitor: 'process',
  };
  const cat = catMap[categoryKey] || categoryKey;
  const counts = days.map(day => {
    const row = daily.find(r => r.date === day && r.category === cat);
    return row ? row.count : 0;
  });
  const maxCount = Math.max(...counts, 1);
  const bars = counts.map((c, i) => {
    const h = Math.max(3, Math.round((c / maxCount) * 24));
    const dayShort = days[i].slice(5); // MM-DD
    const col = c === 0 ? 'var(--border)' : 'var(--accent)';
    return `<div class="mini-bar-wrap" title="${dayShort}: ${c}"><div class="mini-bar" style="height:${h}px;background:${col}"></div><div class="mini-bar-label">${dayShort.slice(3)}</div></div>`;
  }).join('');
  return `<div class="mini-bars">${bars}</div>`;
}

function updateScans() {
  const lr = _data.last_runs || {};
  const intervals = _data.scan_intervals || {};
  const nrt = _data.next_run_times || {};
  const overdue = _data.overdue_jobs || [];
  const html = Object.entries(SCAN_LABELS).map(([key, label]) => {
    const ts = lr[key];
    const interval = intervals[key] || 3600;
    let badge, timeStr, nextStr;
    if (!ts) {
      badge = '<span class="badge never">Not yet run</span>';
      timeStr = '—';
      const nrtTs = nrt[key];
      if (nrtTs) {
        const secUntil = Math.max(0, (new Date(nrtTs) - Date.now()) / 1000);
        nextStr = 'Next in ~' + (secUntil < 60 ? Math.round(secUntil) + 's' : Math.round(secUntil/60) + 'm');
      } else {
        nextStr = 'Scheduled';
      }
    } else {
      const dt = new Date(ts + 'Z');
      const age = (Date.now() - dt) / 1000;
      const isOverdue = overdue.includes(key);
      badge = isOverdue
        ? '<span class="badge overdue">Overdue</span>'
        : '<span class="badge ok">OK</span>';
      timeStr = dt.toLocaleString();
      const nextSec = Math.max(0, interval - age);
      nextStr = 'Next in ~' + (nextSec < 60 ? Math.round(nextSec) + 's' : Math.round(nextSec/60) + 'm');
    }
    const chart = buildMiniChart(key);
    return `<div class="scan"><div class="scan-name">${label} ${badge}</div><div class="scan-time">${timeStr}</div><div class="scan-next">${nextStr} (every ${Math.round(interval/60)}m)</div>${chart}</div>`;
  }).join('');
  document.getElementById('scans').innerHTML = html;
}

function render() {
  if (!_data) return;
  const sevFilter = document.getElementById('filter-sev').value;
  const catFilter = document.getElementById('filter-cat').value;

  let unacked = (_data.unacked_alerts || []).filter(a =>
    (!sevFilter || a.severity === sevFilter) &&
    (!catFilter || a.category === catFilter)
  );
  document.getElementById('unacked-count').textContent = unacked.length;
  document.getElementById('unacked-table').innerHTML = unacked.length === 0
    ? '<div class="empty"><div class="icon">✓</div>No active alerts</div>'
    : renderAlertTable(unacked, false);

  // Only render history from poll data if no active search/filter
  const searchActive = document.getElementById('history-search').value.trim() ||
    document.getElementById('history-filter-sev').value ||
    document.getElementById('history-filter-cat').value;
  if (!searchActive) {
    const history = _data.recent_all || [];
    document.getElementById('history-count').textContent = history.length;
    document.getElementById('history-table').innerHTML = history.length === 0
      ? '<div class="empty">No recent alerts</div>'
      : renderAlertTable(history, true);
    document.getElementById('history-more-btn').style.display = 'inline-block';
  }
}

let _historyLimit = 50;
let _historyDebounce = null;

function onHistorySearch() {
  clearTimeout(_historyDebounce);
  _historyLimit = 50;
  _historyDebounce = setTimeout(fetchHistory, 300);
}

async function fetchHistory() {
  const search = document.getElementById('history-search').value.trim();
  const sev = document.getElementById('history-filter-sev').value;
  const cat = document.getElementById('history-filter-cat').value;

  const params = new URLSearchParams({ limit: _historyLimit });
  if (search) params.set('search', search);
  if (sev) params.set('severity', sev);
  if (cat) params.set('category', cat);

  try {
    const r = await fetch('/history?' + params.toString());
    const data = await r.json();
    const alerts = data.alerts || [];
    document.getElementById('history-count').textContent = alerts.length + (alerts.length < data.total_alerts ? '+' : '');
    document.getElementById('history-table').innerHTML = alerts.length === 0
      ? '<div class="empty">No matching alerts</div>'
      : renderAlertTable(alerts, true);
    const moreBtn = document.getElementById('history-more-btn');
    moreBtn.style.display = alerts.length >= _historyLimit ? 'inline-block' : 'none';
  } catch(e) { console.error('History fetch failed:', e); }
}

function loadMoreHistory() {
  _historyLimit += 50;
  fetchHistory();
}

function buildAiBlock(a) {
  if (!a.ai_reasoning) return '';
  const lines = a.ai_reasoning.replace(/</g,'&lt;');
  const isChain = a.ai_reasoning.includes('Chain:');
  return `<div style="margin-top:8px;padding:8px 10px;background:var(--surface2);border-left:3px solid ${isChain ? 'var(--critical)' : 'var(--accent)'};border-radius:0 4px 4px 0;font-size:12px;color:var(--muted);white-space:pre-wrap">`
    + `<span style="font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:${isChain ? 'var(--critical)' : 'var(--accent)'}">AI Triage${isChain ? ' ⚠ Chain Detected' : ''}</span>\n`
    + lines + `</div>`;
}

// For history rows: lazy-fetch detail on first expand
async function toggleHistoryRow(id, el) {
  el.classList.toggle('open');
  if (!el.classList.contains('open')) return;
  const detailEl = el.querySelector('.alert-detail');
  if (detailEl && detailEl.dataset.loaded) return;
  if (detailEl) {
    detailEl.innerHTML = '<span class="detail-loading">Loading…</span>';
    try {
      const r = await fetch('/alerts/' + id);
      if (!r.ok) { detailEl.textContent = 'Failed to load detail.'; return; }
      const a = await r.json();
      const detail = a.detail ? a.detail.replace(/</g,'&lt;') : '';
      detailEl.innerHTML = detail + buildAiBlock(a);
      detailEl.dataset.loaded = '1';
    } catch(e) { detailEl.textContent = 'Error loading detail.'; }
  }
}

function renderAlertTable(alerts, isHistory) {
  const rows = alerts.map(a => {
    const ts = new Date(a.ts + 'Z').toLocaleString();
    const ackClass = (isHistory && a.acknowledged) ? ' acked' : '';
    const suppressed = a.suppressed_until && new Date(a.suppressed_until + 'Z') > new Date();
    const ai = a.ai_classification ? `<br><em style="color:var(--accent);font-size:11px">AI: ${a.ai_classification}</em>` : '';
    const supNote = suppressed ? `<br><em style="color:var(--medium);font-size:10px">suppressed until ${new Date(a.suppressed_until+'Z').toLocaleTimeString()}</em>` : '';

    let detailContent, clickHandler;
    if (isHistory) {
      // History: detail lazy-loaded on expand
      detailContent = '';
      clickHandler = `onclick="toggleHistoryRow(${a.id}, this)"`;
    } else {
      const detail = a.detail ? a.detail.replace(/</g,'&lt;') : '';
      detailContent = detail + buildAiBlock(a);
      clickHandler = `onclick="this.classList.toggle('open')"`;
    }

    const ackBtn = !isHistory
      ? `<button class="ack-btn" onclick="event.stopPropagation();ackAlert(${a.id})" title="Acknowledge">✓</button><button class="sup-btn" onclick="event.stopPropagation();suppressAlert(${a.id})" title="Suppress 24h">⏸</button>`
      : `<span></span>`;

    return `<div class="alert-row${ackClass}" id="row-${a.id}" ${clickHandler}>
      <span class="alert-ts">${ts.split(',')[1]?.trim() || ts}</span>
      <span><span class="badge ${a.severity}">${a.severity}</span></span>
      <span><span class="badge cat">${a.category}</span></span>
      <span class="alert-title">${a.title}${ai}${supNote}</span>
      <span class="alert-ts">${ts.split(',')[0]}</span>
      ${ackBtn}
      <div class="alert-detail">${detailContent}</div>
    </div>`;
  });
  return `<div class="alert-row header"><span>Time</span><span>Severity</span><span>Category</span><span>Title</span><span>Date</span><span></span></div>${rows.join('')}`;
}

// ── API key management ─────────────────────────────────────────────────────
function getKey() { return localStorage.getItem('hs_api_key') || ''; }
function showKeyModal() {
  document.getElementById('key-input').value = getKey();
  document.getElementById('key-modal').classList.add('show');
  document.getElementById('key-input').focus();
}
function closeKeyModal() { document.getElementById('key-modal').classList.remove('show'); }
function saveKey() {
  const v = document.getElementById('key-input').value.trim();
  if (v) localStorage.setItem('hs_api_key', v);
  closeKeyModal();
  updateKeyBtn();
}
function updateKeyBtn() {
  const btn = document.getElementById('key-btn');
  btn.title = getKey() ? 'API key set — click to change' : 'Set API key for acknowledge';
  btn.style.opacity = getKey() ? '1' : '0.5';
}

// ── Acknowledge ────────────────────────────────────────────────────────────
async function ackAlert(id) {
  const key = getKey();
  if (!key) { showKeyModal(); return; }
  try {
    const r = await fetch('/alerts/ack', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_ids: [id] })
    });
    if (r.status === 401) { alert('API key incorrect — click 🔑 to update it.'); return; }
    // Remove the row immediately without waiting for poll
    const row = document.getElementById('row-' + id);
    if (row) row.remove();
    // Update unacked count in cards
    const cur = parseInt(document.getElementById('c-unacked').textContent) || 0;
    if (cur > 0) document.getElementById('c-unacked').textContent = cur - 1;
    document.getElementById('unacked-count').textContent =
      Math.max(0, parseInt(document.getElementById('unacked-count').textContent) - 1);
  } catch(e) { console.error('Ack failed:', e); }
}

async function suppressAlert(id) {
  const key = getKey();
  if (!key) { showKeyModal(); return; }
  try {
    const r = await fetch('/alerts/suppress', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_ids: [id], hours: 24 })
    });
    if (r.status === 401) { alert('API key incorrect — click 🔑 to update it.'); return; }
    const row = document.getElementById('row-' + id);
    if (row) row.remove();
    const cur = parseInt(document.getElementById('unacked-count').textContent) || 0;
    if (cur > 0) document.getElementById('unacked-count').textContent = cur - 1;
  } catch(e) { console.error('Suppress failed:', e); }
}

async function suppressSelected() {
  // Suppress all currently visible unacked alerts
  const key = getKey();
  if (!key) { showKeyModal(); return; }
  const sevFilter = document.getElementById('filter-sev').value;
  const catFilter = document.getElementById('filter-cat').value;
  const visible = (_data?.unacked_alerts || []).filter(a =>
    (!sevFilter || a.severity === sevFilter) &&
    (!catFilter || a.category === catFilter)
  );
  if (!visible.length) return;
  const ids = visible.map(a => a.id);
  try {
    const r = await fetch('/alerts/suppress', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_ids: ids, hours: 24 })
    });
    if (r.status === 401) { alert('API key incorrect — click 🔑 to update it.'); return; }
    await poll();
  } catch(e) { console.error('Suppress all failed:', e); }
}

async function runPurge() {
  const key = getKey();
  if (!key) { showKeyModal(); return; }
  const btn = document.getElementById('purge-btn');
  btn.disabled = true;
  btn.textContent = '🗑 Purging…';
  try {
    const r = await fetch('/db/purge', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + key },
    });
    if (r.status === 401) { alert('API key incorrect — click 🔑 to update it.'); return; }
    const data = await r.json();
    btn.textContent = `🗑 Purged ${data.deleted} alerts`;
    setTimeout(() => { btn.textContent = '🗑 Purge Old Alerts'; btn.disabled = false; }, 3000);
  } catch(e) {
    btn.textContent = '🗑 Purge failed';
    setTimeout(() => { btn.textContent = '🗑 Purge Old Alerts'; btn.disabled = false; }, 3000);
  }
}

async function ackAll() {
  const key = getKey();
  if (!key) { showKeyModal(); return; }
  if (!(_data?.unacknowledged_alerts > 0)) return;
  try {
    const r = await fetch('/alerts/ack-all', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + key },
    });
    if (r.status === 401) { alert('API key incorrect — click 🔑 to update it.'); return; }
    await poll(); // full refresh
  } catch(e) { console.error('Ack all failed:', e); }
}

// Close modal on background click
document.getElementById('key-modal').addEventListener('click', function(e) {
  if (e.target === this) closeKeyModal();
});

updateKeyBtn();
poll();
setInterval(poll, 30000);
</script>
</body>
</html>
"""

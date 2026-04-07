from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

import aiosqlite

from app.config import settings
from app.models.schemas import Alert, AlertCategory, IntegrityRecord, Severity

logger = logging.getLogger(__name__)

_DB_PATH: Optional[str] = None


def _db() -> str:
    global _DB_PATH
    if _DB_PATH is None:
        _DB_PATH = str(Path(settings.db_path).expanduser())
    return _DB_PATH


CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    severity    TEXT NOT NULL,
    category    TEXT NOT NULL,
    title       TEXT NOT NULL,
    detail      TEXT NOT NULL,
    raw         TEXT,
    ai_classification TEXT,
    ai_reasoning TEXT,
    acknowledged INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS integrity_baseline (
    path        TEXT PRIMARY KEY,
    sha256      TEXT NOT NULL,
    size        INTEGER NOT NULL,
    mtime       REAL NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS secret_findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    path            TEXT NOT NULL,
    line_number     INTEGER NOT NULL,
    pattern_name    TEXT NOT NULL,
    match_preview   TEXT NOT NULL,
    sha256_of_match TEXT NOT NULL,
    found_at        TEXT NOT NULL,
    UNIQUE(path, line_number, sha256_of_match)
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    job             TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    alerts_raised   INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'running',
    error           TEXT
);

CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


async def init_db() -> None:
    Path(_db()).parent.mkdir(parents=True, exist_ok=True)
    async with aiosqlite.connect(_db()) as db:
        await db.executescript(CREATE_TABLES)
        await db.commit()
    logger.info("Database initialised at %s", _db())


# ── Alerts ───────────────────────────────────────────────────────────────────

async def save_alert(alert: Alert) -> int:
    async with aiosqlite.connect(_db()) as db:
        cur = await db.execute(
            """INSERT INTO alerts
               (ts, severity, category, title, detail, raw, ai_classification, ai_reasoning, acknowledged)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                alert.ts.isoformat(),
                alert.severity.value,
                alert.category.value,
                alert.title,
                alert.detail,
                json.dumps(alert.raw) if alert.raw else None,
                alert.ai_classification,
                alert.ai_reasoning,
                int(alert.acknowledged),
            ),
        )
        await db.commit()
        return cur.lastrowid


async def get_alerts(
    unacknowledged_only: bool = False,
    category: Optional[AlertCategory] = None,
    severity: Optional[Severity] = None,
    limit: int = 100,
) -> List[Alert]:
    conditions = []
    params = []
    if unacknowledged_only:
        conditions.append("acknowledged = 0")
    if category:
        conditions.append("category = ?")
        params.append(category.value)
    if severity:
        conditions.append("severity = ?")
        params.append(severity.value)
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    params.append(limit)
    async with aiosqlite.connect(_db()) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            f"SELECT * FROM alerts {where} ORDER BY ts DESC LIMIT ?", params
        )
        rows = await cur.fetchall()
    return [_row_to_alert(r) for r in rows]


async def count_alerts(unacknowledged_only: bool = False) -> int:
    where = "WHERE acknowledged = 0" if unacknowledged_only else ""
    async with aiosqlite.connect(_db()) as db:
        cur = await db.execute(f"SELECT COUNT(*) FROM alerts {where}")
        row = await cur.fetchone()
    return row[0]


async def acknowledge_alerts(ids: List[int]) -> None:
    async with aiosqlite.connect(_db()) as db:
        await db.execute(
            f"UPDATE alerts SET acknowledged = 1 WHERE id IN ({','.join('?' * len(ids))})",
            ids,
        )
        await db.commit()


def _row_to_alert(row: aiosqlite.Row) -> Alert:
    return Alert(
        id=row["id"],
        ts=datetime.fromisoformat(row["ts"]),
        severity=Severity(row["severity"]),
        category=AlertCategory(row["category"]),
        title=row["title"],
        detail=row["detail"],
        raw=json.loads(row["raw"]) if row["raw"] else None,
        ai_classification=row["ai_classification"],
        ai_reasoning=row["ai_reasoning"],
        acknowledged=bool(row["acknowledged"]),
    )


# ── Integrity baseline ────────────────────────────────────────────────────────

async def get_baseline() -> Dict[str, IntegrityRecord]:
    async with aiosqlite.connect(_db()) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute("SELECT * FROM integrity_baseline")
        rows = await cur.fetchall()
    return {
        r["path"]: IntegrityRecord(
            path=r["path"],
            sha256=r["sha256"],
            size=r["size"],
            mtime=r["mtime"],
            recorded_at=datetime.fromisoformat(r["recorded_at"]),
        )
        for r in rows
    }


async def upsert_baseline(record: IntegrityRecord) -> None:
    async with aiosqlite.connect(_db()) as db:
        await db.execute(
            """INSERT OR REPLACE INTO integrity_baseline
               (path, sha256, size, mtime, recorded_at) VALUES (?,?,?,?,?)""",
            (record.path, record.sha256, record.size, record.mtime, record.recorded_at.isoformat()),
        )
        await db.commit()


async def delete_baseline_entry(path: str) -> None:
    async with aiosqlite.connect(_db()) as db:
        await db.execute("DELETE FROM integrity_baseline WHERE path = ?", (path,))
        await db.commit()


# ── Secret findings dedup ─────────────────────────────────────────────────────

async def secret_finding_exists(path: str, line: int, match_hash: str) -> bool:
    async with aiosqlite.connect(_db()) as db:
        cur = await db.execute(
            "SELECT 1 FROM secret_findings WHERE path=? AND line_number=? AND sha256_of_match=?",
            (path, line, match_hash),
        )
        return await cur.fetchone() is not None


async def save_secret_finding(path: str, line: int, pattern: str, preview: str, match_hash: str) -> None:
    async with aiosqlite.connect(_db()) as db:
        await db.execute(
            """INSERT OR IGNORE INTO secret_findings
               (path, line_number, pattern_name, match_preview, sha256_of_match, found_at)
               VALUES (?,?,?,?,?,?)""",
            (path, line, pattern, preview, match_hash, datetime.utcnow().isoformat()),
        )
        await db.commit()


# ── Windows findings dedup ────────────────────────────────────────────────────

async def windows_finding_exists(title: str, within_hours: int = 24) -> bool:
    """Return True if an alert with this exact title was saved within `within_hours`."""
    from datetime import timezone, timedelta
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=within_hours)).isoformat()
    async with aiosqlite.connect(_db()) as db:
        cur = await db.execute(
            "SELECT 1 FROM alerts WHERE title=? AND ts > ?",
            (title, cutoff),
        )
        return await cur.fetchone() is not None


# ── State KV store ────────────────────────────────────────────────────────────

async def set_state(key: str, value: str) -> None:
    async with aiosqlite.connect(_db()) as db:
        await db.execute(
            "INSERT OR REPLACE INTO state (key, value) VALUES (?,?)", (key, value)
        )
        await db.commit()


async def get_state(key: str) -> Optional[str]:
    async with aiosqlite.connect(_db()) as db:
        cur = await db.execute("SELECT value FROM state WHERE key=?", (key,))
        row = await cur.fetchone()
    return row[0] if row else None

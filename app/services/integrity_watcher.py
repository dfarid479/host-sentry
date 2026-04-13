"""
Integrity watcher — sha256 baseline for watched files/dirs.

On first run: seeds the baseline (no alerts).
On subsequent runs: diffs against baseline, raises alerts on:
  - Modified file (hash changed)
  - New file added to a watched directory
  - Watched file deleted

Also sets up inotify-based real-time watching (via watchdog) for instant alerts
on the highest-priority targets (settings.json, MEMORY.md, .mcp.json files).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Coroutine, List, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from app.config import settings
from app.database import storage
from app.models.schemas import Alert, AlertCategory, IntegrityRecord, Severity

logger = logging.getLogger(__name__)

_INTEGRITY_DEDUP_HOURS = 24


def _dedup_key(path_str: str, event: str) -> str:
    raw = f"{path_str}:{event}"
    return "integrity_alerted." + hashlib.sha256(raw.encode()).hexdigest()[:24]


async def _should_suppress(path_str: str, event: str) -> bool:
    """Return True if we already alerted on this path+event within the dedup window."""
    key = _dedup_key(path_str, event)
    val = await storage.get_state(key)
    if not val:
        return False
    try:
        last = datetime.fromisoformat(val)
        return (datetime.utcnow() - last) < timedelta(hours=_INTEGRITY_DEDUP_HOURS)
    except ValueError:
        return False


async def _record_alerted(path_str: str, event: str) -> None:
    await storage.set_state(_dedup_key(path_str, event), datetime.utcnow().isoformat())


def _mcp_json_diff(path: Path) -> str:
    """
    Read the current .mcp.json and return a human-readable summary of its
    server entries. Called after a hash change is detected so we show what
    the file now contains rather than a raw hash comparison.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        servers = data.get("mcpServers", data.get("servers", {}))
        if not servers:
            return "  (no mcpServers keys found)"
        lines = [f"  Current mcpServers ({len(servers)} entries):"]
        for name, cfg in servers.items():
            cmd = cfg.get("command", "")
            args = " ".join(str(a) for a in cfg.get("args", []))
            lines.append(f"  + {name}: {cmd} {args}".rstrip())
        return "\n".join(lines)
    except Exception as e:
        return f"  (could not parse .mcp.json: {e})"


# Files that warrant real-time (inotify) watching, not just scheduled polling
REALTIME_WATCH_GLOBS = [
    "settings.json",
    "settings.local.json",
    "MEMORY.md",
    "*.md",          # all memory files
    ".mcp.json",
    "authorized_keys",
    ".bashrc",
    ".profile",
]


def _hash_file(path: Path) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def _collect_paths(roots: List[Path]) -> List[Path]:
    """Expand root paths: files returned as-is, directories walked recursively."""
    result = []
    for root in roots:
        if not root.exists():
            continue
        if root.is_file():
            result.append(root)
        elif root.is_dir():
            for p in root.rglob("*"):
                if p.is_file():
                    result.append(p)
    return result


async def run_integrity_check(
    raise_alert: Callable[[Alert], Coroutine],
    seed_only: bool = False,
) -> int:
    """
    Compare current file hashes against the stored baseline.
    seed_only=True: just record baseline, raise no alerts (first run).
    Returns number of alerts raised.
    """
    roots = settings.watch_path_list()
    paths = _collect_paths(roots)
    baseline = await storage.get_baseline()
    alerts_raised = 0

    current_paths = set()
    for path in paths:
        path_str = str(path)
        current_paths.add(path_str)

        digest = _hash_file(path)
        if digest is None:
            continue

        stat = path.stat()
        record = IntegrityRecord(
            path=path_str,
            sha256=digest,
            size=stat.st_size,
            mtime=stat.st_mtime,
        )

        if path_str not in baseline:
            # New file
            await storage.upsert_baseline(record)
            if not seed_only and not await _should_suppress(path_str, "created"):
                alert = Alert(
                    severity=Severity.high,
                    category=AlertCategory.integrity,
                    title=f"New file detected: {path.name}",
                    detail=f"Path: {path_str}\nSHA256: {digest}\nSize: {stat.st_size} bytes",
                    raw={"path": path_str, "sha256": digest, "event": "created"},
                )
                await raise_alert(alert)
                await _record_alerted(path_str, "created")
                alerts_raised += 1
        else:
            old = baseline[path_str]
            if old.sha256 != digest:
                await storage.upsert_baseline(record)
                if not seed_only and not await _should_suppress(path_str, "modified"):
                    severity = _severity_for_path(path)
                    detail_lines = [
                        f"Path: {path_str}",
                        f"Old SHA256: {old.sha256}",
                        f"New SHA256: {digest}",
                        f"Size change: {old.size} → {stat.st_size} bytes",
                    ]
                    if path.name == ".mcp.json":
                        detail_lines.append("")
                        detail_lines.append(_mcp_json_diff(path))
                    alert = Alert(
                        severity=severity,
                        category=AlertCategory.integrity,
                        title=f"File modified: {path.name}",
                        detail="\n".join(detail_lines),
                        raw={
                            "path": path_str,
                            "old_sha256": old.sha256,
                            "new_sha256": digest,
                            "event": "modified",
                        },
                    )
                    await raise_alert(alert)
                    await _record_alerted(path_str, "modified")
                    alerts_raised += 1
            else:
                # Unchanged — refresh mtime in baseline silently
                if old.mtime != stat.st_mtime:
                    await storage.upsert_baseline(record)

    # Check for deletions
    if not seed_only:
        for path_str, old_record in baseline.items():
            if path_str not in current_paths:
                # Check if this path is still under a watched root
                under_root = any(
                    path_str.startswith(str(r)) for r in roots
                )
                if under_root:
                    await storage.delete_baseline_entry(path_str)
                    if not await _should_suppress(path_str, "deleted"):
                        alert = Alert(
                            severity=Severity.high,
                            category=AlertCategory.integrity,
                            title=f"Watched file deleted: {Path(path_str).name}",
                            detail=f"Path: {path_str}\nLast known SHA256: {old_record.sha256}",
                            raw={"path": path_str, "event": "deleted"},
                        )
                        await raise_alert(alert)
                        await _record_alerted(path_str, "deleted")
                        alerts_raised += 1

    if seed_only:
        logger.info("Integrity baseline seeded: %d files", len(current_paths))
    else:
        logger.info("Integrity check complete: %d alerts raised", alerts_raised)

    return alerts_raised


def _severity_for_path(path: Path) -> Severity:
    """Higher severity for the most sensitive files."""
    name = path.name
    path_str = str(path)
    if name in ("settings.json", "settings.local.json", "authorized_keys"):
        return Severity.critical
    if "memory" in path_str and name.endswith(".md"):
        return Severity.critical
    if name in (".mcp.json", ".bashrc", ".profile"):
        return Severity.high
    if "package-lock.json" in name or "package.json" in name:
        return Severity.medium
    return Severity.medium


# ── Real-time watchdog observer ───────────────────────────────────────────────

class _SentryEventHandler(FileSystemEventHandler):
    """Synchronous watchdog handler — queues events into an asyncio queue."""

    def __init__(self, queue: asyncio.Queue, loop: asyncio.AbstractEventLoop):
        self._queue = queue
        self._loop = loop

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._loop.call_soon_threadsafe(self._queue.put_nowait, ("modified", event.src_path))

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._loop.call_soon_threadsafe(self._queue.put_nowait, ("created", event.src_path))

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._loop.call_soon_threadsafe(self._queue.put_nowait, ("deleted", event.src_path))


class RealtimeWatcher:
    """
    Wraps watchdog Observer. Starts/stops cleanly.
    Emits integrity alerts for real-time changes on the highest-priority files.
    """

    def __init__(self, raise_alert: Callable[[Alert], Coroutine]):
        self._raise_alert = raise_alert
        self._observer: Optional[Observer] = None
        self._queue: asyncio.Queue = asyncio.Queue()
        self._task: Optional[asyncio.Task] = None

    def start(self) -> None:
        loop = asyncio.get_event_loop()
        handler = _SentryEventHandler(self._queue, loop)

        # Only watch native WSL filesystem paths with inotify.
        # /mnt/c/ (Windows FS) paths don't support inotify in WSL2 and would
        # block during initial scan. Those paths are covered by the scheduled
        # hourly integrity check instead.
        watch_dirs = set()
        for path in settings.watch_path_list():
            if not path.exists():
                continue
            if str(path).startswith("/mnt/"):
                continue  # skip Windows FS — no inotify support
            watch_dir = path if path.is_dir() else path.parent
            watch_dirs.add(watch_dir)

        self._observer = Observer()

        scheduled = 0
        for d in watch_dirs:
            try:
                self._observer.schedule(handler, str(d), recursive=True)
                scheduled += 1
            except Exception as e:
                logger.warning("inotify watch failed for %s: %s", d, e)

        try:
            self._observer.start()
        except Exception as e:
            logger.warning("Observer start failed (non-fatal): %s", e)

        self._task = asyncio.create_task(self._process_queue())
        logger.info(
            "Real-time watcher started (%d native dirs; Windows FS paths covered by hourly integrity scan)",
            scheduled,
        )

    def stop(self) -> None:
        if self._observer:
            try:
                self._observer.stop()
                self._observer.join(timeout=3)
            except Exception:
                pass
        if self._task:
            self._task.cancel()

    async def _process_queue(self) -> None:
        while True:
            event_type, path_str = await self._queue.get()
            path = Path(path_str)

            # Only alert on files within our configured watch list
            watched = settings.watch_path_list()
            relevant = any(
                path_str.startswith(str(w)) or path_str == str(w)
                for w in watched
            )
            if not relevant:
                continue

            severity = _severity_for_path(path)
            digest = _hash_file(path) if event_type != "deleted" else None

            alert = Alert(
                severity=severity,
                category=AlertCategory.integrity,
                title=f"[REALTIME] File {event_type}: {path.name}",
                detail=(
                    f"Path: {path_str}\n"
                    f"Event: {event_type}\n"
                    + (f"SHA256: {digest}" if digest else "File no longer exists")
                ),
                raw={"path": path_str, "event": event_type, "sha256": digest},
            )
            await self._raise_alert(alert)

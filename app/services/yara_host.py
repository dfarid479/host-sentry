"""
YARA host scanner — reuses dfir-memdump's YARA rule directory to scan
~/Downloads, /tmp, and other drop zones.

Silently skips if yara-python is not installed.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Callable, Coroutine, List, Optional

from app.config import settings
from app.database import storage
from app.models.schemas import Alert, AlertCategory, Severity

logger = logging.getLogger(__name__)

try:
    import yara  # type: ignore
    _YARA_AVAILABLE = True
except ImportError:
    _YARA_AVAILABLE = False
    logger.info("yara-python not installed — YARA scanning disabled")


def _load_rules() -> Optional[object]:
    if not _YARA_AVAILABLE:
        return None
    rules_dir = Path(settings.yara_rules_dir).expanduser()
    if not rules_dir.exists():
        logger.warning("YARA rules dir not found: %s", rules_dir)
        return None

    rule_files = list(rules_dir.glob("*.yar")) + list(rules_dir.glob("*.yara"))
    if not rule_files:
        logger.warning("No YARA rules found in %s", rules_dir)
        return None

    filepaths = {str(f.stem): str(f) for f in rule_files}
    try:
        rules = yara.compile(filepaths=filepaths)  # type: ignore[attr-defined]
        logger.info("Loaded %d YARA rule files", len(filepaths))
        return rules
    except Exception as e:
        logger.error("Failed to compile YARA rules: %s", e)
        return None


_YARA_DEGRADATION_STATE_KEY = "yara.degradation_alerted"

_CACHED_RULES = None


def _get_rules():
    global _CACHED_RULES
    if _CACHED_RULES is None:
        _CACHED_RULES = _load_rules()
    return _CACHED_RULES


async def emit_degradation_alert(raise_alert: Callable[[Alert], Coroutine]) -> None:
    """
    Called once at startup. If yara-python is unavailable, raises a one-time
    info alert so the dashboard shows the gap rather than silently doing nothing.
    Deduped via state table so it doesn't re-fire on every restart.
    """
    if _YARA_AVAILABLE:
        return
    already = await storage.get_state(_YARA_DEGRADATION_STATE_KEY)
    if already:
        return
    await raise_alert(Alert(
        severity=Severity.info,
        category=AlertCategory.yara,
        title="YARA scanning disabled — yara-python not installed",
        detail=(
            "The yara-python package is not installed in this environment.\n"
            "YARA scans will be skipped until it is available.\n"
            "Install with: pip install yara-python"
        ),
    ))
    await storage.set_state(_YARA_DEGRADATION_STATE_KEY, "1")


def _collect_scan_paths() -> List[Path]:
    paths = []
    for root in settings.yara_scan_path_list():
        if not root.exists():
            continue
        if root.is_file():
            paths.append(root)
        else:
            for p in root.rglob("*"):
                if p.is_file() and not p.name.startswith("."):
                    paths.append(p)
    return paths


async def run_yara_scan(
    raise_alert: Callable[[Alert], Coroutine],
) -> int:
    if not _YARA_AVAILABLE:
        logger.debug("YARA scan skipped — yara-python not available")
        return 0

    rules = _get_rules()
    if rules is None:
        return 0

    alerts_raised = 0
    scan_paths = _collect_scan_paths()

    for path in scan_paths:
        try:
            matches = rules.match(str(path), timeout=10)  # type: ignore[attr-defined]
        except Exception as e:
            logger.debug("YARA scan error on %s: %s", path, e)
            continue

        if not matches:
            continue

        rule_names = [m.rule for m in matches]
        tags = [t for m in matches for t in m.tags]

        # Determine severity from tags
        severity = Severity.high
        if any("critical" in t.lower() or "ransomware" in t.lower() for t in tags):
            severity = Severity.critical
        elif any("info" in t.lower() or "suspicious" in t.lower() for t in tags):
            severity = Severity.medium

        alert = Alert(
            severity=severity,
            category=AlertCategory.yara,
            title=f"YARA match: {', '.join(rule_names[:3])}",
            detail=(
                f"File: {path}\n"
                f"Rules matched: {', '.join(rule_names)}\n"
                f"Tags: {', '.join(tags) if tags else 'none'}"
            ),
            raw={
                "path": str(path),
                "rules": rule_names,
                "tags": tags,
            },
        )
        await raise_alert(alert)
        alerts_raised += 1

    logger.info("YARA scan complete: %d matches across %d files", alerts_raised, len(scan_paths))
    return alerts_raised

"""
Secret scanner — detects high-entropy strings and known credential patterns.

Uses regex patterns modelled on gitleaks/truffleHog rules.
Deduplicates findings via sha256 of the actual match so we don't re-alert
on the same secret every scan, but DO alert when a NEW secret appears in
a previously-scanned file.

Never stores the actual secret — only its hash and a truncated preview.
"""
from __future__ import annotations

import fnmatch
import hashlib
import logging
import math
import re
from pathlib import Path
from typing import Callable, Coroutine, List, Tuple

from app.config import settings
from app.database import storage
from app.models.schemas import Alert, AlertCategory, SecretFinding, Severity

logger = logging.getLogger(__name__)

# ── Patterns ──────────────────────────────────────────────────────────────────
# Each entry: (name, compiled_regex, severity)
SECRET_PATTERNS: List[Tuple[str, re.Pattern, Severity]] = [
    # API keys
    ("alpaca_api_key",      re.compile(r'PK[A-Z0-9]{18}'), Severity.critical),
    ("alpaca_secret_key",   re.compile(r'(?i)alpaca.{0,20}secret.{0,5}["\s:=]+([A-Za-z0-9/+]{40})'), Severity.critical),
    ("discord_bot_token",   re.compile(r'[MN][A-Za-z0-9]{23}\.[\w-]{6}\.[\w-]{27}'), Severity.critical),
    ("kalshi_api_key",      re.compile(r'(?i)kalshi.{0,20}key.{0,5}["\s:=]+([0-9a-f-]{36})'), Severity.critical),
    ("anthropic_api_key",   re.compile(r'sk-ant-[a-zA-Z0-9\-_]{95}'), Severity.critical),
    ("openai_api_key",      re.compile(r'sk-[a-zA-Z0-9]{48}'), Severity.high),
    ("aws_access_key",      re.compile(r'(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}'), Severity.critical),
    ("aws_secret_key",      re.compile(r'(?i)aws.{0,20}secret.{0,5}["\s:=]+([A-Za-z0-9/+=]{40})'), Severity.critical),
    ("github_pat",          re.compile(r'ghp_[A-Za-z0-9]{36}'), Severity.high),
    ("github_oauth",        re.compile(r'gho_[A-Za-z0-9]{36}'), Severity.high),
    ("private_key_header",  re.compile(r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----'), Severity.critical),
    ("bearer_token",        re.compile(r'(?i)bearer\s+([A-Za-z0-9\-_]{32,})'), Severity.high),
    ("generic_api_key",     re.compile(r'(?i)(api[_\-]?key|apikey|api[_\-]?secret)["\s:=]+([A-Za-z0-9\-_]{20,})'), Severity.medium),
    ("password_in_url",     re.compile(r'://[^:@\s]+:[^@\s]{8,}@'), Severity.high),
    ("jwt_token",           re.compile(r'eyJ[A-Za-z0-9\-_=]+\.eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+'), Severity.medium),
]

ENTROPY_THRESHOLD = 4.5  # Shannon entropy threshold for flagging high-entropy strings
MIN_ENTROPY_LEN = 20     # minimum length to consider for entropy check


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((count / n) * math.log2(count / n) for count in freq.values())


def _is_excluded(path: Path) -> bool:
    excludes = [p.strip() for p in settings.secret_scan_exclude.split(":") if p.strip()]
    path_str = str(path)
    return any(fnmatch.fnmatch(path_str, pat) for pat in excludes)


def _hash_match(match: str) -> str:
    return hashlib.sha256(match.encode()).hexdigest()


def _preview(match: str) -> str:
    return (match[:57] + "...") if len(match) > 60 else match


async def _check_file(path: Path) -> List[SecretFinding]:
    findings = []
    if _is_excluded(path):
        return findings

    try:
        size = path.stat().st_size
    except OSError:
        return findings

    if size > settings.secret_scan_max_bytes:
        return findings

    try:
        text = path.read_text(errors="replace")
    except (OSError, PermissionError):
        return findings

    for line_no, line in enumerate(text.splitlines(), 1):
        # Pattern matching
        for name, pattern, severity in SECRET_PATTERNS:
            for m in pattern.finditer(line):
                match_str = m.group(0)
                match_hash = _hash_match(match_str)
                findings.append(
                    SecretFinding(
                        path=str(path),
                        line_number=line_no,
                        pattern_name=name,
                        match_preview=_preview(match_str),
                        sha256_of_match=match_hash,
                    )
                )

        # Entropy check on tokens (quoted strings, assignments)
        token_pattern = re.compile(r'["\']([A-Za-z0-9\-_/+=]{20,})["\']|=\s*([A-Za-z0-9\-_/+=]{20,})')
        for m in token_pattern.finditer(line):
            candidate = m.group(1) or m.group(2)
            if candidate and _shannon_entropy(candidate) >= ENTROPY_THRESHOLD:
                match_hash = _hash_match(candidate)
                findings.append(
                    SecretFinding(
                        path=str(path),
                        line_number=line_no,
                        pattern_name="high_entropy_string",
                        match_preview=_preview(candidate),
                        sha256_of_match=match_hash,
                    )
                )

    return findings


async def run_secret_scan(
    raise_alert: Callable[[Alert], Coroutine],
) -> int:
    roots = settings.secret_scan_path_list()
    alerts_raised = 0

    paths: List[Path] = []
    for root in roots:
        if not root.exists():
            continue
        if root.is_file():
            paths.append(root)
        else:
            paths.extend(p for p in root.rglob("*") if p.is_file())

    for path in paths:
        findings = await _check_file(path)
        for finding in findings:
            # Dedup: skip if we've seen this exact match in this file/line before
            already_known = await storage.secret_finding_exists(
                finding.path, finding.line_number, finding.sha256_of_match
            )
            if already_known:
                continue

            await storage.save_secret_finding(
                finding.path,
                finding.line_number,
                finding.pattern_name,
                finding.match_preview,
                finding.sha256_of_match,
            )

            severity = next(
                (s for n, _, s in SECRET_PATTERNS if n == finding.pattern_name),
                Severity.medium,
            )

            alert = Alert(
                severity=severity,
                category=AlertCategory.secret,
                title=f"Secret detected: {finding.pattern_name}",
                detail=(
                    f"File: {finding.path}\n"
                    f"Line: {finding.line_number}\n"
                    f"Pattern: {finding.pattern_name}\n"
                    f"Preview: {finding.match_preview}\n"
                    f"(actual value hashed — not stored)"
                ),
                raw={
                    "path": finding.path,
                    "line": finding.line_number,
                    "pattern": finding.pattern_name,
                    "match_hash": finding.sha256_of_match,
                },
            )
            await raise_alert(alert)
            alerts_raised += 1

    logger.info("Secret scan complete: %d new findings", alerts_raised)
    return alerts_raised

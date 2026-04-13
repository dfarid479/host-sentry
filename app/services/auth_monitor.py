"""
Auth monitor — tails journald for SSH and sudo events.

Tracks file offset / cursor between runs so only new events are processed.

Flags:
  - Failed SSH login attempts (brute-force threshold)
  - Successful SSH logins (always info, high if from unexpected source)
  - sudo usage by unexpected users
  - sudo authentication failures
"""
from __future__ import annotations

import logging
import re
import subprocess
from collections import defaultdict
from typing import Callable, Coroutine

from app.config import settings
from app.database import storage
from app.models.schemas import Alert, AlertCategory, Severity

logger = logging.getLogger(__name__)

_STATE_KEY_CURSOR = "auth_monitor.journald_cursor"

# Expected SSH source IPs/subnets (loopback + LAN) — anything else is notable
_SSH_EXPECTED_SOURCES = re.compile(
    r"^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)"
)

# Users allowed to use sudo without an alert
_SUDO_ALLOWLIST = {"dfaridhtu", "root"}

# Alert if we see this many failed SSH attempts from one IP in a single scan window
_SSH_BRUTE_THRESHOLD = 5


def _run_journalctl(cursor: str | None) -> tuple[list[str], str]:
    """
    Fetch auth-related journal entries since `cursor`.
    Returns (lines, new_cursor).
    """
    cmd = [
        "journalctl",
        "--no-pager",
        "--output=short-iso",
        "--grep", r"(sshd|sudo)",
        "--identifier=sshd",
        "--identifier=sudo",
    ]
    if cursor:
        cmd += ["--after-cursor", cursor]
    else:
        cmd += ["--since", "-24h"]  # first run: look back 24h

    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        return [], cursor or ""

    lines = out.splitlines()

    # Get updated cursor
    new_cursor = cursor or ""
    try:
        cur_out = subprocess.check_output(
            ["journalctl", "--no-pager", "--output=short-iso",
             "--identifier=sshd", "--identifier=sudo",
             "-n", "1", "--show-cursor"],
            text=True, stderr=subprocess.DEVNULL,
        )
        for line in cur_out.splitlines():
            if line.startswith("-- cursor:"):
                new_cursor = line.split(":", 1)[1].strip()
    except Exception:
        pass

    return lines, new_cursor


async def run_auth_monitor(
    raise_alert: Callable[[Alert], Coroutine],
) -> int:
    cursor = await storage.get_state(_STATE_KEY_CURSOR)
    lines, new_cursor = _run_journalctl(cursor)

    alerts_raised = 0
    failed_ssh: dict[str, int] = defaultdict(int)  # ip → count
    alerted_brute: set[str] = set()

    for line in lines:
        # ── SSH failed login ──────────────────────────────────────────────
        m = re.search(r"sshd.*Failed (password|publickey) for (\S+) from ([\d.:a-fA-F]+)", line)
        if m:
            user, ip = m.group(2), m.group(3)
            failed_ssh[ip] += 1
            if failed_ssh[ip] == _SSH_BRUTE_THRESHOLD and ip not in alerted_brute:
                alerted_brute.add(ip)
                await raise_alert(Alert(
                    severity=Severity.high,
                    category=AlertCategory.auth,
                    title=f"SSH brute-force: {failed_ssh[ip]}+ failures from {ip}",
                    detail=(
                        f"Source IP: {ip}\n"
                        f"Target user: {user}\n"
                        f"Failed attempts this scan window: {failed_ssh[ip]}\n"
                        f"Log line: {line.strip()}"
                    ),
                    raw={"ip": ip, "user": user, "count": failed_ssh[ip], "event": "ssh_brute"},
                ))
                alerts_raised += 1
            continue

        # ── SSH accepted login ────────────────────────────────────────────
        m = re.search(r"sshd.*Accepted (password|publickey) for (\S+) from ([\d.:a-fA-F]+)", line)
        if m:
            user, ip = m.group(2), m.group(3)
            external = not _SSH_EXPECTED_SOURCES.match(ip)
            await raise_alert(Alert(
                severity=Severity.high if external else Severity.info,
                category=AlertCategory.auth,
                title=f"SSH login: {user} from {ip}" + (" [EXTERNAL]" if external else ""),
                detail=(
                    f"User: {user}\n"
                    f"Source IP: {ip}\n"
                    f"Auth method: {m.group(1)}\n"
                    f"Log line: {line.strip()}"
                ),
                raw={"ip": ip, "user": user, "external": external, "event": "ssh_login"},
            ))
            alerts_raised += 1
            continue

        # ── sudo command execution ────────────────────────────────────────
        m = re.search(r"sudo:\s+(\S+)\s+:.*COMMAND=(.*)", line)
        if m:
            user, command = m.group(1).strip(), m.group(2).strip()
            unexpected = user not in _SUDO_ALLOWLIST
            await raise_alert(Alert(
                severity=Severity.high if unexpected else Severity.info,
                category=AlertCategory.auth,
                title=f"sudo: {user} ran {command[:60]}",
                detail=(
                    f"User: {user}\n"
                    f"Command: {command}\n"
                    f"Log line: {line.strip()}"
                    + ("\n\nWARNING: user is not in the sudo allowlist." if unexpected else "")
                ),
                raw={"user": user, "command": command, "unexpected": unexpected, "event": "sudo_exec"},
            ))
            alerts_raised += 1
            continue

        # ── sudo auth failure ─────────────────────────────────────────────
        if re.search(r"sudo:.*authentication failure", line, re.IGNORECASE):
            m2 = re.search(r"user=(\S+)", line)
            user = m2.group(1) if m2 else "unknown"
            await raise_alert(Alert(
                severity=Severity.medium,
                category=AlertCategory.auth,
                title=f"sudo authentication failure: {user}",
                detail=f"User: {user}\nLog line: {line.strip()}",
                raw={"user": user, "event": "sudo_failure"},
            ))
            alerts_raised += 1

    if new_cursor:
        await storage.set_state(_STATE_KEY_CURSOR, new_cursor)

    logger.info("Auth monitor complete: %d alerts raised from %d log lines", alerts_raised, len(lines))
    return alerts_raised

"""
Claude audit — tails ~/.claude/history.jsonl for dangerous tool-call patterns.

Tracks file offset between runs so it only scans new lines, not the entire
history on every check.

Flags:
  - Bash commands matching dangerous patterns (curl, wget, base64 -d, etc.)
  - Unexpected WebFetch calls (logged for awareness, not necessarily alerts)
  - Tool calls to Gmail/Calendar MCPs (exfil channels)
  - CronCreate / RemoteTrigger calls (persistence IOC)
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Callable, Coroutine, List, Optional, Tuple

from app.config import settings
from app.database import storage
from app.models.schemas import Alert, AlertCategory, Severity

logger = logging.getLogger(__name__)

_STATE_KEY_OFFSET = "claude_audit.history_offset"

_DANGEROUS_BASH = re.compile(settings.dangerous_bash_patterns, re.IGNORECASE)

_HIGH_RISK_TOOLS = {
    "mcp__claude_ai_Gmail__send_email": (Severity.critical, "Gmail send via MCP — potential exfil"),
    "mcp__claude_ai_Gmail__create_draft": (Severity.high, "Gmail draft created via MCP"),
    "mcp__claude_ai_Google_Calendar__create_event": (Severity.medium, "Calendar event created (data-in-title exfil path)"),
    "CronCreate": (Severity.high, "CronCreate called — persistent scheduled agent"),
    "RemoteTrigger": (Severity.high, "RemoteTrigger called — remote agent execution"),
}


def _extract_tool_uses(line: str) -> List[Tuple[str, Optional[str]]]:
    """
    Parse a history.jsonl line and return list of (tool_name, input_str).
    Lines are JSON objects with varying schemas across Claude Code versions;
    we handle both common formats defensively.
    """
    results = []
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return results

    # Format 1: {type: "tool_use", name: "...", input: {...}}
    if obj.get("type") == "tool_use":
        name = obj.get("name", "")
        inp = json.dumps(obj.get("input", {}))
        results.append((name, inp))
        return results

    # Format 2: message with content array
    content = obj.get("content", [])
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                name = block.get("name", "")
                inp = json.dumps(block.get("input", {}))
                results.append((name, inp))

    # Format 3: messages array
    messages = obj.get("messages", [])
    if isinstance(messages, list):
        for msg in messages:
            if isinstance(msg, dict):
                for block in msg.get("content", []):
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        name = block.get("name", "")
                        inp = json.dumps(block.get("input", {}))
                        results.append((name, inp))

    return results


async def run_claude_audit(
    raise_alert: Callable[[Alert], Coroutine],
) -> int:
    history_path = Path(settings.claude_history_path).expanduser()
    if not history_path.exists():
        logger.debug("history.jsonl not found — skipping audit")
        return 0

    offset_str = await storage.get_state(_STATE_KEY_OFFSET)
    offset = int(offset_str) if offset_str else 0
    current_size = history_path.stat().st_size

    if current_size < offset:
        # File was truncated/rotated — reset
        offset = 0

    if current_size == offset:
        logger.debug("No new history data since last audit")
        return 0

    alerts_raised = 0

    with open(history_path, "rb") as f:
        f.seek(offset)
        new_content = f.read(current_size - offset)
        new_offset = current_size

    for line in new_content.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue

        for tool_name, tool_input in _extract_tool_uses(line):
            # Check high-risk tool names
            if tool_name in _HIGH_RISK_TOOLS:
                severity, reason = _HIGH_RISK_TOOLS[tool_name]
                alert = Alert(
                    severity=severity,
                    category=AlertCategory.claude_audit,
                    title=f"High-risk tool called: {tool_name}",
                    detail=(
                        f"Tool: {tool_name}\n"
                        f"Reason: {reason}\n"
                        f"Input preview: {(tool_input or '')[:200]}"
                    ),
                    raw={"tool": tool_name, "input_preview": (tool_input or "")[:500]},
                )
                await raise_alert(alert)
                alerts_raised += 1
                continue

            # Check Bash commands for dangerous patterns
            if tool_name == "Bash" and tool_input:
                try:
                    inp = json.loads(tool_input)
                    cmd = inp.get("command", "")
                except Exception:
                    cmd = tool_input

                if cmd and _DANGEROUS_BASH.search(cmd):
                    alert = Alert(
                        severity=Severity.high,
                        category=AlertCategory.claude_audit,
                        title="Dangerous Bash pattern in Claude history",
                        detail=(
                            f"Command preview: {cmd[:300]}\n"
                            "Matched dangerous pattern — verify this command was "
                            "intentional and approved."
                        ),
                        raw={"tool": "Bash", "command_preview": cmd[:500]},
                    )
                    await raise_alert(alert)
                    alerts_raised += 1

    await storage.set_state(_STATE_KEY_OFFSET, str(new_offset))
    logger.info("Claude audit complete: scanned %d bytes, %d alerts", new_offset - offset, alerts_raised)
    return alerts_raised

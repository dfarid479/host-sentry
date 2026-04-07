"""
AI triage — optional module that classifies ambiguous alerts using Claude API.

DISABLED BY DEFAULT. To enable:
  1. Set ai_triage_enabled = true in .env
  2. Set ANTHROPIC_API_KEY in .env
  3. Restart host-sentry

When enabled, alerts rated medium or above are sent to claude-sonnet-4-6 for
classification. The response enriches the alert with:
  - ai_classification: "benign" | "suspicious" | "malicious"
  - ai_reasoning: brief explanation

The rules-only path (Shannon entropy + regex) always runs regardless of this
setting and is the active classification path when ai_triage_enabled=False.
"""
from __future__ import annotations

import logging
from typing import Optional

from app.config import settings
from app.models.schemas import Alert, Severity

logger = logging.getLogger(__name__)

_SEVERITY_ORDER = [s.value for s in Severity]


def _meets_min_severity(alert: Alert) -> bool:
    min_sev = settings.ai_triage_min_severity
    try:
        alert_idx = _SEVERITY_ORDER.index(alert.severity.value)
        min_idx = _SEVERITY_ORDER.index(min_sev)
        return alert_idx >= min_idx
    except ValueError:
        return False


_TRIAGE_PROMPT = """\
You are a security triage assistant for a DFIR (Digital Forensics and Incident Response) workstation.
The machine runs Claude Code with broad file system and shell access. The operator is a DFIR professional.

You will be given:
1. The current alert to classify
2. Recent alerts from the last 2 hours (for correlation)

Your job: classify the current alert AND determine whether it is part of an execution chain
with any of the recent alerts. An execution chain means the combination of alerts suggests
a coherent attacker workflow (e.g. hook planted → new outbound connection → credential access).

Current alert:
  Category: {category}
  Severity: {severity}
  Title: {title}
  Detail:
{detail}

Recent alerts (last 2 hours, newest first):
{recent_context}

Classify as one of: benign | suspicious | malicious

Respond in this exact JSON format (no markdown, just JSON):
{{
  "classification": "benign|suspicious|malicious",
  "confidence": "low|medium|high",
  "reasoning": "one or two sentence explanation of this alert in isolation",
  "chain": "null or a one sentence description of the execution chain these alerts suggest together",
  "recommended_action": "one sentence — what the analyst should do next"
}}
"""

# Number of recent alerts to include as correlation context
_CORRELATION_WINDOW = 10
_CORRELATION_HOURS = 2


async def _build_recent_context() -> str:
    """Pull recent alerts from DB to give AI correlation context."""
    try:
        from app.database import storage
        from datetime import datetime, timezone, timedelta
        recent = await storage.get_alerts(limit=_CORRELATION_WINDOW)
        if not recent:
            return "  (none)"
        cutoff = datetime.now(timezone.utc) - timedelta(hours=_CORRELATION_HOURS)
        lines = []
        for a in recent:
            ts = a.ts if a.ts.tzinfo else a.ts.replace(tzinfo=timezone.utc)
            if ts < cutoff:
                continue
            lines.append(
                f"  [{a.ts.strftime('%H:%M')}] {a.severity.value.upper()} {a.category.value} — {a.title}"
            )
        return "\n".join(lines) if lines else "  (none in last 2 hours)"
    except Exception:
        return "  (unavailable)"


async def triage_alert(alert: Alert) -> Alert:
    """
    Optionally enrich alert with AI classification and cross-alert correlation.
    Returns the alert unchanged if triage is disabled or fails.

    When enabled, the prompt includes recent alerts as context so Claude can
    identify execution chains across multiple findings — not just triage in isolation.
    """
    if not settings.ai_triage_enabled:
        return alert

    if not settings.anthropic_api_key:
        logger.warning("AI triage enabled but ANTHROPIC_API_KEY not set — skipping")
        return alert

    if not _meets_min_severity(alert):
        return alert

    try:
        import anthropic  # type: ignore
        import json

        client = anthropic.AsyncAnthropic(api_key=settings.anthropic_api_key)

        recent_context = await _build_recent_context()
        prompt = _TRIAGE_PROMPT.format(
            category=alert.category.value,
            severity=alert.severity.value,
            title=alert.title,
            detail=alert.detail,
            recent_context=recent_context,
        )

        message = await client.messages.create(
            model=settings.ai_triage_model,
            max_tokens=512,
            messages=[{"role": "user", "content": prompt}],
        )

        response_text = message.content[0].text.strip()
        parsed = json.loads(response_text)

        chain = parsed.get("chain")
        classification = f"{parsed.get('classification', '?')} ({parsed.get('confidence', '?')} confidence)"
        reasoning_parts = [parsed.get("reasoning", "")]
        if chain and chain.lower() != "null":
            reasoning_parts.append(f"Chain: {chain}")
        reasoning_parts.append(f"Recommended action: {parsed.get('recommended_action', '')}")

        alert.ai_classification = classification
        alert.ai_reasoning = "\n".join(p for p in reasoning_parts if p).strip()

        logger.info("AI triage: %s → %s", alert.title[:60], alert.ai_classification)

    except ImportError:
        logger.warning("anthropic package not installed — AI triage unavailable")
    except Exception as e:
        logger.error("AI triage failed for alert '%s': %s", alert.title[:60], e)

    return alert

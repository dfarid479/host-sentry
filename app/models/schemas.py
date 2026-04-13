from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class AlertCategory(str, Enum):
    integrity = "integrity"
    secret = "secret"
    process = "process"
    claude_audit = "claude_audit"
    yara = "yara"
    ai_triage = "ai_triage"
    system = "system"
    persistence = "persistence"
    auth = "auth"


class Alert(BaseModel):
    id: Optional[int] = None
    ts: datetime = Field(default_factory=datetime.utcnow)
    severity: Severity
    category: AlertCategory
    title: str
    detail: str
    raw: Optional[Dict[str, Any]] = None
    # Set by ai_triage module when enabled
    ai_classification: Optional[str] = None
    ai_reasoning: Optional[str] = None
    acknowledged: bool = False
    suppressed_until: Optional[datetime] = None


class IntegrityRecord(BaseModel):
    path: str
    sha256: str
    size: int
    mtime: float
    recorded_at: datetime = Field(default_factory=datetime.utcnow)


class SecretFinding(BaseModel):
    path: str
    line_number: int
    pattern_name: str
    match_preview: str  # first 60 chars, never the full secret
    sha256_of_match: str  # hash the actual match so we can dedup without storing it


class ProcessSnapshot(BaseModel):
    ts: datetime = Field(default_factory=datetime.utcnow)
    listeners: List[Dict[str, Any]]
    established: List[Dict[str, Any]]


class ScanJobResult(BaseModel):
    job: str
    started_at: datetime
    finished_at: Optional[datetime] = None
    alerts_raised: int = 0
    status: str = "running"  # running | completed | failed
    error: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    uptime_seconds: float
    last_integrity_check: Optional[datetime]
    last_secret_scan: Optional[datetime]
    last_process_check: Optional[datetime]
    last_yara_scan: Optional[datetime]
    total_alerts: int
    unacknowledged_alerts: int
    overdue_jobs: List[str] = Field(default_factory=list)


class ScanRequest(BaseModel):
    paths: Optional[List[str]] = None  # override paths for on-demand scans


class AlertAckRequest(BaseModel):
    alert_ids: List[int]


class AlertSuppressRequest(BaseModel):
    alert_ids: List[int]
    hours: int = 24

from __future__ import annotations

import os
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ── API ──────────────────────────────────────────────────────────────────
    api_secret_key: str = "change-me-before-first-run"
    host: str = "0.0.0.0"
    port: int = 8765

    # ── Paths to watch ───────────────────────────────────────────────────────
    # Colon-separated list; ~ is expanded at runtime
    watch_paths: str = (
        "~/.claude/settings.json"
        ":~/.claude/plugins"
        ":~/.claude/skills"
        ":~/.claude/projects/-mnt-c-Users-dfaridhtu/memory"
        ":/mnt/c/Users/dfaridhtu/projects/polymarket-trader/.mcp.json"
        ":/mnt/c/Users/dfaridhtu/projects/polymarket-trader/.claude/settings.local.json"
        ":/mnt/c/Users/dfaridhtu/projects/polymarket-trader/mcp_server/package.json"
        ":/mnt/c/Users/dfaridhtu/projects/polymarket-trader/mcp_server/package-lock.json"
        ":/mnt/c/Users/dfaridhtu/projects/stock-trader/.mcp.json"
        ":/mnt/c/Users/dfaridhtu/projects/stock-trader/mcp_server/package.json"
        ":/mnt/c/Users/dfaridhtu/projects/stock-trader/mcp_server/package-lock.json"
        ":~/.ssh/authorized_keys"
        ":~/.bashrc"
        ":~/.profile"
        ":/etc/sudoers"
    )

    # ── Secret scanner ───────────────────────────────────────────────────────
    secret_scan_paths: str = (
        "/mnt/c/Users/dfaridhtu/projects"
        ":~/.claude/history.jsonl"
        ":~/.ssh"
    )
    # Files/dirs to skip (colon-separated globs)
    secret_scan_exclude: str = (
        "*/node_modules/*"
        ":*/.git/*"
        ":*/venv/*"
        ":*/__pycache__/*"
        ":*/penndragon.raw"
        ":*.raw"
        ":*.vmem"
        ":*.mem"
        ":*/package-lock.json"        # sha512 integrity hashes — all false positives
        ":*/yarn.lock"                # same as package-lock
        ":*/.env.example"             # placeholder values only
        ":*/host-sentry/logs/*"       # don't scan our own alert output
        ":*/host-sentry/data/*"       # don't scan our own database
        ":*/host-sentry/data/host-sentry.db"
        ":*/.ufbt/*"                  # Flipper Zero SDK toolchain
        ":*/.local/lib/*"             # system Python site-packages
    )
    # Max file size to scan (bytes); skip larger files
    secret_scan_max_bytes: int = 5_000_000

    # ── Process watcher ──────────────────────────────────────────────────────
    # Allowed outbound destination CIDRs / IPs (comma-separated)
    allowed_outbound_ips: str = (
        "160.79.104.0/24"   # Anthropic API
        ",34.149.66.0/24"   # Google Cloud / Anthropic infra
        ",142.251.0.0/16"   # Google
        ",104.21.0.0/16"    # Cloudflare
        ",172.18.0.0/16"    # WSL internal
        ",127.0.0.0/8"      # loopback
        ",10.0.0.0/8"       # LAN / TrueNAS
        ",192.168.0.0/16"   # LAN
    )
    # Alert on any listener not on these addresses
    allowed_listener_addrs: str = "127.0.0.1,10.255.255.254,::1,[::1]"

    # ── Claude audit ─────────────────────────────────────────────────────────
    claude_history_path: str = "~/.claude/history.jsonl"
    # Regex patterns that flag a dangerous tool call in history
    dangerous_bash_patterns: str = (
        r"curl[^|]*http"
        r"|wget\s"
        r"|\bnc\b.*-e"
        r"|base64\s+-d"
        r"|chmod\s+\+x"
        r"|>>\s*/root"
        r"|>>\s*.*authorized_keys"
        r"|rm\s+-rf\s+/"
        r"|/dev/tcp/"
        r"|python.*-c.*exec"
        r"|eval\s*\("
    )

    # ── YARA scanner ─────────────────────────────────────────────────────────
    yara_scan_paths: str = "~/Downloads:/tmp:/mnt/c/Users/dfaridhtu/Downloads"
    yara_rules_dir: str = "/mnt/c/Users/dfaridhtu/projects/dfir-memdump/data/yara"

    # ── Notifier ─────────────────────────────────────────────────────────────
    # Local log files
    alert_log_path: str = "logs/alerts/alerts.log"
    alert_jsonl_path: str = "logs/alerts/alerts.jsonl"
    # Windows toast: use powershell.exe New-BurntToastNotification if available
    toast_enabled: bool = True
    # Discord webhook — leave blank to disable
    discord_webhook_url: str = ""

    # ── AI Triage ────────────────────────────────────────────────────────────
    ai_triage_enabled: bool = False          # flip to True + add key to enable
    anthropic_api_key: str = ""              # ANTHROPIC_API_KEY in .env
    ai_triage_model: str = "claude-sonnet-4-6"
    ai_triage_min_severity: str = "medium"  # only triage medium+ alerts

    # ── Scheduler intervals ──────────────────────────────────────────────────
    integrity_interval_seconds: int = 3600       # 1 hour
    secret_scan_interval_seconds: int = 86400    # 24 hours
    process_check_interval_seconds: int = 3600   # 1 hour
    claude_audit_interval_seconds: int = 1800    # 30 min
    yara_scan_interval_seconds: int = 86400      # 24 hours (nightly)
    persistence_check_interval_seconds: int = 3600  # 1 hour
    auth_monitor_interval_seconds: int = 900        # 15 min

    # ── Database ─────────────────────────────────────────────────────────────
    db_path: str = "data/host-sentry.db"
    # Acknowledged alerts older than this many days are purged by the weekly job
    alert_retention_days: int = 30

    def watch_path_list(self) -> List[Path]:
        return [Path(p.strip()).expanduser() for p in self.watch_paths.split(":") if p.strip()]

    def secret_scan_path_list(self) -> List[Path]:
        return [Path(p.strip()).expanduser() for p in self.secret_scan_paths.split(":") if p.strip()]

    def yara_scan_path_list(self) -> List[Path]:
        return [Path(p.strip()).expanduser() for p in self.yara_scan_paths.split(":") if p.strip()]


settings = Settings()

# host-sentry — How-To Guide

## What it is

host-sentry is a standalone background daemon that monitors your workstation 24/7 for security events. It runs independently of Claude Code — once deployed, it requires no interaction. When something needs your attention, you get a Windows notification and can review details on the dashboard.

---

## Is it running?

```bash
systemctl --user status host-sentry
```

You want: `active (running)`. If it's stopped:

```bash
systemctl --user start host-sentry
```

---

## The dashboard

Your main interface. Open in any browser:

```
http://127.0.0.1:8765/dashboard
```

Refreshes every 30 seconds. Shows:
- **Summary cards** — unacknowledged alert count, critical/high counts, uptime
- **Scan status** — when each job last ran, when it runs next
- **Active alerts** — click any row to expand full detail; filter by severity/category
- **Recent history** — all alerts including acknowledged ones
- **Windows section** — explanation of the PowerShell companion script

---

## When you get a notification

1. Open the dashboard: `http://127.0.0.1:8765/dashboard`
2. Click the alert row to read the full detail
3. Investigate — most low/medium findings need context before acting
4. Acknowledge once resolved (clears from the active list):

```bash
cd /mnt/c/Users/dfaridhtu/projects/host-sentry
export SENTRY_AUTH="Authorization: Bearer $(grep API_SECRET_KEY .env | cut -d= -f2-)"

# Acknowledge by ID (get IDs from the dashboard or /alerts endpoint)
curl -s -X POST -H "$SENTRY_AUTH" -H "Content-Type: application/json" \
  -d '{"alert_ids": [42]}' http://127.0.0.1:8765/alerts/ack
```

**Acknowledge everything** (bulk clear after a review session):

```bash
python3 -c "import sqlite3; db=sqlite3.connect('data/host-sentry.db'); db.execute('UPDATE alerts SET acknowledged=1'); db.commit(); print('Done')"
```

---

## What it monitors and how often

| Job | What it checks | Interval |
|---|---|---|
| **Integrity** | sha256 hash of critical files — Claude settings, MCP configs, SSH keys, `.bashrc`, memory files | Every 4 hours |
| **Real-time** | inotify watch on `~/.claude/`, `~/.ssh/` — fires immediately on any change | Instant |
| **Secret scan** | High-entropy strings + credential patterns in all project files and history | Every 24 hours |
| **Process check** | Listening ports and outbound connections diffed against allowlist | Every 6 hours |
| **Claude audit** | Tails `~/.claude/history.jsonl` for dangerous tool calls (curl, base64 decode, authorized_keys writes) | Every 4 hours |
| **YARA scan** | Malware signature scan of `~/Downloads` and `/tmp` | Every 24 hours |
| **Windows scan** | Defender status, listeners, scheduled tasks, startup items, local admins (via PowerShell companion) | Every 1 hour |

---

## Run a scan right now

```bash
cd /mnt/c/Users/dfaridhtu/projects/host-sentry
export SENTRY_AUTH="Authorization: Bearer $(grep API_SECRET_KEY .env | cut -d= -f2-)"

# Run all jobs
curl -s -X POST -H "$SENTRY_AUTH" http://127.0.0.1:8765/scan/full | python3 -m json.tool

# Run a specific job
curl -s -X POST -H "$SENTRY_AUTH" http://127.0.0.1:8765/scan/integrity
curl -s -X POST -H "$SENTRY_AUTH" http://127.0.0.1:8765/scan/secrets
curl -s -X POST -H "$SENTRY_AUTH" http://127.0.0.1:8765/scan/process
curl -s -X POST -H "$SENTRY_AUTH" http://127.0.0.1:8765/scan/claude
curl -s -X POST -H "$SENTRY_AUTH" http://127.0.0.1:8765/scan/yara
```

---

## After making intentional changes

If you deliberately changed a watched file (updated Claude settings, rotated a key, edited `.bashrc`), re-seed the baseline so the next scan doesn't alert:

```bash
curl -s -H "$SENTRY_AUTH" http://127.0.0.1:8765/baseline/refresh
```

---

## View alerts from the command line

```bash
# Health summary
curl -s http://127.0.0.1:8765/health | python3 -m json.tool

# All unacknowledged alerts
curl -s -H "$SENTRY_AUTH" "http://127.0.0.1:8765/alerts?unacked_only=true" | python3 -m json.tool

# Filter by severity
curl -s -H "$SENTRY_AUTH" "http://127.0.0.1:8765/alerts?severity=critical" | python3 -m json.tool

# Filter by category (integrity | secret | process | claude_audit | yara)
curl -s -H "$SENTRY_AUTH" "http://127.0.0.1:8765/alerts?category=integrity" | python3 -m json.tool
```

---

## Alert categories explained

| Category | Means |
|---|---|
| `integrity` | A watched file changed, appeared, or was deleted |
| `secret` | A credential pattern or high-entropy string was found in a project file |
| `process` | An unexpected listener or outbound connection was detected |
| `claude_audit` | A potentially dangerous Claude tool call was found in conversation history |
| `yara` | A file in Downloads or /tmp matched a malware signature |
| `[Windows]` | Finding from the Windows PowerShell companion script |

---

## Notification behavior

- **Scheduled scan finds new issues** → one summary balloon at end of scan: `"Secret Scan — 3 new findings [HIGH]"`
- **Real-time file change detected** (inotify) → immediate balloon for Critical/High only
- **Same finding in repeated scans** → suppressed for 24 hours (no re-toast)
- **Windows scan findings** → one summary balloon per hour, only for new findings not seen in last 24h

---

## Logs

```bash
# Live daemon log (stdout/stderr)
journalctl --user -u host-sentry -f

# Human-readable alert log
tail -f logs/alerts/alerts.log

# Structured alert log (grep/pipe friendly)
tail -f logs/alerts/alerts.jsonl | python3 -m json.tool
```

---

## Restart / troubleshoot

```bash
# Restart the service
systemctl --user restart host-sentry

# Check for zombie processes (should be only one python3 -m app.main)
ps aux | grep app.main | grep -v grep

# Force-kill any stuck instances
pkill -9 -f "app.main" && systemctl --user start host-sentry

# Check what's on port 8765
fuser 8765/tcp
```

---

## Enable AI triage (optional)

When enabled, medium+ alerts are sent to Claude API for classification (benign / suspicious / malicious) with reasoning. Off by default.

To enable, add to `.env`:

```
AI_TRIAGE_ENABLED=true
ANTHROPIC_API_KEY=sk-ant-...
```

Then restart:

```bash
systemctl --user restart host-sentry
```

---

## Windows Task Scheduler (one-time setup)

Two scheduled tasks need to be imported from Windows PowerShell (run once):

```powershell
# 1. Auto-start WSL service at Windows logon
schtasks /Create /XML "\\wsl$\kali-linux\mnt\c\Users\dfaridhtu\projects\host-sentry\host-sentry-logon.xml" /TN "host-sentry-logon"

# 2. Hourly Windows companion scan (Defender, listeners, tasks, admins)
schtasks /Create /XML "\\wsl$\kali-linux\mnt\c\Users\dfaridhtu\projects\host-sentry\windows-scan-task.xml" /TN "host-sentry-windows-scan"
```

To run the Windows scan manually:

```powershell
powershell.exe -ExecutionPolicy Bypass -File "C:\Users\dfaridhtu\projects\host-sentry\scripts\windows-scan.ps1"
```

---

## Project structure

```
host-sentry/
  app/
    main.py                    # FastAPI app, endpoints, lifespan
    config.py                  # All settings (edit or override via .env)
    scheduler.py               # APScheduler job definitions
    models/schemas.py          # Pydantic models
    database/storage.py        # SQLite via aiosqlite
    services/
      integrity_watcher.py    # File hash baseline + inotify watcher
      secret_scanner.py       # Credential/entropy scanner
      process_watcher.py      # Socket snapshot + diff
      claude_audit.py         # History.jsonl tail + pattern match
      yara_host.py            # YARA scanner
      notifier.py             # Toast + log + Discord backends
      ai_triage.py            # Claude API triage (disabled by default)
  scripts/
    windows-scan.ps1          # PowerShell companion (runs on Windows side)
    start.sh / stop.sh / status.sh
  data/host-sentry.db         # SQLite database
  logs/alerts/                # alerts.log + alerts.jsonl
  .env                        # Secrets and overrides (never commit)
  HOW-TO.md                   # This file
```

---

## Config reference (`.env` overrides)

| Variable | Current value | Description |
|---|---|---|
| `API_SECRET_KEY` | (in .env) | Bearer token — keep secret |
| `TOAST_ENABLED` | `true` | Windows balloon notifications |
| `DISCORD_WEBHOOK_URL` | (blank) | Set to enable Discord alerts |
| `INTEGRITY_INTERVAL_SECONDS` | `14400` | 4 hours |
| `SECRET_SCAN_INTERVAL_SECONDS` | `86400` | 24 hours |
| `PROCESS_CHECK_INTERVAL_SECONDS` | `21600` | 6 hours |
| `CLAUDE_AUDIT_INTERVAL_SECONDS` | `14400` | 4 hours |
| `YARA_SCAN_INTERVAL_SECONDS` | `86400` | 24 hours |
| `AI_TRIAGE_ENABLED` | `false` | Enable Claude API triage |
| `ANTHROPIC_API_KEY` | (blank) | Required for AI triage |

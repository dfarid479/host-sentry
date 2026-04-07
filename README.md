# host-sentry

A standalone workstation security monitor for WSL2/Windows. Runs 24/7 under systemd, independent of any AI coding assistant. Watches for file integrity violations, credential sprawl, dangerous shell patterns, unexpected network activity, and malware signatures — then surfaces everything in a live local dashboard.

Built as a response to the attack surface that comes with running an AI coding assistant (Claude Code) with broad file system and shell access on a development machine.

---

## What it monitors

| Module | What it checks | Interval |
|---|---|---|
| **Integrity watcher** | sha256 baseline of Claude settings, MCP configs, SSH keys, shell rc files, memory files | Every 4h + real-time inotify on WSL paths |
| **Secret scanner** | 14 credential patterns + Shannon entropy detection across all project files and conversation history | Every 24h |
| **Process watcher** | Listening sockets and outbound connections diffed against a known-good allowlist | Every 6h |
| **Claude audit** | Tails `~/.claude/history.jsonl` for dangerous tool-call patterns (curl, base64 decode, authorized_keys writes, rm -rf) | Every 4h |
| **YARA scanner** | Malware signature scan of Downloads and /tmp | Every 24h |
| **Windows companion** | Defender status, scheduled tasks, startup items, local admins, WSL config — via PowerShell + Task Scheduler | Every 1h |

## Threat model

Specifically designed to detect:

- **Hook abuse** — writes to `~/.claude/settings.json` or any project `.claude/settings.local.json` (shell hooks = persistent code execution under your user)
- **MCP server compromise** — changes to `package.json` / `package-lock.json` in MCP server directories after a dependency update
- **Credential sprawl** — API keys, tokens, and private key headers found in project files or conversation history
- **Memory poisoning** — unexpected writes to Claude's persistent memory directory
- **Prompt injection persistence** — any file that Claude reads and that could contain attacker-crafted instructions

## Dashboard

Live dashboard at `http://127.0.0.1:8765/dashboard` — polls every 30 seconds. Click any alert row to expand. Acknowledge directly from the browser (stores API key in localStorage).

![dashboard screenshot placeholder](docs/dashboard.png)

---

## Requirements

- Python 3.11+
- WSL2 (Ubuntu or Kali) with systemd enabled (`systemd=true` in `/etc/wsl.conf`)
- Windows 10/11 (for the PowerShell companion and toast notifications)

## Install

```bash
git clone https://github.com/dfarid479/host-sentry.git
cd host-sentry

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env — generate an API key:
python3 -c "import secrets; print('API_SECRET_KEY=' + secrets.token_urlsafe(32))"
```

## Deploy (WSL systemd)

```bash
# Install the systemd user unit
cp host-sentry.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now host-sentry

# Verify
systemctl --user status host-sentry
curl http://127.0.0.1:8765/health
```

## Windows companion (optional but recommended)

Run once from Windows PowerShell to import both scheduled tasks:

```powershell
# Auto-start WSL service at logon
schtasks /Create /XML "\\wsl$\kali-linux\mnt\c\Users\<you>\projects\host-sentry\host-sentry-logon.xml" /TN "host-sentry-logon"

# Hourly Windows-side scan
schtasks /Create /XML "\\wsl$\kali-linux\mnt\c\Users\<you>\projects\host-sentry\windows-scan-task.xml" /TN "host-sentry-windows-scan"
```

---

## Usage

```bash
export SENTRY_AUTH="Authorization: Bearer $(grep API_SECRET_KEY .env | cut -d= -f2-)"

# Run a scan now
curl -X POST -H "$SENTRY_AUTH" http://127.0.0.1:8765/scan/full

# List unacknowledged alerts
curl -H "$SENTRY_AUTH" "http://127.0.0.1:8765/alerts?unacked_only=true" | python3 -m json.tool

# Re-seed baseline after intentional file changes
curl -H "$SENTRY_AUTH" http://127.0.0.1:8765/baseline/refresh
```

See [HOW-TO.md](HOW-TO.md) for the full operator guide.

---

## AI triage (optional)

Built in, disabled by default. When enabled, medium+ alerts are sent to Claude API for classification (benign / suspicious / malicious) with reasoning. Each triage call includes the last 10 alerts as context so the model can identify execution chains across findings, not just classify in isolation.

To enable, add to `.env`:

```
AI_TRIAGE_ENABLED=true
ANTHROPIC_API_KEY=sk-ant-...
```

Then install the optional dependency and restart:

```bash
pip install anthropic
systemctl --user restart host-sentry
```

---

## Configuration

All settings are in `app/config.py` and can be overridden via `.env`. Key variables:

| Variable | Default | Description |
|---|---|---|
| `API_SECRET_KEY` | (required) | Bearer token for the local API |
| `WATCH_PATHS` | (see config.py) | Colon-separated paths to hash-monitor |
| `SECRET_SCAN_PATHS` | (see config.py) | Paths for credential/entropy scanning |
| `TOAST_ENABLED` | `true` | Windows balloon notifications |
| `DISCORD_WEBHOOK_URL` | (blank) | Optional Discord alerts |
| `AI_TRIAGE_ENABLED` | `false` | Enable Claude API triage |
| `INTEGRITY_INTERVAL_SECONDS` | `14400` | 4 hours |
| `PROCESS_CHECK_INTERVAL_SECONDS` | `21600` | 6 hours |
| `CLAUDE_AUDIT_INTERVAL_SECONDS` | `14400` | 4 hours |

---

## Stack

- **FastAPI** + **uvicorn** — API and dashboard server
- **APScheduler** — periodic scan jobs
- **watchdog** — inotify real-time file watching (WSL native paths)
- **aiosqlite** — async SQLite for baselines, alerts, state
- **YARA** (optional) — malware signature scanning
- **anthropic** (optional) — AI triage

---

## Blog post

[host-sentry: A Local Security Monitor for the Machine Running Claude Code](https://danielfarid.github.io)

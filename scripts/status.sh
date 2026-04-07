#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
PID_FILE="$PROJECT_DIR/data/sentry.pid"
PORT=$(grep '^PORT=' "$PROJECT_DIR/.env" 2>/dev/null | cut -d= -f2- || echo "8765")

# Process check
if [[ -f "$PID_FILE" ]]; then
    PID=$(cat "$PID_FILE")
    if kill -0 "$PID" 2>/dev/null; then
        echo "Process: RUNNING (pid $PID)"
    else
        echo "Process: DEAD (stale PID file)"
    fi
else
    echo "Process: NOT RUNNING"
fi

# HTTP health check (most reliable indicator)
echo ""
if command -v curl &>/dev/null; then
    curl -sf "http://127.0.0.1:${PORT}/health" | python3 -m json.tool 2>/dev/null \
        || echo "HTTP health check FAILED (bot may not be ready yet)"
fi

# Recent alerts
echo ""
echo "--- Recent unacknowledged alerts ---"
if [[ -f "$PROJECT_DIR/logs/alerts/alerts.log" ]]; then
    grep -E '^\[' "$PROJECT_DIR/logs/alerts/alerts.log" | tail -10
else
    echo "(no alerts log yet)"
fi

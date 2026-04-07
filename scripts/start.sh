#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
PID_FILE="$PROJECT_DIR/data/sentry.pid"

cd "$PROJECT_DIR"

if [[ -f "$PID_FILE" ]]; then
    PID=$(cat "$PID_FILE")
    if kill -0 "$PID" 2>/dev/null; then
        echo "host-sentry already running (pid $PID)"
        exit 0
    fi
    rm -f "$PID_FILE"
fi

if [[ ! -f "venv/bin/activate" ]]; then
    echo "Creating venv..."
    python3 -m venv venv
    source venv/bin/activate
    pip install -q -r requirements.txt
else
    source venv/bin/activate
fi

mkdir -p data logs/alerts

nohup python3 -m app.main > logs/sentry.log 2>&1 &
echo $! > "$PID_FILE"
echo "host-sentry started (pid $(cat $PID_FILE))"
echo "Logs: $PROJECT_DIR/logs/sentry.log"
echo "Alerts: $PROJECT_DIR/logs/alerts/alerts.log"

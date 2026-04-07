#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
PID_FILE="$PROJECT_DIR/data/sentry.pid"

if [[ ! -f "$PID_FILE" ]]; then
    echo "No PID file — trying pkill"
    pkill -f "app.main" && echo "Stopped" || echo "Not running"
    exit 0
fi

PID=$(cat "$PID_FILE")
if kill -0 "$PID" 2>/dev/null; then
    kill "$PID"
    rm -f "$PID_FILE"
    echo "host-sentry stopped (pid $PID)"
else
    echo "Process $PID not running — cleaning up PID file"
    rm -f "$PID_FILE"
fi

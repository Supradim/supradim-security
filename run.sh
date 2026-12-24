#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

PORT="${PORT:-8000}"
HOST="${HOST:-127.0.0.1}"

echo "Starting OpenDevin Security Demo at http://${HOST}:${PORT}"
exec python3 -m uvicorn backend.main:app --host "$HOST" --port "$PORT" --reload

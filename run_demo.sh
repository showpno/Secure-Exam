#!/usr/bin/env bash
# SecureExam — POSIX launcher. Starts the storage service (5002) and the local
# client (5001), both bound to loopback. Ctrl-C stops both.
set -euo pipefail
cd "$(dirname "$0")"

VENV="${SECUREEXAM_VENV:-.venv}"
PY="$VENV/bin/python"
if [ ! -x "$PY" ]; then
  echo "Creating virtual environment in $VENV ..."
  PYBIN="${PYTHON:-}"
  if [ -z "$PYBIN" ]; then
    if command -v python3.12 >/dev/null 2>&1; then PYBIN=python3.12; else PYBIN=python3; fi
  fi
  "$PYBIN" -m venv "$VENV"
  "$VENV/bin/pip" install -q -r requirements.txt
fi

export SECUREEXAM_STORAGE_PORT="${SECUREEXAM_STORAGE_PORT:-5002}"
export SECUREEXAM_CLIENT_PORT="${SECUREEXAM_CLIENT_PORT:-5001}"
export SECUREEXAM_STORAGE_URL="http://127.0.0.1:${SECUREEXAM_STORAGE_PORT}"

echo "Storage  : http://127.0.0.1:${SECUREEXAM_STORAGE_PORT}"
echo "Client   : http://127.0.0.1:${SECUREEXAM_CLIENT_PORT}"
echo "Data     : storage/data/secureexam.sqlite3   Profiles: client/profiles/"

"$PY" -m storage.app &
STORAGE_PID=$!
sleep 1
"$PY" -m client.app &
CLIENT_PID=$!

trap 'echo; echo "Stopping..."; kill $STORAGE_PID $CLIENT_PID 2>/dev/null || true' INT TERM
echo "Open http://127.0.0.1:${SECUREEXAM_CLIENT_PORT} in your browser. Ctrl-C to stop."
wait

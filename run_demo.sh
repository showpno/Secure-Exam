#!/usr/bin/env bash
# SecureExam launcher for Linux and macOS. Creates .venv and installs the
# packages if needed, then starts both services. Ctrl+C stops them.
set -euo pipefail
cd "$(dirname "$0")"

VENV="${SECUREEXAM_VENV:-.venv}"
PY="$VENV/bin/python"
CHECK='import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'

if [ ! -x "$PY" ]; then
  PYBIN=""
  for candidate in ${PYTHON:-} python3 python3.14 python3.13 python3.12 python; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c "$CHECK" 2>/dev/null; then
      PYBIN="$candidate"; break
    fi
  done
  if [ -z "$PYBIN" ]; then
    echo "ERROR: Python 3.12 or newer was not found. Install it from https://www.python.org/downloads/" >&2
    exit 1
  fi
  echo "Creating the virtual environment in $VENV ..."
  if ! "$PYBIN" -m venv "$VENV"; then
    echo "ERROR: could not create $VENV. On Debian/Ubuntu run: sudo apt install python3-venv" >&2
    exit 1
  fi
fi

if ! "$PY" -c "import flask, Crypto, argon2, requests" 2>/dev/null; then
  echo "Installing the required packages (first run only, needs internet) ..."
  "$PY" -m pip install -q -r requirements.txt
fi

exec "$PY" scripts/launch.py

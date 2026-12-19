#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "Error: Python 3.10+ is required. Install Python from https://www.python.org/downloads/ and re-run."
  exit 1
fi

REQ_FILE="backend/requirements.txt"
VENV_DIR=".venv"
STAMP_FILE="${VENV_DIR}/.reqs_sha256"

if [ ! -d "$VENV_DIR" ]; then
  echo "Creating isolated Python virtual environment in ${VENV_DIR}..."
  "$PYTHON_BIN" -m venv "$VENV_DIR"
fi

# Compute requirements checksum to reinstall only when dependencies change
if command -v sha256sum >/dev/null 2>&1; then
  CUR_HASH="$(sha256sum "$REQ_FILE" | awk '{print $1}')"
else
  CUR_HASH="$(shasum -a 256 "$REQ_FILE" | awk '{print $1}')"
fi

OLD_HASH=""
if [ -f "$STAMP_FILE" ]; then
  OLD_HASH="$(cat "$STAMP_FILE")"
fi

if [ "$CUR_HASH" != "$OLD_HASH" ]; then
  echo "Installing TraceLens dependencies into ${VENV_DIR}..."
  "${VENV_DIR}/bin/python" -m pip install --upgrade pip
  if [ -d "wheels" ] && ls wheels/*.whl >/dev/null 2>&1; then
    echo "Detected bundled offline wheels/ directory — installing offline..."
    "${VENV_DIR}/bin/python" -m pip install --no-index --find-links wheels -r "$REQ_FILE"
  else
    "${VENV_DIR}/bin/python" -m pip install -r "$REQ_FILE"
  fi
  echo "$CUR_HASH" > "$STAMP_FILE"
fi

HOST="127.0.0.1"
PORT="${PORT:-8000}"
URL="http://${HOST}:${PORT}"

echo ""
echo "Starting TraceLens OSINT Workbench on ${URL}"
echo "Bound strictly to localhost (127.0.0.1). Press Ctrl+C to stop."
echo ""

# Best-effort open browser after a short delay (skip with NO_BROWSER=1)
if [ "${NO_BROWSER:-0}" != "1" ]; then
  (
    sleep 1.4
    if command -v open >/dev/null 2>&1; then
      open "$URL" >/dev/null 2>&1 || true
    elif command -v xdg-open >/dev/null 2>&1; then
      xdg-open "$URL" >/dev/null 2>&1 || true
    fi
  ) &
fi

exec "${VENV_DIR}/bin/uvicorn" backend.app.main:app --host "$HOST" --port "$PORT"

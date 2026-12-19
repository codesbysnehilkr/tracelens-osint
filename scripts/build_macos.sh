#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "Building standalone macOS executable (dist/TraceLens & dist/TraceLens.app)..."

VENV=".venv"
if [ ! -d "$VENV" ]; then
  python3 -m venv "$VENV"
  "${VENV}/bin/python" -m pip install --upgrade pip
  "${VENV}/bin/python" -m pip install -r backend/requirements.txt
fi

"${VENV}/bin/python" -m pip install --quiet pyinstaller
"${VENV}/bin/pyinstaller" --noconfirm --clean tracelens.spec

echo ""
echo "SUCCESS! Built:"
echo "  dist/TraceLens      (standalone binary)"
echo "  dist/TraceLens.app  (macOS application bundle)"
echo ""

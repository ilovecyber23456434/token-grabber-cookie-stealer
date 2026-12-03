#!/usr/bin/env bash
set -uo pipefail

cd "$(dirname "$0")" || exit 1

echo
echo " === setup (linux) ==="
echo

MAIN="main.py"
REQ="requirements.txt"

find_python() {
    for candidate in python3 python; do
        if command -v "$candidate" >/dev/null 2>&1; then
            if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
                printf '%s' "$candidate"
                return 0
            fi
        fi
    done
    return 1
}

PY_CMD="$(find_python)" || true
if [ -z "$PY_CMD" ]; then
    echo "  [!] Python 3.10+ not found."
    echo "      Install it: sudo apt install python3 python3-venv python3-pip"
    echo "      (or use your distribution's package manager)."
    echo
    read -r -p "  Press Enter to exit..." _
    exit 1
fi

echo "  [*] Python detected: $("$PY_CMD" --version 2>&1) ($(command -v "$PY_CMD"))"
echo

if [ ! -f "$REQ" ]; then
    echo "  [!] $REQ not found in $(pwd)"
    echo
    read -r -p "  Press Enter to exit..." _
    exit 1
fi

if [ ! -x .venv/bin/python ]; then
    echo "  [*] Creating .venv virtual environment..."
    rm -rf .venv
    if ! "$PY_CMD" -m venv .venv; then
        echo "  [!] Failed to create venv. Install python3-venv."
        echo
        read -r -p "  Press Enter to exit..." _
        exit 1
    fi
fi

source .venv/bin/activate

echo "  [*] Updating pip..."
if ! python -m pip install --upgrade pip --disable-pip-version-check; then
    echo "  [.] Pip upgrade skipped."
fi

echo
echo "  [*] Installing modules from $REQ..."
if ! python -m pip install -r "$REQ" --disable-pip-version-check; then
    echo "  [!] Module installation failed."
    echo
    read -r -p "  Press Enter to exit..." _
    exit 1
fi

echo
echo "  [*] All modules installed in .venv."
echo

if [ ! -f "$MAIN" ]; then
    echo "  [!] $MAIN not found in $(pwd)"
    echo
    read -r -p "  Press Enter to exit..." _
    exit 1
fi

echo "  [*] Launching $MAIN..."
echo
if command -v clear >/dev/null 2>&1; then
    clear
fi
python "$MAIN"
CODE=$?

echo
if [ "$CODE" -ne 0 ]; then
    echo "  [!] $MAIN exited with code $CODE."
else
    echo "  [*] Done."
fi
echo
read -r -p "  Press Enter to exit..." _
exit "$CODE"

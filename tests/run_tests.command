#!/bin/zsh
set -e

TESTS_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$TESTS_DIR")"
PYTHON="$PROJECT_DIR/.venv/bin/python"

if [[ ! -x "$PYTHON" ]]; then
    print -u2 "Virtualenv Python not found at: $PYTHON"
    exit 1
fi

cd "$TESTS_DIR"
exec "$PYTHON" -m pytest -q "$@"
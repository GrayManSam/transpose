#!/bin/sh
# The gate: every check must pass before work is reported or merged.
set -eu
cd "$(dirname "$0")/.."
py=${PYTHON:-.venv/bin/python}
"$py" -m ruff check src tests scripts
"$py" -m ruff format --check src tests scripts
"$py" -m mypy
nice -n 10 "$py" -m pytest "$@"

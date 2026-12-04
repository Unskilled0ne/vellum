#!/usr/bin/env bash
# Run the vellum tamper-evidence proof inside a pinned Python image.
# -I isolates the interpreter so nothing is imported from the data directory.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
docker run --rm -v "$PWD":/w -w /w python:3.12-slim python3 -I tests/test_integrity.py

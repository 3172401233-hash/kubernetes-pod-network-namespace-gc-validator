#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "== Python compile =="
python3 -m compileall -q netns_gc tests

echo "== Unit/integration tests =="
python3 -m unittest discover -s tests -v

echo "== Acceptance report =="
python3 -m netns_gc acceptance --seed 72938 --samples 300 --output artifacts/netns-gc-acceptance-report.json

echo "All checks passed."

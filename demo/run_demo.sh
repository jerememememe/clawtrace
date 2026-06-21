#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
cd "$ROOT"
echo "==> ClawTrace watching a (benign) injected worker"
echo "==> Note: worker runs with NO approval gating; ClawTrace sees syscalls anyway"
echo
set +e
python3 -m clawtrace --fail-severity HIGH run -- bash demo/malicious_worker.sh
rc=$?
set -e
echo
echo "==> ClawTrace exit code: $rc  (2 = HIGH-or-worse alert fired, gates CI / pre-apply)"

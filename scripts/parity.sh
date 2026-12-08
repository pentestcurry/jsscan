#!/usr/bin/env bash
# Store/parity tool runner for the Rust tree — see docs/RUST_PORT.md.
#
#   ./scripts/parity.sh 0 data/scans.db /tmp/scans-copy.db --tables scan_secrets,scan_params
#   ./scripts/parity.sh 2 --csv crates/jsscan-secrets/testdata/bench_self.csv
#   ./scripts/parity.sh 3 --dir <extract-fixture-dir>
#
# Exit codes are the tool's: 0 identical, 1 differences, 2 could not run.
set -euo pipefail
cd "$(dirname "$0")/.."

phase="${1:-}"
if [ -z "$phase" ]; then
  echo "usage: scripts/parity.sh <phase> [args...]" >&2
  exit 2
fi
shift

case "$phase" in
  0) exec cargo run -q --release -p jsscan-parity -- store-diff "$@" ;;
  2) exec cargo run -q --release -p jsscan-parity -- corpus "$@" ;;
  3) exec cargo run -q --release -p jsscan-parity -- extract "$@" ;;
  *)
    echo "parity.sh: no gate for phase $phase" >&2
    exit 2
    ;;
esac

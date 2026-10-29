#!/usr/bin/env bash
# One gate for a port wave. Prints PASS/FAIL per stage and nothing else.
#
#   ./scripts/rust-gate.sh                          # fmt + clippy + tests
#   ./scripts/rust-gate.sh left.db right.db         # …and the store parity gate
#
# The store parity gate compares two SQLite files (order-independent row multisets and
# schema), which is what `scripts/parity.sh 0` does. Both must be copies; the Go server
# migrates whatever it opens.
#
# Exit codes: 0 all stages passed, 1 a stage failed.
set -uo pipefail
cd "$(dirname "$0")/.."

logdir="${TMPDIR:-/tmp}/jsscan-gate"
mkdir -p "$logdir"
fail=0

stage() {
  local name="$1"
  shift
  if "$@" >"$logdir/$name.log" 2>&1; then
    printf '%-7s PASS\n' "$name"
  else
    printf '%-7s FAIL  (%s)\n' "$name" "$logdir/$name.log"
    tail -n 20 "$logdir/$name.log" | sed 's/^/        /'
    fail=1
  fi
}

stage fmt    cargo fmt --all -- --check
stage clippy cargo clippy --workspace --all-targets -- -D warnings
stage tests  cargo test --workspace

if [ "$#" -ge 2 ]; then
  stage parity ./scripts/parity.sh 0 "$1" "$2"
elif [ "$#" -eq 1 ]; then
  echo "parity  SKIP  (needs two stores: left.db right.db)"
fi

exit "$fail"

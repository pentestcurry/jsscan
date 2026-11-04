#!/usr/bin/env bash
# Store-differential gate: one seeded store, two copies, every read compared by value.
#
#   ./scripts/parity-fixture.sh
#
# The route gate compares status codes and top-level keys; this one fails on a
# wrong count or a dropped field. The fixture is the stress seed (a synthetic
# scan with hosts, URLs, params, secrets, findings, nuclei, auth-diff and
# evidence), never the operator's store.
#
# Exit codes: 0 identical, 1 differences, 2 could not run.
set -uo pipefail
cd "$(dirname "$0")/.."

work="$(mktemp -d)"
go_port=8115
rust_port=8116
go_pid=""
rust_pid=""
cleanup() {
  [ -n "$rust_pid" ] && kill "$rust_pid" 2>/dev/null || true
  [ -n "$go_pid" ] && kill "$go_pid" 2>/dev/null || true
  if [ "${JSSCAN_PARITY_KEEP:-0}" = "1" ]; then
    echo "kept: $work"
  else
    rm -rf "$work"
  fi
}
trap cleanup EXIT

mkdir -p "$work/seed" "$work/go" "$work/rust"
cargo build -q -p jsscan-server || exit 2
CGO_ENABLED=0 go build -o "$work/go-bin" ./cmd/serve || exit 2
CGO_ENABLED=0 go build -o "$work/seed-bin" ./harness/tests/stress/seed || exit 2

scan1="stress0000000000000000000000000000"
scan2="stress0000000000000000000000000001"
"$work/seed-bin" "$work/seed" "$scan1" fixture.test || exit 2
"$work/seed-bin" "$work/seed" "$scan2" fixture.test || exit 2

# .backup is self-contained (it folds the WAL); a bare cp of the db could miss
# the newest frames. Copy before either server opens its handle.
sqlite3 "$work/seed/scans.db" ".backup '$work/go/scans.db'" || exit 2
sqlite3 "$work/seed/scans.db" ".backup '$work/rust/scans.db'" || exit 2

"$work/go-bin" -addr "127.0.0.1:$go_port" -data "$work/go" -policy "$work/policy.md" \
  > "$work/go.log" 2>&1 &
go_pid=$!
JSSCAN_ADDR="127.0.0.1:$rust_port" ./target/debug/jsscan-server "$work/rust/scans.db" \
  > "$work/rust.log" 2>&1 &
rust_pid=$!

ready=""
for _ in $(seq 1 240); do
  if curl -fsS "http://127.0.0.1:$go_port/api/health" >/dev/null 2>&1 \
    && curl -fsS "http://127.0.0.1:$rust_port/api/health" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.25
done
if [ -z "$ready" ]; then
  echo "a server did not become ready (go log: $work/go.log, rust log: $work/rust.log)"
  exit 2
fi

python3 harness/tests/stress/reads.py \
  --a "http://127.0.0.1:$go_port" \
  --b "http://127.0.0.1:$rust_port" \
  --scan "$scan1" --scan2 "$scan2"

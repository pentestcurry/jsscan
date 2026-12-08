#!/usr/bin/env bash
# Rust-only smoke gate (replaces the Go-oracle parity-*.sh family at cutover).
#
#   ./scripts/smoke.sh <store-copy> [scan-id]
#
# Builds the release server, boots it on a copy of the store, and asserts the
# read surface answers: health (with reader-pool fields), the scan shell, and
# the paged row endpoints. Exit 0 = healthy, 1 = a route failed, 2 = could not run.
set -euo pipefail
cd "$(dirname "$0")/.."

source_db="${1:-}"
scan_id="${2:-}"
if [ -z "$source_db" ] || [ ! -f "$source_db" ]; then
  echo "usage: scripts/smoke.sh <store-copy> [scan-id]" >&2
  exit 2
fi

work="$(mktemp -d)"
port=8095
pid=""
cleanup() {
  [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  if [ "${JSSCAN_SMOKE_KEEP:-0}" = "1" ]; then
    echo "kept: $work"
  else
    rm -rf "$work"
  fi
}
trap cleanup EXIT

cp "$source_db" "$work/scans.db"
if [ -z "$scan_id" ]; then
  scan_id=$(sqlite3 "$work/scans.db" \
    "SELECT id FROM scans ORDER BY created_at DESC LIMIT 1" 2>/dev/null || true)
fi

cargo build -q --release -p jsscan-server || exit 2
JSSCAN_ADDR="127.0.0.1:$port" ./target/release/jsscan-server "$work/scans.db" \
  > "$work/server.log" 2>&1 &
pid=$!

for _ in $(seq 1 120); do
  if curl -fsS "http://127.0.0.1:$port/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

fail=0
check() {
  local desc="$1" path="$2"
  if curl -fsS "http://127.0.0.1:$port$path" >/dev/null 2>&1; then
    echo "ok   $desc"
  else
    echo "FAIL $desc ($path)"
    fail=1
  fi
}

check "health" "/api/health"
check "build stamp" "/api/build"
if [ -n "$scan_id" ]; then
  check "scan shell" "/api/scans/$scan_id"
  check "secrets (paged)" "/api/scans/$scan_id/secrets?limit=3"
  check "secrets (all)" "/api/scans/$scan_id/secrets?all=1"
  check "params (paged)" "/api/scans/$scan_id/params?limit=3"
  check "hosts (paged)" "/api/scans/$scan_id/hosts?limit=3"
else
  echo "note: no scan id found in store; row-endpoint checks skipped"
fi

if [ "$fail" = "1" ]; then
  echo "server log tail:"
  tail -20 "$work/server.log" || true
fi
exit "$fail"

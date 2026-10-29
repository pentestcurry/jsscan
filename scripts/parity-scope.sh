#!/usr/bin/env bash
# URL-scope parity gate (Phase 1, read layer).
#
# Runs the same store through both implementations and compares the numbers the
# dashboard's scan page shows first:
#
#   - the Rust read layer, via the scanstats example
#   - the Go dashboard, via GET /api/scans/{id} → url_scope
#
# The store is copied first: the Go server migrates what it opens, and a gate
# must never touch the live file.
#
#   ./scripts/parity-scope.sh /tmp/go-a.db [scan-id]
#
# Exit codes: 0 identical, 1 differences, 2 could not run.
set -euo pipefail
cd "$(dirname "$0")/.."

source_db="${1:-}"
scan_id="${2:-}"
if [ -z "$source_db" ] || [ ! -f "$source_db" ]; then
  echo "usage: scripts/parity-scope.sh <source.db> [scan-id]" >&2
  exit 2
fi

work="$(mktemp -d)"
port=8098
pid=""
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

cp "$source_db" "$work/scans.db"
# shellcheck disable=SC1090
if [ -z "$scan_id" ]; then
  scan_id=$(sqlite3 "$work/scans.db" \
    "SELECT scan_id FROM scan_urls GROUP BY scan_id ORDER BY COUNT(*) DESC LIMIT 1")
fi
echo "scan: $scan_id"

echo "--- rust ---"
cargo run -q -p jsscan-store --example scanstats -- "$work/scans.db" "$scan_id" > "$work/rust.json"
cat "$work/rust.json"

CGO_ENABLED=0 go build -o "$work/jsscan-go" ./cmd/serve
"$work/jsscan-go" -addr "127.0.0.1:$port" -data "$work" -policy "$work/policy.md" \
  > "$work/go.log" 2>&1 &
pid=$!
for _ in $(seq 1 80); do
  if curl -fsS "http://127.0.0.1:$port/api/health" >/dev/null 2>&1; then break; fi
  sleep 0.25
done

curl -sS "http://127.0.0.1:$port/api/scans/$scan_id" > "$work/go-scan.json"
python3 - "$work/go-scan.json" "$work/go.json" <<'PY'
import json, sys
scan = json.load(open(sys.argv[1]))
json.dump(scan.get("url_scope"), open(sys.argv[2], "w"), indent=2)
PY

echo "--- go ---"
cat "$work/go.json"

echo "--- compare ---"
python3 - "$work/rust.json" "$work/go.json" <<'PY'
import json, sys
rust = json.load(open(sys.argv[1]))
go = json.load(open(sys.argv[2]))
if go is None:
    print("go: url_scope missing from the response")
    sys.exit(2)
same = True
for key in sorted(set(rust) | set(go)):
    left, right = rust.get(key), go.get(key)
    if left != right:
        same = False
    print(f"  {key:22} rust={left!s:>10}  go={right!s:>10}  {'ok' if left == right else 'DIFF'}")
print("IDENTICAL" if same else "DIFFERENCES")
sys.exit(0 if same else 1)
PY

#!/usr/bin/env bash
# Route-level parity gate: the same request to the Go and Rust servers, on copies.
#
#   ./scripts/parity-routes.sh <live-store-copy> [scan-id]
#
# Both servers run from their own copy of the store (two writers on one SQLite file is a
# corruption risk, not a test). The Go binary remains the oracle until cutover, so a
# route the Rust server does not answer shows as `missing`, not as a pass.
#
# Only GET routes are exercised. Mutations need their own body sets and ordering; they
# are Wave 11's gate, and running them here would let a delete change the answers of the
# reads that follow.
#
# Exit codes: 0 identical statuses and top-level keys, 1 differences, 2 could not run.
set -euo pipefail
cd "$(dirname "$0")/.."

source_db="${1:-}"
scan_id="${2:-}"
if [ -z "$source_db" ] || [ ! -f "$source_db" ]; then
  echo "usage: scripts/parity-routes.sh <live-store-copy> [scan-id]" >&2
  exit 2
fi

work="$(mktemp -d)"
go_port=8096
rust_port=8095
go_pid=""
rust_pid=""
cleanup() {
  # `cargo run` is a parent: kill its child too, or the server outlives the gate and
  # holds the port for the next run.
  [ -n "$rust_pid" ] && pkill -P "$rust_pid" 2>/dev/null || true
  [ -n "$rust_pid" ] && kill "$rust_pid" 2>/dev/null || true
  [ -n "$go_pid" ] && kill "$go_pid" 2>/dev/null || true
  if [ "${JSSCAN_PARITY_KEEP:-0}" = "1" ]; then
    echo "kept: $work"
  else
    rm -rf "$work"
  fi
}
trap cleanup EXIT

cp "$source_db" "$work/go.db"
cp "$source_db" "$work/rust.db"
if [ -z "$scan_id" ]; then
  scan_id=$(sqlite3 "$work/go.db" \
    "SELECT scan_id FROM scan_urls GROUP BY scan_id ORDER BY COUNT(*) DESC LIMIT 1")
fi
domain=$(sqlite3 "$work/go.db" \
  "SELECT domain FROM scans WHERE id='$scan_id' LIMIT 1" 2>/dev/null || echo "example.com")
echo "scan: $scan_id  domain: $domain"

grep -hoE '"GET /[^"]*"' cmd/serve/server.go cmd/serve/handlers_admin.go \
  cmd/serve/modules_netvapt.go 2>/dev/null \
  | sed -E 's/^"GET //; s/"$//' \
  | sed -e 's|{\$}||' -e "s/{id}/$scan_id/g" -e "s/{domain}/$domain/g" \
  | sort -u > "$work/routes.txt"

# The netvapt module builds its patterns from the base the host hands it, so its paths
# are not literals in the route table. They are still the contract.
printf '%s\n' "/api/m/netvapt/interfaces" "/api/m/netvapt/runs" \
  "/api/m/netvapt/runs/missing" >> "$work/routes.txt"
sort -u -o "$work/routes.txt" "$work/routes.txt"
echo "go GET routes: $(wc -l < "$work/routes.txt")"

CGO_ENABLED=0 go build -o "$work/jsscan-go" ./cmd/serve
"$work/jsscan-go" -addr "127.0.0.1:$go_port" -data "$work" -policy "$work/policy.md" \
  > "$work/go.log" 2>&1 &
go_pid=$!

JSSCAN_ADDR="127.0.0.1:$rust_port" cargo run -q -p jsscan-server -- "$work/rust.db" \
  > "$work/rust.log" 2>&1 &
rust_pid=$!

for _ in $(seq 1 160); do
  if curl -fsS "http://127.0.0.1:$go_port/api/health" >/dev/null 2>&1 \
    && curl -fsS "http://127.0.0.1:$rust_port/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

python3 - "$work/routes.txt" "http://127.0.0.1:$go_port" "http://127.0.0.1:$rust_port" <<'PY'
import json
import sys
import urllib.error
import urllib.request

routes = [line.strip() for line in open(sys.argv[1]) if line.strip()]
go_base, rust_base = sys.argv[2], sys.argv[3]


def get(base, path):
    request = urllib.request.Request(base + path, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()
    except Exception as error:  # connection refused, timeout
        return 0, str(error).encode()


def keys(body):
    try:
        value = json.loads(body)
    except Exception:
        return None
    return sorted(value) if isinstance(value, dict) else ["<array>"]


rows = []
for path in routes:
    go_status, go_body = get(go_base, path)
    rust_status, rust_body = get(rust_base, path)
    go_keys, rust_keys = keys(go_body), keys(rust_body)
    same_status = go_status == rust_status
    same_keys = go_keys == rust_keys
    if rust_status == 0:
        verdict = "missing"
    elif same_status and same_keys:
        verdict = "ok"
    else:
        verdict = "DIFF"
    rows.append((verdict, path, go_status, rust_status))
    detail = ""
    if verdict == "DIFF":
        detail = f"  go_keys={go_keys} rust_keys={rust_keys}"
    print(f"  {verdict:7} {path:52} go={go_status:<3} rust={rust_status:<3}{detail}")

total = len(rows)
missing = sum(1 for row in rows if row[0] == "missing")
diffs = sum(1 for row in rows if row[0] == "DIFF")
print(f"\n{total - missing - diffs}/{total} identical, {missing} missing, {diffs} differing")
sys.exit(0 if missing == 0 and diffs == 0 else 1)
PY

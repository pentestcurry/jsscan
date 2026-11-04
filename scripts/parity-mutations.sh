#!/usr/bin/env bash
# Mutation parity: the same mutating request to both servers, on identical stores.
#
#   ./scripts/parity-mutations.sh
#
# The GET gate (`parity-routes.sh`) cannot exercise mutations: they change the answers of
# the reads that follow, and a shared fixture would make later routes depend on earlier
# writes. This gate gives each server its own throwaway store, sends the same requests in
# the same order, and compares the response bodies by value — a mutation that answers with
# the wrong shell is exactly the kind of drift a status-code check cannot see.
#
# Exit codes: 0 identical, 1 differences, 2 could not run.
set -uo pipefail
cd "$(dirname "$0")/.."

work="$(mktemp -d)"
go_port=8111
rust_port=8112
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

mkdir -p "$work/go" "$work/rust"
cargo build -q -p jsscan-server || exit 2
CGO_ENABLED=0 go build -o "$work/go-bin" ./cmd/serve || exit 2

"$work/go-bin" -addr "127.0.0.1:$go_port" -data "$work/go" -policy "$work/policy.md" \
  > "$work/go.log" 2>&1 &
go_pid=$!
JSSCAN_ADDR="127.0.0.1:$rust_port" ./target/debug/jsscan-server "$work/rust/scans.db" \
  > "$work/rust.log" 2>&1 &
rust_pid=$!

for _ in $(seq 1 160); do
  if curl -fsS "http://127.0.0.1:$go_port/api/health" >/dev/null 2>&1 \
    && curl -fsS "http://127.0.0.1:$rust_port/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

# The same scan row on both sides; the fixture is the request sequence, not a store.
for db in "$work/go/scans.db" "$work/rust/scans.db"; do
  # A real Options row always carries `live` (Go has no omitempty), so the fixture
  # does too; an artificial '{}' would make the two decoders disagree on the
  # default, which is not a product difference.
  sqlite3 "$db" "INSERT INTO scans (id,domain,status,created_at,options_json) VALUES
                   ('m1','example.test','done','2026-01-01T00:00:00Z','{\"live\":false}'),
                   ('m2','example.test','done','2026-01-01T00:00:00Z','{\"live\":false}'),
                   ('m3','example.test','done','2026-01-01T00:00:00Z','{\"live\":false}');"
done

failures=0
compare() {
  local label=$1
  shift
  local method=$1
  local path=$2
  local body=${3:-}

  local go_args=(-s -X "$method" -H 'content-type: application/json')
  local rust_args=(-s -X "$method" -H 'content-type: application/json')
  [ -n "$body" ] && go_args+=(--data "$body") && rust_args+=(--data "$body")

  curl "${go_args[@]}" "http://127.0.0.1:$go_port$path" > "$work/go.json"
  curl "${rust_args[@]}" "http://127.0.0.1:$rust_port$path" > "$work/rust.json"

  python3 - "$work/go.json" "$work/rust.json" "$label" <<'PY'
import json, sys

go_raw, rust_raw, label = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    go = json.load(open(go_raw))
    rust = json.load(open(rust_raw))
except Exception as error:
    print(f"  DIFF    {label}: unreadable body ({error})")
    sys.exit(1)

problems = []

def walk(a, b, where=""):
    if len(problems) > 6:
        return
    if type(a) is not type(b) and not (isinstance(a, (int, float)) and isinstance(b, (int, float))):
        problems.append(f"type {where}: {type(a).__name__} vs {type(b).__name__}")
        return
    if isinstance(a, dict):
        for key in sorted(set(a) | set(b)):
            if key not in a:
                problems.append(f"extra {where}.{key}")
            elif key not in b:
                problems.append(f"absent {where}.{key}")
            else:
                walk(a[key], b[key], f"{where}.{key}")
    elif isinstance(a, list):
        if len(a) != len(b):
            problems.append(f"length {where}: {len(a)} vs {len(b)}")
        for index, (x, y) in enumerate(zip(a, b)):
            walk(x, y, f"{where}[{index}]")
    elif a != b:
        problems.append(f"value {where}: {repr(a)[:60]} vs {repr(b)[:60]}")

walk(go, rust)
print(f"  {'DIFF' if problems else 'ok  '} {label}")
for problem in problems[:6]:
    print("       " + problem)
sys.exit(1 if problems else 0)
PY
  [ $? -ne 0 ] && failures=$((failures + 1))
}

compare "POST exclude" POST "/api/scans/m1/exclude" \
  '{"hosts":["A.Example"],"text":"1. b.example\n2. c.example"}'
compare "POST exclude-urls" POST "/api/scans/m1/exclude-urls" \
  '{"patterns":["https://example.test/private/"]}'
compare "PATCH schedule" PATCH "/api/scans/m1/schedule" \
  '{"schedule_interval_min":90,"webhook_url":"https://hooks.example/x"}'
# The mutation's effect, not just its status: the stored options must agree.
compare "GET scan after schedule" GET "/api/scans/m1"
compare "PATCH schedule invalid" PATCH "/api/scans/m1/schedule" \
  '{"schedule_interval_min":-1}'
compare "PATCH schedule clear" PATCH "/api/scans/m1/schedule" \
  '{"schedule_interval_min":0}'
compare "DELETE exclude" DELETE "/api/scans/m1/exclude"
compare "DELETE exclude-urls" DELETE "/api/scans/m1/exclude-urls"
compare "POST scope" POST "/api/scans/m1/scope" '*.example.test
!legacy.example.test
out of scope: https://example.test/private'
compare "POST heartbeat" POST "/api/agent/heartbeat" '{"session_id":"s1","policy_loaded":true,"scope_in":["*.example.test"],"manual_only":true}'
compare "POST agent event" POST "/api/agent/events" '{"session_id":"s1","kind":"tool_ok","msg":"done","data":{"ms":3}}'
compare "DELETE agent events" DELETE "/api/agent/events"
compare "POST cancel (not running)" POST "/api/scans/m1/cancel"
compare "DELETE crawl" DELETE "/api/scans/m1/crawl"
compare "POST netvapt run (no iface)" POST "/api/m/netvapt/runs" '{}'
compare "POST evidence collect (bad source)" POST "/api/scans/m1/evidence/collect" '{"sources":["ct"]}'
compare "DELETE scan" DELETE "/api/scans/m2"
compare "POST scans/delete" POST "/api/scans/delete" '{"ids":["m3","missing"]}' 

if [ "$failures" -ne 0 ]; then
  echo "$failures mutation(s) differ"
  exit 1
fi
echo "all mutations identical"

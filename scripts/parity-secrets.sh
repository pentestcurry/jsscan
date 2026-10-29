#!/usr/bin/env bash
# Secrets parity gate (Phase 1, read layer).
#
# Compares, for one scan, against the Go dashboard on the same store copy:
#   - the value-level rollup      (Rust: secret_rollup   | Go: GET /api/scans/{id} .secret_rollup)
#   - the row list length         (Rust: load_secrets    | Go: GET /api/scans/{id}/secrets)
#   - the first row's type/severity, which pins the ORDER BY
#
#   ./scripts/parity-secrets.sh /tmp/go-a.db [scan-id]
#
# Exit codes: 0 identical, 1 differences, 2 could not run.
set -euo pipefail
cd "$(dirname "$0")/.."

source_db="${1:-}"
scan_id="${2:-}"
if [ -z "$source_db" ] || [ ! -f "$source_db" ]; then
  echo "usage: scripts/parity-secrets.sh <source.db> [scan-id]" >&2
  exit 2
fi

work="$(mktemp -d)"
port=8097
pid=""
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

cp "$source_db" "$work/scans.db"
if [ -z "$scan_id" ]; then
  scan_id=$(sqlite3 "$work/scans.db" \
    "SELECT scan_id FROM scan_secrets GROUP BY scan_id ORDER BY COUNT(*) DESC LIMIT 1")
fi
echo "scan: $scan_id"

echo "--- rust ---"
cargo run -q -p jsscan-store --example scansecrets -- "$work/scans.db" "$scan_id" \
  > "$work/rust.json" 2> "$work/rust.meta"
cat "$work/rust.json"
cat "$work/rust.meta"

CGO_ENABLED=0 go build -o "$work/jsscan-go" ./cmd/serve
"$work/jsscan-go" -addr "127.0.0.1:$port" -data "$work" -policy "$work/policy.md" \
  > "$work/go.log" 2>&1 &
pid=$!
for _ in $(seq 1 80); do
  if curl -fsS "http://127.0.0.1:$port/api/health" >/dev/null 2>&1; then break; fi
  sleep 0.25
done

curl -sS "http://127.0.0.1:$port/api/scans/$scan_id" > "$work/go-scan.json"
curl -sS "http://127.0.0.1:$port/api/scans/$scan_id/secrets" > "$work/go-secrets.json"

python3 - "$work/go-scan.json" "$work/go-secrets.json" "$work/go.json" "$work/go.meta" <<'PY'
import json, sys

scan = json.load(open(sys.argv[1]))
secrets = json.load(open(sys.argv[2]))
if isinstance(secrets, dict):
    rows = secrets.get("secrets") or secrets.get("items") or []
else:
    rows = secrets or []

json.dump(scan.get("secret_rollup"), open(sys.argv[3], "w"), indent=2, sort_keys=True)
with open(sys.argv[4], "w") as out:
    out.write(f"rows={len(rows)}\n")
    if rows:
        first = rows[0]
        out.write(
            "first={}\t{}\t{}\n".format(
                first.get("type", ""),
                first.get("severity", ""),
                str(first.get("value", ""))[:16],
            )
        )
PY

echo "--- go ---"
cat "$work/go.json"
cat "$work/go.meta"

echo "--- compare ---"
python3 - "$work/rust.json" "$work/go.json" <<'PY'
import json, sys

rust = json.load(open(sys.argv[1])) or {}
go = json.load(open(sys.argv[2])) or {}
same = True
for key in sorted(set(rust) | set(go)):
    left, right = rust.get(key), go.get(key)
    if left != right:
        same = False
    print(f"  {key:18} {'ok' if left == right else 'DIFF':4} rust={left!r} go={right!r}")
print("ROLLUP IDENTICAL" if same else "ROLLUP DIFFERENCES")
sys.exit(0 if same else 1)
PY

echo "--- rows ---"
# The store logs its reader-pool notice to stderr, and the Rust example reports
# the verdict split there too. Compare only the data lines.
grep -E '^(rows|first)=' "$work/rust.meta" > "$work/rust.rows" || true
grep -E '^(rows|first)=' "$work/go.meta" > "$work/go.rows" || true
cat "$work/rust.rows"
if diff -q "$work/rust.rows" "$work/go.rows" >/dev/null 2>&1; then
  echo "ROWS IDENTICAL"
else
  echo "ROWS DIFFER"
  diff "$work/rust.rows" "$work/go.rows" || true
  exit 1
fi

# Paged URL read parity gate (Phase 1, read layer).
#
#   ./scripts/parity-urls.sh /tmp/go-a.db [scan-id] [filter]
#
# Compares the page the Rust reader returns with the Go dashboard's page for the
# same scan and filter: the total the filter matched, the rows, and the
# out-of-scope markings.
set -euo pipefail
cd "$(dirname "$0")/.."

source_db="${1:-}"
scan_id="${2:-}"
filter="${3:-js}"
if [ -z "$source_db" ] || [ ! -f "$source_db" ]; then
  echo "usage: scripts/parity-urls.sh <source.db> [scan-id] [filter]" >&2
  exit 2
fi

work="$(mktemp -d)"
port=8095
pid=""
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

cp "$source_db" "$work/scans.db"
if [ -z "$scan_id" ]; then
  scan_id=$(sqlite3 "$work/scans.db" \
    "SELECT scan_id FROM scan_urls GROUP BY scan_id ORDER BY COUNT(*) DESC LIMIT 1")
fi
echo "scan: $scan_id  filter: $filter"

echo "--- rust ---"
cargo run -q -p jsscan-store --example scanurls -- "$work/scans.db" "$scan_id" "$filter" \
  > "$work/rust.json"
head -8 "$work/rust.json"

CGO_ENABLED=0 go build -o "$work/jsscan-go" ./cmd/serve
"$work/jsscan-go" -addr "127.0.0.1:$port" -data "$work" -policy "$work/policy.md" \
  > "$work/go.log" 2>&1 &
pid=$!
for _ in $(seq 1 80); do
  if curl -fsS "http://127.0.0.1:$port/api/health" >/dev/null 2>&1; then break; fi
  sleep 0.25
done

curl -sS "http://127.0.0.1:$port/api/scans/$scan_id/urls?filter=$filter&limit=20&offset=0" \
  > "$work/go.json"

echo "--- compare ---"
python3 - "$work/rust.json" "$work/go.json" <<'PY'
import json, sys

rust = json.load(open(sys.argv[1]))
go = json.load(open(sys.argv[2]))
items = go.get("items") or []

same = True


def check(label, left, right):
    global same
    if left != right:
        same = False
    print(f"  {label:22} {'ok' if left == right else 'DIFF'}  rust={left!r} go={right!r}")


check("total", rust["total"], go.get("total"))
check("total_urls", rust.get("total_urls"), go.get("total_urls"))
check("returned", rust["returned"], len(items))
check(
    "out_of_scope_marked",
    rust["out_of_scope_marked"],
    sum(1 for row in items if row.get("out_of_scope")),
)
# The row order and identity are the ORDER BY's contract.
check(
    "first_rows",
    [(row["host"], row["url"]) for row in rust["items"][:5]],
    [(row.get("host"), row.get("url")) for row in items[:5]],
)
print("URLS IDENTICAL" if same else "URLS DIFFERENCES")
sys.exit(0 if same else 1)
PY

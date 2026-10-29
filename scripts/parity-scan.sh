#!/usr/bin/env bash
# Scan fan-out parity gate (Phase 1, read layer).
#
# Compares the row loaders against the Go dashboard on the same store copy:
# names, hosts, params, nuclei, exclusions, the evidence count, and the first
# row of each — which pins the ORDER BY as well as the row set.
#
#   ./scripts/parity-scan.sh /tmp/go-a.db [scan-id]
#
# Exit codes: 0 identical, 1 differences, 2 could not run.
set -euo pipefail
cd "$(dirname "$0")/.."

source_db="${1:-}"
scan_id="${2:-}"
if [ -z "$source_db" ] || [ ! -f "$source_db" ]; then
  echo "usage: scripts/parity-scan.sh <source.db> [scan-id]" >&2
  exit 2
fi

work="$(mktemp -d)"
port=8096
pid=""
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

cp "$source_db" "$work/scans.db"
if [ -z "$scan_id" ]; then
  scan_id=$(sqlite3 "$work/scans.db" \
    "SELECT scan_id FROM scan_names GROUP BY scan_id ORDER BY COUNT(*) DESC LIMIT 1")
fi
echo "scan: $scan_id"

echo "--- rust ---"
cargo run -q -p jsscan-store --example scanrows -- "$work/scans.db" "$scan_id" > "$work/rust.json"
cat "$work/rust.json"

CGO_ENABLED=0 go build -o "$work/jsscan-go" ./cmd/serve
"$work/jsscan-go" -addr "127.0.0.1:$port" -data "$work" -policy "$work/policy.md" \
  > "$work/go.log" 2>&1 &
pid=$!
for _ in $(seq 1 80); do
  if curl -fsS "http://127.0.0.1:$port/api/health" >/dev/null 2>&1; then break; fi
  sleep 0.25
done

for endpoint in "" "/names" "/hosts" "/params" "/nuclei"; do
  name=$(echo "${endpoint:-/scan}" | tr '/' '_')
  curl -sS "http://127.0.0.1:$port/api/scans/$scan_id$endpoint" > "$work/go$name.json"
done

python3 - "$work" <<'PY'
import json, sys, os

work = sys.argv[1]


def rows(value):
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("items", "secrets", "params", "nuclei", "urls", "names", "hosts"):
            if key in value:
                return value[key] or []
        return []
    return []


scan = json.load(open(os.path.join(work, "go_scan.json")))
names = rows(json.load(open(os.path.join(work, "go_names.json"))))
hosts = rows(json.load(open(os.path.join(work, "go_hosts.json"))))
params_body = json.load(open(os.path.join(work, "go_params.json")))
params = rows(params_body)
# The params endpoint pages; its `total` is the number that has to match, not
# the length of the page it happened to send.
params_total = params_body.get("total") if isinstance(params_body, dict) else None
if params_total is None:
    params_total = len(params)
nuclei = rows(json.load(open(os.path.join(work, "go_nuclei.json"))))

summary = {
    # The names endpoint pages; the shell's name_count is the full number.
    "names": scan.get("name_count") or len(names),
    "hosts": len(hosts),
    "params": params_total,
    "nuclei": len(nuclei),
    "exclusions": len(scan.get("excluded") or []),
    "evidence": scan.get("evidence_count") or 0,
    "first_name": names[0].get("name") if names else None,
    "first_host": hosts[0].get("host") if hosts else None,
    "first_param": (
        "{}\t{}\t{}\t{}".format(
            params[0].get("host", ""),
            params[0].get("param_name", ""),
            params[0].get("endpoint", ""),
            params[0].get("http_method", ""),
        )
        if params
        else None
    ),
    "first_nuclei": nuclei[0].get("template_id") if nuclei else None,
}
json.dump(summary, open(os.path.join(work, "go.json"), "w"), indent=2, sort_keys=True)
PY

echo "--- go ---"
cat "$work/go.json"

echo "--- compare ---"
python3 - "$work/rust.json" "$work/go.json" <<'PY'
import json, sys

rust = json.load(open(sys.argv[1]))
go = json.load(open(sys.argv[2]))
same = True
for key in sorted(set(rust) | set(go)):
    left, right = rust.get(key), go.get(key)
    if left != right:
        same = False
    print(f"  {key:14} {'ok' if left == right else 'DIFF':4} rust={left!r} go={right!r}")
print("FAN-OUT IDENTICAL" if same else "FAN-OUT DIFFERENCES")
sys.exit(0 if same else 1)
PY

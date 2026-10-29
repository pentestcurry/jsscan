#!/bin/bash
set -euo pipefail
export PATH="$HOME/go/bin:$PATH"
cd /mnt/d/JS_SCANNER
mkdir -p ./data
go build -o /tmp/jsscan-serve ./cmd/serve
echo "JS Scanner dashboard → http://127.0.0.1:8080"
# Pi supervisor: keeps one RPC-mode session alive (the Agent view) even though
# no terminal is attached. --pi-auto-policy re-acks the operator-owned policy
# file whenever it appears or changes; remove that flag to keep /jsscan-policy
# as the manual gate-open moment.
exec /tmp/jsscan-serve --addr 127.0.0.1:8080 --data ./data \
  --pi-autostart --pi-auto-policy

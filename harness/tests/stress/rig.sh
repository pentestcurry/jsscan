#!/usr/bin/env bash
# The stress rig: a dashboard instance with its own store, its own policy file
# and its own Pi config dir, seeded with a synthetic scan that has data.
#
# Nothing here touches the operator's estate, their policy file or their agent
# configuration, and nothing reaches the network: the live stage and the
# evidence verifier refuse to dial a loopback address (jsscan-net's netguard),
# and a real target must not be scanned by a test.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RIG="/tmp/stress"
REPO="$(cd "$HERE/../../.." && pwd)"
PORT_STRESS=8081
SCAN_ID="stress0000000000000000000000000000"
DOMAIN="fixture.test"

stop_rig() {
  pids=$(ss -lptn "sport = :$PORT_STRESS" 2>/dev/null | grep -oP 'pid=\K[0-9]+' || true)
  for pid in $pids; do kill "$pid" 2>/dev/null || true; done
  sleep 1
}

case "${1:-start}" in
  stop)
    stop_rig
    echo "rig stopped"
    exit 0
    ;;
  start)
    stop_rig
    rm -rf "$RIG"
    mkdir -p "$RIG/data" "$RIG/pi" "$RIG/policy"
    cd "$REPO"
    cargo build --release -p jsscan-server
    cargo build -q -p jsscan-store --example stress_seed
    # The seed runs before the server opens the store, so the two never write
    # the database at the same time.
    "$REPO/target/debug/examples/stress_seed" "$RIG/data" "$SCAN_ID" "$DOMAIN"
    # A second scan of the same domain, so the diff view has two runs to
    # compare and the compare control is populated.
    "$REPO/target/debug/examples/stress_seed" "$RIG/data" \
      "stress0000000000000000000000000001" "$DOMAIN"
    PI_AGENT_DIR="$RIG/pi" nohup "$REPO/target/release/jsscan-server" \
      "$RIG/data/scans.db" \
      --addr "127.0.0.1:$PORT_STRESS" \
      --policy "$RIG/policy/jsscan.policy.md" \
      > "$RIG/serve.log" 2>&1 &
    for _ in $(seq 1 40); do
      if curl -sf -m 2 "http://127.0.0.1:$PORT_STRESS/api/health" > /dev/null; then break; fi
      sleep 0.5
    done
    echo "stress:   http://127.0.0.1:$PORT_STRESS"
    echo "scan id:  $SCAN_ID"
    curl -s -m 5 "http://127.0.0.1:$PORT_STRESS/api/health"; echo
    curl -s -m 5 "http://127.0.0.1:$PORT_STRESS/api/scans/$SCAN_ID" | head -c 200; echo
    ;;
esac

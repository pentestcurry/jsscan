#!/bin/bash
set -euo pipefail
# The store holds verbatim credentials: everything this launcher creates is
# owner-only. On a DrvFS mount the mode is advisory; see the data/ trust boundary.
umask 077
export PATH="$HOME/go/bin:$PATH"
cd "$(dirname "${BASH_SOURCE[0]}")"
mkdir -p -m 700 ./data
chmod 700 ./data 2>/dev/null || true
# OPT-IN since 2026-10-27: a .backup of a multi-GB store on DrvFS blocks the
# launch for minutes — 856 MB measured at ~3 min to copy and ~4 min to hash on
# /mnt/d — so this no longer runs by default. Set JSSCAN_SNAPSHOT=1 for the old
# behaviour.
#
# Point-in-time snapshot before this restart touches the store (the operational
# note in docs/PROJECT-CHANGELOG.md §4): a stopped server is a crashed server,
# its newest commits live in the WAL, and a .backup includes those frames. The
# integrity check and sha256 make the snapshot verifiable; the prune keeps the
# ten most recent. A failed snapshot warns and continues — a restart must not
# be held hostage by the backup, but the warning must be visible.
if [ "${JSSCAN_SNAPSHOT:-0}" = "1" ] && [ -f ./data/scans.db ] && command -v sqlite3 >/dev/null 2>&1; then
  STAMP="$(date +%Y%m%d-%H%M%S)"
  SNAP="./data/backups/pre-restart-${STAMP}.db"
  mkdir -p -m 700 ./data/backups
  if sqlite3 ./data/scans.db ".backup '${SNAP}'" \
     && [ "$(sqlite3 "${SNAP}" 'PRAGMA integrity_check;')" = "ok" ] \
     && sha256sum "${SNAP}" > "${SNAP}.sha256"; then
    echo "pre-restart snapshot: ${SNAP}"
    ls -1t ./data/backups/pre-restart-*.db 2>/dev/null | tail -n +11 | xargs -r rm -f
    ls -1t ./data/backups/pre-restart-*.db.sha256 2>/dev/null | tail -n +11 | xargs -r rm -f
  else
    echo "WARN: pre-restart snapshot failed; continuing without it" >&2
    rm -f "${SNAP}" "${SNAP}.sha256"
  fi
fi
# JSSCAN_GO=1 starts the Go server instead of the Rust one. The Rust release
# binary is not rebuilt here: after Rust changes run
# `cargo build --release -p jsscan-server`, or this starts the previous build.
RUST_BIN="./target/release/jsscan-server"
USE_GO=0
if [ "${JSSCAN_GO:-0}" = "1" ]; then
  USE_GO=1
elif [ ! -x "$RUST_BIN" ]; then
  echo "WARN: $RUST_BIN is missing — starting the Go server (build: cargo build --release -p jsscan-server)" >&2
  USE_GO=1
fi
if [ "$USE_GO" = "1" ]; then
  go build -o /tmp/jsscan-serve ./cmd/serve
fi
if [ ! -x ./bin/netprobe ]; then
  echo "WARN: ./bin/netprobe is missing — the Network VAPT tool will refuse to run (build: bash scripts/build-netprobe.sh)" >&2
fi
echo "JS Scanner dashboard → http://127.0.0.1:8080"
# Data directory: /mnt/d (DrvFS/9p) is the slow path for WAL writes — measured
# as the crawl's persistence bottleneck (§3.109). Set JSSCAN_DATA to a
# WSL-native path (e.g. ~/jsscan-data) to put the store on ext4; migrate with
# `sqlite3 old/scans.db ".backup 'new/scans.db'"` while the server is stopped.
# Default stays ./data so existing setups are untouched.
DATA_DIR="${JSSCAN_DATA:-./data}"
mkdir -p -m 700 "$DATA_DIR"
chmod 700 "$DATA_DIR" 2>/dev/null || true
# Pi supervisor: keeps one RPC-mode session alive (the Agent view) even though
# no terminal is attached. --pi-auto-policy re-acks the operator-owned policy
# file whenever it appears or changes; remove that flag to keep /jsscan-policy
# as the manual gate-open moment.
# The two servers take the store differently: Go takes the directory (--data),
# Rust takes the database file as its positional argument.
if [ "$USE_GO" = "1" ]; then
  exec /tmp/jsscan-serve --addr 127.0.0.1:8080 --data "$DATA_DIR" \
    --pi-autostart --pi-auto-policy
fi
exec "$RUST_BIN" "$DATA_DIR/scans.db" --addr 127.0.0.1:8080 \
  --pi-autostart --pi-auto-policy

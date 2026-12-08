#!/bin/bash
set -euo pipefail
# The store holds verbatim credentials: everything this launcher creates is
# owner-only. On a DrvFS mount the mode is advisory; see the data/ trust boundary.
umask 077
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
# Rust-only since the Go cutover: a missing release binary is a hard error,
# not a fallback. Build it with `cargo build --release -p jsscan-server`.
RUST_BIN="./target/release/jsscan-server"
if [ ! -x "$RUST_BIN" ]; then
  echo "ERROR: $RUST_BIN is missing — build it first: cargo build --release -p jsscan-server" >&2
  exit 1
fi
if [ ! -x ./bin/netprobe ]; then
  echo "WARN: ./bin/netprobe is missing — the Network VAPT tool will refuse to run (build: bash scripts/build-netprobe.sh)" >&2
fi
echo "JS Scanner dashboard → http://127.0.0.1:8080"
# Data directory: /mnt/d (DrvFS/9p) is the slow path for WAL writes — measured
# as the crawl's persistence bottleneck (§3.109). When the default ./data sits
# on DrvFS and a WSL-native home exists, prefer ~/jsscan-data (ext4) so cold
# reads stop taking minutes; migrate an existing store with
# `sqlite3 old/scans.db ".backup 'new/scans.db'"` while the server is stopped.
# Set JSSCAN_DATA explicitly (any path) to override either way.
if [ -z "${JSSCAN_DATA:-}" ]; then
  case "$(readlink -f ./data 2>/dev/null)" in
    /mnt/*)
      if [ -d "$HOME" ] && [ ! -e "$HOME/jsscan-data/scans.db" ] && [ -f ./data/scans.db ]; then
        echo "notice: default store is on DrvFS (slow) — using ~/jsscan-data (ext4) for new reads/writes is recommended;" >&2
        echo "        migrate with: sqlite3 ./data/scans.db \".backup '$HOME/jsscan-data/scans.db'\" (server stopped), then set JSSCAN_DATA=$HOME/jsscan-data" >&2
        echo "        continuing on ./data for now (existing store untouched)." >&2
      fi
      ;;
  esac
fi
DATA_DIR="${JSSCAN_DATA:-./data}"
mkdir -p -m 700 "$DATA_DIR"
chmod 700 "$DATA_DIR" 2>/dev/null || true
# Agent runtime: in-process direct-Ollama loop (no Pi subprocess). The policy
# file loads at startup; the Agent view reloads and arms it. Legacy Pi flags
# remain accepted by the binary for old launch lines (--pi-autostart spawns
# the old supervisor; not used here).
# The Rust server takes the database file as its positional argument.
exec "$RUST_BIN" "$DATA_DIR/scans.db" --addr 127.0.0.1:8080 \
  --pi-auto-policy

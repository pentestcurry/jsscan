#!/usr/bin/env bash
# Prepare the labelled SecretBench dataset (arXiv:2303.06729) for
# crates/jsscan-secrets/src/tests_port.rs (test_secret_bench_benchmark).
#
# IMPORTANT: the labelled 97,479-secret CSV is NOT openly downloadable. The
# authors ship it only via Google BigQuery / Cloud Storage after an email
# request plus a signed data protection agreement — by design, because the
# dataset contains live credentials. Public copies (this repo, Zenodo) carry
# metadata and regexes only.
#
#   1. Email the authors (see "How to Contribute": sbasak4@ncsu.edu, lcneil@ncsu.edu
#      bgreaves@ncsu.edu, lawill3@ncsu.edu) and ask for BigQuery access to
#      dev-range-332204.secretbench.secrets.
#   2. Export the table as CSV, then place it in ONE of:
#        - $SECRETBENCH_DIR/*.csv
#        - crates/jsscan-secrets/testdata/secretbench/*.csv   (this script's target dir)
#        - testdata/secretbench/*.csv                         (repo-root fallback)
#   3. Run: cargo test -p jsscan-secrets test_secret_bench_benchmark -- --nocapture
#
# The Rust test reads the labelled table from whichever location exists, skips rows
# without secret/label columns, and only reads values — never uses them.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

DEST=crates/jsscan-secrets/testdata/secretbench
mkdir -p "$DEST"

if [ -n "${SECRETBENCH_DIR:-}" ] && compgen -G "$SECRETBENCH_DIR/*.csv" >/dev/null 2>&1; then
  echo "SECRETBENCH_DIR is set — using it directly: $SECRETBENCH_DIR"
  echo "Run: SECRETBENCH_DIR=$SECRETBENCH_DIR cargo test -p jsscan-secrets test_secret_bench_benchmark -- --nocapture"
  exit 0
fi
if [ -n "$(find "$DEST" -maxdepth 1 -iname '*.csv' -print -quit 2>/dev/null)" ] ||
   [ -n "$(find testdata/secretbench -maxdepth 1 -iname '*.csv' -print -quit 2>/dev/null)" ]; then
  echo "CSV already present under crates/jsscan-secrets/testdata/secretbench or testdata/secretbench."
  echo "Run: cargo test -p jsscan-secrets test_secret_bench_benchmark -- --nocapture"
  exit 0
fi

# The only public source is metadata; clone it so a future labelled release can land
# here too, but be explicit that this is not the benchmark data.
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
echo "Cloning the public SecretBench repository (metadata/regexes only)..."
git clone --depth 1 https://github.com/setu1421/SecretBench "$TMP/upstream"
find "$TMP/upstream" -iname '*.csv' -exec cp -v {} "$DEST/" \; 2>/dev/null || true

cat >&2 <<'EOF'

NOTE: the cloned CSVs are dataset STATISTICS (file types, repo languages) — the
benchmark will skip them. The labelled secret/label table is sent only to
researchers who contact the authors (README.md "How to Contribute"). Once you get
BigQuery/GCS access, drop the exported CSV into crates/jsscan-secrets/testdata/secretbench/
(or any dir passed via SECRETBENCH_DIR) and run the benchmark again.
EOF

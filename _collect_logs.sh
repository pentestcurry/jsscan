#!/usr/bin/env bash
# _collect_logs.sh - collect a complete build/test/diagnostic log bundle for JS_SCANNER.
#
# Linux / WSL only. Run from anywhere; it finds the repo root itself.
#
#   bash _collect_logs.sh                  # build, clippy, tests (default bundle)
#   bash _collect_logs.sh /tmp/jsscan-logs # custom output directory
#   JSCAN_TEST_DOMAIN=example.com bash _collect_logs.sh   # also run a live enumeration
#   RUN_RELEASE=1 bash _collect_logs.sh                    # also run the release-profile suite
#
# Output: <repo>/logs/<UTC timestamp>/ with one log per step, a combined
# all.log, and a summary. Paste all.log (or the directory path) back to the agent.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT" || exit 1

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${1:-$ROOT/logs/$STAMP}"
mkdir -p "$OUT"

ALL="$OUT/all.log"
: > "$ALL"

FAILED=0
declare -a RESULTS=()

step_file() {
	printf '%s/%02d_%s.log' "$OUT" "${#RESULTS[@]}" "$1"
}

note() {
	printf '%s\n' "$*" >> "$ALL"
}

# run <name> <cmd...>  — runs cmd, logs stdout+stderr, records exit code.
run() {
	local name="$1"
	shift
	local file
	file="$(step_file "$name")"
	{
		printf '===== %s =====\n$ %s\n' "$name" "$*"
		"$@"
	} > "$file" 2>&1
	local rc=$?
	printf '[exit=%d]\n' "$rc" >> "$file"
	cat "$file" >> "$ALL"
	RESULTS+=("$name|$rc")
	[ "$rc" -ne 0 ] && FAILED=1
	return 0
}

# run_shell <name> <shell-string> — like run but for pipelines/env prefixes.
run_shell() {
	local name="$1"
	local cmdstr="$2"
	local file
	file="$(step_file "$name")"
	{
		printf '===== %s =====\n$ %s\n' "$name" "$cmdstr"
		bash -c "$cmdstr"
	} > "$file" 2>&1
	local rc=$?
	printf '[exit=%d]\n' "$rc" >> "$file"
	cat "$file" >> "$ALL"
	RESULTS+=("$name|$rc")
	[ "$rc" -ne 0 ] && FAILED=1
	return 0
}

# --- 0. Environment ---------------------------------------------------------
{
	printf '===== environment =====\n'
	echo "## system"; uname -a
	echo; echo "## rust"
	rustc --version 2>&1 || true
	cargo --version 2>&1 || true
	rustup show active-toolchain 2>/dev/null || true
	echo; echo "## external tools"
	for t in nuclei subfinder assetfinder amass findomain sqlite3; do
		if command -v "$t" >/dev/null 2>&1; then
			printf '%-12s %s\n' "$t" "$(command -v "$t")"
		else
			printf '%-12s (not found)\n' "$t"
		fi
	done
	echo; echo "## git"
	git rev-parse HEAD 2>/dev/null || true
	git status --short 2>/dev/null || true
	git diff --stat 2>/dev/null || true
} > "$OUT/00_environment.log" 2>&1
cat "$OUT/00_environment.log" >> "$ALL"

# --- 1. Build ---------------------------------------------------------------
run build cargo build --workspace
run build_release cargo build --workspace --release
run netprobe_build cargo build --manifest-path netprobe/Cargo.toml

# --- 2. Format and lints -----------------------------------------------------
run fmt cargo fmt --all -- --check
run clippy cargo clippy --workspace --all-targets -- -D warnings
run netprobe_clippy cargo clippy --manifest-path netprobe/Cargo.toml --all-targets -- -D warnings

# --- 3. Targeted tests (the crates a change usually touches) ----------------
run targeted_tests cargo test -p jsscan-crawl -p jsscan-secrets -p jsscan-auth \
	-p jsscan-nuclei -p jsscan-server -p jsscan-store -p jsscan-runner --lib

# --- 4. Full test suite -----------------------------------------------------
run test_workspace cargo test --workspace
run netprobe_test cargo test --manifest-path netprobe/Cargo.toml
if [ "${RUN_RELEASE:-0}" = "1" ]; then
	run test_release cargo test --workspace --release
else
	note "[skip] test_release: set RUN_RELEASE=1 to run the release-profile suite"
fi

# --- 5. Optional live enumeration -------------------------------------------
if [ -n "${JSCAN_TEST_DOMAIN:-}" ]; then
	run_shell enum_discover \
		"timeout 600 cargo run -q -p jsscan-cli --bin jsscan-enum -- discover '$JSCAN_TEST_DOMAIN'"
else
	note "[skip] enum_discover: set JSCAN_TEST_DOMAIN=<domain> to include a live run"
fi

# --- 6. Summary -------------------------------------------------------------
{
	echo "==================== SUMMARY ===================="
	echo "directory : $OUT"
	echo "HEAD      : $(git rev-parse --short HEAD 2>/dev/null || echo n/a)"
	echo
	printf '%-24s %s\n' "STEP" "RESULT"
	for r in "${RESULTS[@]}"; do
		name="${r%%|*}"; rc="${r##*|}"
		if [ "$rc" = "0" ]; then
			printf '%-24s OK\n' "$name"
		else
			printf '%-24s FAIL (exit %s)\n' "$name" "$rc"
		fi
	done
	echo
	if [ "$FAILED" -eq 0 ]; then echo "OVERALL: PASS"; else echo "OVERALL: FAIL"; fi
} | tee "$OUT/99_summary.log" >> "$ALL"

echo
echo "Logs written to: $OUT"
echo "Send back: $OUT/all.log"
[ "$FAILED" -eq 0 ] || exit 1

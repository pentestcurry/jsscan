#!/usr/bin/env bash
# _collect_logs.sh - collect a complete build/test/diagnostic log bundle for JS_SCANNER.
#
# Linux / WSL only. Run from anywhere; it finds the repo root itself.
#
#   bash _collect_logs.sh                  # build, vet, tests (default bundle)
#   bash _collect_logs.sh /tmp/jsscan-logs # custom output directory
#   JSCAN_TEST_DOMAIN=example.com bash _collect_logs.sh   # also run a live scan
#   RUN_INTEGRATION=1 bash _collect_logs.sh               # also run integration-tagged tests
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

HAVE_CC=0
if command -v cc >/dev/null 2>&1 || command -v gcc >/dev/null 2>&1; then
	HAVE_CC=1
fi

# --- 0. Environment ---------------------------------------------------------
{
	printf '===== environment =====\n'
	echo "## system"; uname -a
	echo; echo "## go"; go version
	echo "CGO_ENABLED(default)=$(go env CGO_ENABLED)"
	echo "GOOS=$(go env GOOS) GOARCH=$(go env GOARCH)"
	echo "GOVERSION=$(go env GOVERSION)"
	echo "cc present: $HAVE_CC"
	echo; echo "## external tools"
	for t in nuclei subfinder assetfinder amass findomain; do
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
run build_default go build ./...
run build_nocgo env CGO_ENABLED=0 go build ./...
if [ "$HAVE_CC" -eq 1 ]; then
	run build_cgo env CGO_ENABLED=1 go build ./...
else
	note "[skip] build_cgo: no C compiler on PATH"
fi

# --- 2. Vet -----------------------------------------------------------------
run vet go vet ./...

# --- 3. Targeted new tests --------------------------------------------------
run new_tests go test ./internal/crawl/ ./internal/secrets/ ./internal/auth/ ./internal/nuclei/ -count=1 -v \
	-run 'TestCrawlScansDataFilesAndInlineScripts|TestVerifyRoutesRejectsSoft404|TestFalsePositiveScopedToValue|TestNewDetectorPatterns|TestHeaderPairsAndCookieHeader|TestApplyToClientAttachesCookies|TestScanSmart|TestSelectTemplates'

# --- 4. Full test suite -----------------------------------------------------
run test_nocgo env CGO_ENABLED=0 go test ./... -count=1 -v
if [ "$HAVE_CC" -eq 1 ]; then
	run test_cgo env CGO_ENABLED=1 go test ./... -count=1 -v
	run test_race env CGO_ENABLED=1 go test -race ./... -count=1
else
	note "[skip] test_cgo/test_race: no C compiler on PATH"
fi

# --- 5. Tagged suites -------------------------------------------------------
run test_fuzztag go test -tags fuzz ./... -count=1
if [ "${RUN_INTEGRATION:-0}" = "1" ]; then
	run test_integration go test -tags integration ./... -count=1 -v
else
	note "[skip] test_integration: set RUN_INTEGRATION=1 to run"
fi

# --- 6. Optional live scan --------------------------------------------------
if [ -n "${JSCAN_TEST_DOMAIN:-}" ]; then
	run_shell scan "timeout 600 go run ./cmd/enum discover --domain '$JSCAN_TEST_DOMAIN'"
else
	note "[skip] scan: set JSCAN_TEST_DOMAIN=<domain> to include a live run"
fi

# --- 7. Summary -------------------------------------------------------------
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

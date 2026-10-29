#!/usr/bin/env bash
# Port ledger — where each Go package stands in the Rust tree, and the route gap.
#
# The ledger exists so nobody greps to find out what is missing: it prints one row per
# Go package (files, production lines), the Rust crate that owns it, and that crate's
# size. A package with no crate is a wave that has not run yet — see
# ~/.commandcode/plans/rust-cutover-plan.md for the wave order.
#
#   ./scripts/port-ledger.sh
#
# Exit codes: 0 always (it is a report, not a gate).
set -uo pipefail
cd "$(dirname "$0")/.."

count_go_files() {
  find "internal/$1" -name '*.go' ! -name '*_test.go' 2>/dev/null | wc -l
}
count_go_lines() {
  find "internal/$1" -name '*.go' ! -name '*_test.go' -print0 2>/dev/null \
    | xargs -0 cat 2>/dev/null | wc -l
}
count_rust_files() {
  [ -d "crates/$1/src" ] && find "crates/$1/src" -name '*.rs' 2>/dev/null | wc -l || echo 0
}
count_rust_lines() {
  [ -d "crates/$1/src" ] && find "crates/$1/src" -name '*.rs' -print0 2>/dev/null \
    | xargs -0 cat 2>/dev/null | wc -l || echo 0
}

# Go package → Rust crate. "—" means no crate yet (a planned wave).
target_for() {
  case "$1" in
    platform)      echo "jsscan-store" ;;
    crawl)         echo "jsscan-crawl" ;;
    secrets)       echo "jsscan-secrets" ;;
    policy)        echo "jsscan-policy" ;;
    introspect)    echo "jsscan-policy" ;;
    enum)          echo "jsscan-enum" ;;
    evidence)      echo "jsscan-evidence" ;;
    nuclei)        echo "jsscan-nuclei" ;;
    dns)           echo "jsscan-net" ;;
    netguard)      echo "jsscan-net" ;;
    ratelimit)     echo "jsscan-net" ;;
    tls)           echo "jsscan-net" ;;
    testtemp)      echo "jsscan-core" ;;
    signals)       echo "jsscan-signals" ;;
    live)          echo "jsscan-live" ;;
    auth)          echo "jsscan-auth" ;;
    vdp)           echo "jsscan-vdp" ;;
    render)        echo "jsscan-render" ;;
    module)        echo "jsscan-module" ;;
    astsink)       echo "jsscan-astsink" ;;
    correlate)     echo "jsscan-correlate" ;;
    brute)         echo "jsscan-brute" ;;
    pimodel)       echo "jsscan-pimodel" ;;
    harnesspolicy) echo "jsscan-harnesspolicy" ;;
    netvapt)       echo "jsscan-netvapt" ;;
    *)             echo "—" ;;
  esac
}

printf '%-16s %5s %8s  %-20s %5s %8s  %s\n' \
  "go package" "files" "lines" "rust crate" "files" "lines" "status"
printf '%-16s %5s %8s  %-20s %5s %8s  %s\n' \
  "----------" "-----" "-----" "----------" "-----" "-----" "------"

missing=0
for dir in internal/*/; do
  pkg="$(basename "$dir")"
  files="$(count_go_files "$pkg")"
  [ "$files" -eq 0 ] && continue
  lines="$(count_go_lines "$pkg")"
  crate="$(target_for "$pkg")"
  if [ "$crate" = "—" ]; then
    printf '%-16s %5s %8s  %-20s %5s %8s  %s\n' "$pkg" "$files" "$lines" "—" "-" "-" "missing"
    missing=$((missing + 1))
    continue
  fi
  if [ -d "crates/$crate" ]; then
    printf '%-16s %5s %8s  %-20s %5s %8s  %s\n' \
      "$pkg" "$files" "$lines" "$crate" "$(count_rust_files "$crate")" \
      "$(count_rust_lines "$crate")" "crate"
  else
    printf '%-16s %5s %8s  %-20s %5s %8s  %s\n' "$pkg" "$files" "$lines" "$crate" "-" "-" "planned"
    missing=$((missing + 1))
  fi
done

# Commands are one row each; they are not packages.
for cmd in cmd/*/; do
  name="$(basename "$cmd")"
  files="$(find "$cmd" -name '*.go' ! -name '*_test.go' 2>/dev/null | wc -l)"
  lines="$(find "$cmd" -name '*.go' ! -name '*_test.go' -print0 2>/dev/null | xargs -0 cat 2>/dev/null | wc -l)"
  printf '%-16s %5s %8s  %-20s %5s %8s  %s\n' \
    "cmd/$name" "$files" "$lines" "jsscan-server" "-" "-" "see routes"
done

# Route registrations, not path literals: the netvapt module builds its patterns from
# the base the host hands it, so a literal-only count would under-report by five.
go_routes="$(grep -hoE 'mux\.(HandleFunc|Handle)\(' cmd/serve/*.go 2>/dev/null | wc -l)"
# Rust: declared path literals outside the test modules. The child-route dispatch in
# app.rs adds its kinds by hand, so this is a floor, not a ceiling.
rust_routes="$( { sed '/#\[cfg(test)\]/,$d' crates/jsscan-server/src/lib.rs 2>/dev/null
                  sed '/#\[cfg(test)\]/,$d' crates/jsscan-server/src/app.rs 2>/dev/null
                } | grep -oE '"/api/[^"]*"' | sort -u | wc -l)"

echo
printf 'routes: go=%s registered  rust>=%s declared  missing_packages=%s\n' \
  "$go_routes" "$rust_routes" "$missing"
echo "gate: ./scripts/parity-routes.sh <live-store-copy> (route-level truth, not counts)"

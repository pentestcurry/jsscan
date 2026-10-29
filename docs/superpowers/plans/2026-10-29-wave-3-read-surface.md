# Wave 3 — server read surface and the embedded shell (2026-10-29)

**Goal:** the dashboard's read paths answer exactly as Go does, and `/` serves the real shell — the first point where the Rust server is visibly the same product.

**Spec:** `cmd/serve/handlers_admin.go` (index, setupUI, health, build), `handlers_scans.go` (list, fingerprint, get), `handlers_data.go` (urls, params, secrets, hosts, names, nuclei, authdiff, findings, tls), `handlers_exports.go` (export), `handlers_evidence.go` (evidence), `handlers_vdp.go`, `handlers_agent.go` (event list), `build.go`.

**Global constraints:** the Go binary stays the oracle; no Go file is edited. Shapes are copied from the Go handlers, not inferred from the keys the gate prints. Routes whose modules are not ported stay deferred in `scripts/parity-routes.deferred` and are not stubbed to look finished.

## Gate

```
bash scratchpad/route-fixture.sh     # Go vs Rust on a fixture store
./scripts/rust-gate.sh               # fmt, clippy -D warnings, tests
```

Green means: 0 missing, 0 differing, every deferred line names its wave.

## Scope

- Static shell: `/`, `/scan/{id}`, `/history` serve `cmd/serve/ui/index.html` with `{{BUILD}}` replaced and `Cache-Control: no-store`; `/assets/*` serves the same directory; build stamp is SHA-256 over `path\0data\0` in sorted order, first 12 hex characters.
- `/api/health` is exactly `{"status":"ok"}`; `/api/build` is `{"build": stamp}`.
- Unknown path and wrong method answer as Go's mux does (text, not JSON); handler-level errors stay JSON.
- Scan reads: list (with `?domain=`), shell (with `redactScan`), urls (paging envelope), params (unchanged), secrets, hosts, names, nuclei, authdiff, findings, tls, fingerprint, export.
- Evidence: `scan_id`, `total`, `limit`, `offset`, `rows`, `summary`, `auth_configured`.
- module-exports and source-names envelopes.
- `/api/vdp` and the stored `/api/vdp/{domain}`; `refresh=1` is deferred — it is a live lookup, and the vdp crate is wave 9.
- `/api/agent/events` list (the log is already in the store).

## Out of scope, with owners

`/api/tools` (6), `/api/modules` (4), `/api/m/netvapt/*` (12), `/api/policy/proposal` (10), `/api/agent/state` and `/api/agent/model` (11), `/api/debug/goroutines` (Go runtime), `/report` (9), `/diff` (10).

## Review focus

- Paging defaults match the Go constants, including the clamp rules.
- `null` versus `[]`: Go writes `[]` for an empty list when the handler says so and `null` when it does not; each route keeps its own answer.
- The shell omits the big row tables — `/secrets` and `/params` carry them.
- The text 404 is text; an API that answers HTML or JSON where Go answers text is a different contract.

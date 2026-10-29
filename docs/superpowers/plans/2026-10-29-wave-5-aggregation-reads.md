# Wave 5 — the two aggregation reads (2026-10-29)

**Goal:** the Findings and Evidence tabs answer as Go does, which closes the last two
store-only GET routes. Both are aggregations, not loaders, so they live in the store.

**Spec:** `internal/platform/store_findings.go` (collapse + rollup), `store_evidence.go`
(filters, paging, summary, runs), and `cmd/serve/handlers_data.go` for the envelopes.

## Landed

- `collapse_findings` — one row per (kind, host, param, evidence) for `header`, `cookie`,
  `jwt`, `waf`, annotated with the URL count; other kinds pass through.
- `rollup_findings` — one entry per (kind, evidence) seen on at least three hosts, hosts
  sorted, ordered by host count then score, `delta` excluded.
- `load_findings_with_rollup` — collapsed rows and the rollup from the same raw read, as
  Go does; collapsing first would under-count the rollup.
- Evidence: `get_evidence` with Go's filters, page bounds, total and detail suppression;
  `get_evidence_summary` with source/kind maps, verified split, unique path/operation/spec
  counts and collection history; `evidence_runs`; `auth_configured`.
- Routes `/findings` and `/evidence` wired with Go's envelopes (the evidence handler
  echoes the requested bounds while the store clamps what it uses).

## Verification

Route gate: 24/24 identical, 11 deferred. A value comparison on the live estate (scan
`27047e8e…`) matched Go exactly for `/findings`, `/evidence` and
`/evidence?detail=1&limit=5` — including the rollup, the summary maps and the omitted
detail on the list read.

## Deliberate detail

`FetchedAt` is passed through as stored rather than re-formatted: the store writes
RFC3339Nano and Go parses and re-marshals it. A row with a hand-written timestamp in a
different shape would keep its bytes here and be normalised by Go; the live store has no
such row, and the value comparison proves it for the estate.

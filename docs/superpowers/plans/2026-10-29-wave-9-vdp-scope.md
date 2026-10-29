# Wave 9 — vdp, the scope layer (2026-10-29)

**Goal:** the record model and the machine-readable host scope exist, so a scan can be
narrowed by a published policy and `harnesspolicy` has its inputs.

**Spec:** `internal/vdp/vdp.go`, `scope.go`, plus `normalizeHost`/`assetHostTokens` from
`dataset.go`.

## Landed

- The record model with Go's JSON shape: `Asset`, `Program` (+ `in_scope_match`), `Assoc`,
  `Matched`, `SecurityTxt` (+ `usable`), `PolicyPage`, `PathHit`, `DatasetStatus`, `Record`
  with `verdict` — which never reports an unchecked layer as `none`.
- Host normalisation, asset tokenisation (comparison-only; published identifiers are never
  rewritten).
- `derive_host_scope`: operator link first, then structured platform scope, then prose
  mining. `classify_hosts` keeps the target itself and hosts outside the domain, excludes
  by out-pattern, environment label, or absence from a non-empty in-scope set.
- The miner: headings set polarity, label lines flip it, prose never does; host tokens
  come from code spans and line heads only; an out-of-scope environment category adds the
  standard non-production labels.
- `html_to_text`, the markdown/setext/heading/bullet handling, and the operator-source
  predicates.

## Deliberate detail

`htmlToText` uses Go's full HTML entity table. The port uses the `html-escape` crate,
which decodes the named entities policy documents actually contain (`&amp;`, `&#x27;`,
`&nbsp;` and friends); an obscure numeric edge case could differ, and the value comparison
on a live record is the check that would show it.

## Not yet, with the reason

`Lookup`, `EnsureDumps`, `LoadMatches`/`matchProgram`, `ProbePaths`, `FetchPolicyPage`,
`FetchSecurityTxt`, `ParseSecurityTxt`. All of them take an `*http.Client` whose caps,
robots handling and redirect policy the caller owns; they land with the VDP route, where a
client and a bounded request budget exist. The data model they fill is already here.

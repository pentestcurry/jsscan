# Triage pipeline — roadmap, mapping and measured funnel

Status: **Phases 1–3 built, unit-tested, and benchmarked offline** (2026-10-19) against a
verified copy of the production store (`data/backups/scans-20261018-234654.db`, sha256
`e7cd6372…8ee4272`, restored to a scratch copy). Rows written during bench runs affected
only that copy. Phases 4–6 are designed below but not yet exercised: no network pass ran,
and no model inference ran, in line with the roadmap gate.

> **Boundary: this is offline triage, not scan authorization.** `jsscan-policy` here
> classifies secret rows; it has nothing to do with whether a host may be scanned. The live
> scan's authorisation flow is separate: `jsscan-vdp` fetches the target's published policy
> and `jsscan-runner` applies its host exclusions before the first request, while a GUI
> start also auto-drafts the operator-owned harness policy and the server loads the policy
> file at startup / reloads it from the Agent view (`--pi-auto-policy`, changelog
> §3.40–§3.45, `harness/README.md`). Nothing in this document changes that flow, and
> `jsscan-triage` remains a read/write pass over a store **copy** only.

## What exists now (crate map)

| Roadmap phase | Roadmap name | What was built | Where |
| --- | --- | --- | --- |
| 1 — Storage & AST | schema + AST sink tagging | 5 new triage columns on `scan_secrets` (`ast_sink_type`, `enclosing_symbol_path`, `webpack_module_id`, `token_meta_json`, `policy_status`), `scan_module_exports` table, migration auto-applies on open; AST-sink classifier (5 buckets), enrichment backfill | `crates/jsscan-store` (migrations, secrets, types); `crates/jsscan-astsink` |
| 2 — Layer 0.5 & 1A | offline decoders + two-tier policy | JWT offline claim decode (`iss/sub/aud/role/exp` + expired flag), AWS account-id reconstruction (RFC4648 base32 low-48-bit layout, AKIA/ASIA/ABIA/ACCA), same-body companion pairing, Tier-0 noise families + Tier-A public-by-design + Tier-B scoped claims | `crates/jsscan-policy` (`src/introspect.rs`, `src/policy.rs`) |
| 3 — Layer 1B | SQL correlate engine | policy funnel, same-bundle endpoint binding, blast-radius ranking (1 bundle = internal asset; 2–8 = first-party pool; >25 = SDK default), orphan audit, sink census | `crates/jsscan-correlate` |
| 6 — driver CLI | `jsscan-triage` | `status` / `correlate` / `dossier` / `record` / `introspect` / `registry` subcommands; the store migration applies on open | `crates/jsscan-cli/src/bin/triage.rs` |

Writing surface: `introspect` writes `policy_status` + `token_meta_json` only. Values are never
masked, never truncated, never sent anywhere. Net stays off in every subcommand.

## Measured funnel (171,878 rows, offline copy)

`jsscan-triage --db copy.db introspect` — idempotent, batched (10k-update transactions).

| Status | Count | Where it comes from |
| --- | ---: | --- |
| DEMOTED_PUBLIC | 55,059 | CSS-module class names 24,877 · bundled module map keys 10,900 · media capability tokens shipped in public markup 7,201 · svg path constants 6,284 · third-party bootstrap config (Akamai boomerang / Zendesk HelpCenter / NPRL inline) 4,800 · **alphabet constant tables** 501 · reCAPTCHA site keys 375 · Stripe publishable 79 · svg/uuid asset constants 34 · Mapbox `pk.` 3 |
| NEEDS_SCOPE_BIND | 5 | 4 rows of one shared Supabase **anon** JWT (decoded offline: `iss=supabase role=anon`) + 1 presigned URL with unreadable lifetime |
| ESCALATED_CRITICAL | 0 | no row in this corpus carries a privileged role claim (see gaps below) |
| INVALID_CHECKSUM | 0 | GitHub checksum demote is intentionally inert (see corrections) |
| UNCLASSIFIED | 116,819 | the honest residual — see "why the residual exists" |
| **Total** | **171,878** | sum of the above = total ✓ |

Endpoint binding and blast-radius now operate on survivors only: the alphabet/uuid/css junk
stopped polluting the "shared across bundles" ranking (the earlier raw-SQL pass had
`hc-da39a3ee…` — the empty-string SHA-1 — at 2,186 bundles; after classification that class is
demoted rather than ranked).

## Why the residual exists (dependency-ordering, not a policy failure)

116,819 rows are unnamed high-entropy strings whose stored 150-char `context` window carries no
binding signal — minified chunks with no quotable key, or keys/labels outside the window. The
roadmap anticipated this: the ingest-time AST pass (Phase 1's sink annotation on fresh bodies)
and the correlate joins over `scan_module_exports` are the machinery that shrinks this pool on
*future* crawls. Concretely:

- an everything-shaped `IzeiK3…`-class value (IKEA GA4) stays UNCLASSIFIED from row data alone
  because no row anywhere in this corpus carries the `api_secret` pairing context — the pairing
  must exist at ingest, which is the planned `ga4_api_secret` paired detector;
- same-bundle endpoint join currently keys on exact `source_url` equality with `scan_params` —
  solid, but endpoint rows stored under page URLs rather than asset URLs reduce its reach.
  Widening it before asset-grain capture lands would over-bind (estate-wide cartesis), so it
  stays tight by choice.

## Roadmap corrections the benchmark forced (documented, pinned)

1. **GitHub classic checksum: no offline demote.** GitHub's 2021 blog describes a CRC32→Base62
   checksum in the last 6 body chars of `gh[pousr]_` tokens. That scheme does not reproduce
   against available samples offline: 3 CRC variants × 5 Base62 digit alphabets × 2 digit
   orders all miss. `jsscan-policy`'s `introspect::gh_checksum_status` therefore always
   returns `"unknown"` for every gh family token, and the `INVALID_CHECKSUM` path stays inert
   until a genuinely issued token pins the encoding. Inconclusive is never evidence — the repo
   rule, applied here before it could eat live tokens.
2. **Fine-grained `github_pat_`**: format is undocumented (per GitHub + the ASF token-standard
   FAQ); shape checks only, no checksum claim.
3. **I16 the "401 = revoked" classification was dropped before coding**: the repo's pinned rule
   is that a failed/inconclusive probe is never evidence a key is dead. The verifier boundary
   remains: 200 → confirmed; restricted/401/403 bodies → live-but-scoped notes; explicit
   provider "invalid" bodies → revoked.
4. **AWS decoder bit layout** pinned to the published low-48-bit form (not the roadmap's stray
   "bits 8–47" phrasing), with a self-consistent round-trip test.
5. **Alphabet constant tables** (nanoid / base62 / sorted ladders) were discovered by the bench
   run binding cleanly to real endpoints inside their hosting bundles; they became three pinned
   Tier-0 rules (sorted run ≥10, triple-repeat, ladder ≥10) — all astronomically unlikely in
   random tokens.
6. **The policy classifier normalizes "no verdict" to `UNCLASSIFIED`**, and the correlate
   funnel counts pre-normalization empty statuses as unclassified, so the buckets always sum
   to Total.

## Phases 4–6 (designed; gated until the next run)

- **Phase 2.5/3** (gate + bounded verifier): scope/fixture guard wraps `jsscan-secrets`'s
  existing bounded verifier (≤5 concurrent, 5 s, ≤50 probes); bound-endpoint probes are GET/HEAD
  only, zero redirects, 4 KB response cap, netguard-pinned dialer, and ship inert (`MANUAL_ONLY`)
  unless the operator explicitly enables the pass on an authorized estate. Fixture markers
  (canary, honeytoken, example, test_key, mock…) halt automated probing and flag for manual
  review. **No probe ran during this session.**
- **Phase 2 LLM ranker (local only)**: metadata-only prompt (prefix, length, entropy, bucket,
  dotted path, bound endpoint — never the value) to an operator-configured OpenAI-compatible
  local endpoint; ships off by default. **No model call ran during this session.**
- **Phase 4 sourcemap differential** and **dossier/regression CLI** (`jsscan-triage
  dossier|record` appending curated rows to the self-bench CSV, mirroring how `bench_self.csv`
  grows) come once those run with fresh crawls.

## Regression pins to keep green

`jsscan-astsink` (bucket table), `jsscan-policy` (`introspect` JWT/AWS/gh-soft data, `policy`
tier0/tierA/tierB tables + alphabet rules + the unpaired-Izk3-style stays-unclassified pin),
`jsscan-correlate` (funnel/bound fixture), and the `crates/jsscan-store` triage tests
(defaults + enrichment backfill).

# jsscan — improvement research

*Scope: how to improve the `jsscan` JS scanner / attack-surface tool. Primary internal
sources read this session: `AGENTS.md` (1,316 lines), `README.md`, `docs/STATE-OF-PLAY.md`,
`docs/RUST_PORT.md` (head + wave log), `docs/PROJECT-CHANGELOG.md` excerpts, `crates/`
(secrets / jsparse / runner / store), `internal/` equivalents, git log (30) and a
case-insensitive TODO/FIXME/divergence grep. No `plan.txt` exists in the repo (glob
`**/plan*.txt` found none; the stated direction lives in `AGENTS.md` + `STATE-OF-PLAY.md`
+ `docs/plan-2026-10-23.md`). `CHANGELOG.md` at repo root does not exist; the ledger is
`docs/PROJECT-CHANGELOG.md`.*

> **External-source caveat (read first).** Live web verification was attempted repeatedly
> this session via the fetched `web_search`/`web_fetch` tools, but the tool dispatcher
> returned schema loads instead of executing searches/fetches, so no new live fetch was
> completed. §6 therefore rests on (a) the repository's own research notes in `research/`
> and `docs/JS_SECRET_RESEARCH.md`, which already cite upstream repos/docs with numbers,
> and (b) canonical upstream URLs given for re-verification. Every external claim below
> carries its URL; claims not re-verified live this session are flagged **(not re-verified
> this session — re-check before acting)**. Internal claims are all file:line-cited and
> were verified directly.

---

## 1. Executive summary (≤15 lines)

1. jsscan is a mature, well-instrumented local scanner (Go oracle + near-complete Rust
   port, 62,656 Rust lines / 844+ tests); the remaining defects are precision, not coverage.
2. Secrets noise is structural: the unnamed `high_entropy_string` family (floor 4.2,
   ≥20 chars, cap now 50/body in Rust) has no field-precision measurement and is 98% of
   the corpus (`STATE-OF-PLAY.md:351-356`); on ably.com it produced ~252/254 snapshot rows.
3. The only sink gates are `IsPublicByDesign` (narrow typed list) and the Go `policy`
   Tier-0 demote (Go-only ingest); neither is applied as a Rust runner ingest demote for
   entropy rows, so junk hashes/non­ces reach the store as low rows.
4. Params noise root cause found: `graphql_params` regex `(query|mutation)\s+Name`
   matches ordinary English/JS (`querySelector`, minified `query and of is`) in vendor
   bundles with **no endpoint gate** — it runs on every body regardless of any `/graphql`
   literal (`crates/jsscan-jsparse/src/params.rs:610-645`, `internal/crawl/extract_params.go:76-106`).
5. Rust/Go divergence is small and mostly recorded (live-flag ignored, one-hop chunks,
   source-map originals not enqueued, GET-only auth-diff requester, no HTTP/2, no
   GraphQL introspection probe, CLIs missing) — none explains the ably noise; Go has the
   same GraphQL regex flaw.
6. Performance ceiling is named honestly in-code: single writer, WAL reader pool (4 conns)
   only when WAL succeeds, DrvFS cold page-cache minutes-slow first hit (~10 min → 1.5–3 s
   warm), 120 s harness timeout (`AGENTS.md:303-307`; `crates/jsscan-store/src/store.rs:235-310`).
7. Highest-value fixes are cheap gates, not new engines: (i) gate GraphQL param
   extraction on a real endpoint/context, (ii) port the policy Tier-0 demote into the
   Rust ingest path for `high_entropy_string`, (iii) add field-precision labelling
   (`field-precision.py` exists) before tuning floats, (iv) vendor-bundle down-weighting
   for unbound params/entropy.
8. External landscape confirms the direction already chosen internally (gitleaks
   allowlist/entropy+context, trufflehog live verify, katana headless dedup) — the gap is
   applying those gates at *ingest* in Rust, not adding detectors.
9. Two anti-goals are explicit in project docs and must not be "fixed" naively: never
   mask/truncate secret values, and never add a headless browser *inside* a scan by
   default; both conflict with stated direction if proposed (§8).

---

## 2. What the tool does today

Pipeline (single source of truth, `AGENTS.md:29-30`, `STATE-OF-PLAY.md:187-190`):
**enumerate → live probe → crawl (ending with nuclei) → done.** Only the crawl produces
URLs, parameters and secrets. Auth-diff replay, evidence collection and the render pass
are explicitly *not* stages because they bypass the crawl rate limiter
(`STATE-OF-PLAY.md:188-190`, `AGENTS.md:859-870`).

| Stage | Go | Rust (served path) | What it actually does |
|---|---|---|---|
| Enumerate | `internal/enum`, `internal/brute`, `internal/dns` | `crates/jsscan-enum` (2,655 lines), `jsscan-brute` | Passive sources (certspotter default; crt.sh/RapidDNS/urlscan/Common Crawl selectable), external tools (subfinder-json, assetfinder, findomain…), DNS brute + permutations, 3-probe wildcard profile, NXDOMAIN-only fabrication drop (`internal/enum/fabrication.go`; AGENTS.md:535-541), name-based quality counts. Wayback retired at enum level (per-host evidence instead). |
| Live probe | `internal/live`, `internal/tls`, `internal/netguard` | `crates/jsscan-live`, `jsscan-net` | HTTP/HTTPS probe, 8 host statuses, wildcard-clone filter (both sides hash `WildcardBodyCap` 4 KiB), CNAME chain, takeover (DoH NXDOMAIN quorum, claimable vs edge), tech hints, TLS inventory (wire JA4S, honest `client_config_sha256`/`server_hello_sha256`, ECH via HTTPS RR ≤100/run). Published-scope pre-flight excludes out-of-scope hosts before any request (`internal/vdp/scope.go`, AGENTS.md:351-390). |
| Crawl | `internal/crawl` | `crates/jsscan-crawl` (9,316 lines), `jsscan-jsparse` (oxc 0.145 AST), `jsscan-secrets` | One mode: unlimited (`ModeMax`+`Unlimited`). Robots→sitemap→links→scripts→webpack/vite/Next chunks→source maps→originals→hydration. Route verification GET/HEAD/OPTIONS-only with soft-404 baseline. Params: query/body_json/graphql/path with verb+endpoint+body_shape+content_type+bound+value_kind+occurrences. Config probe 47 base + fingerprint sets (64/host, 600/run). Source-map `names[]` persisted (`scan_source_names`). Module binding one-hop same-host (`scan_module_exports`). GraphQL GET-first `{__typename}`→APQ→full `__schema` (Go; Rust: see §3). WASM string-table scan (typed only). Constant propagation. |
| Secrets | `internal/secrets` (136 types claimed; 131 registry count in AGENTS §3.32 — see note) | `crates/jsscan-secrets` (6,394 lines) | Five tiers: prefix provider keys, keyword-anchored, generic shapes, context tier (`env_fallback_secret`, `sensitive_call_arg`, `bearer_token`, `credential_in_url`, `credential_context_string`), unnamed `high_entropy_string`. Decode tier (`+` chains, `fromCharCode`, `\x`/`\u`, `unescape`/`decodeURIComponent`, base64 one-level, typed-only, severity-capped medium). Headers scanned typed-only, `Cookie` excluded. 53–59 types have read-only verifiers (counts drift across docs — §2.1). Bench: 191 rows (Go §3.73: 1.0000/1.0000; older 165-row baseline in README:388). |
| Signals | `internal/signals` | `crates/jsscan-signals` | Passive (no requests): headers, cookies, JWT structure, DOM sinks (4 classes, 500-byte runtime demote), postMessage, proto, leaks, OpenAPI, GraphQL fields, WAF, blast, delta. Active confirmers (`confirm_signals`, opt-in): reflection/open-redirect/CORS/cache canaries, Next.js middleware probe. |
| Nuclei | `internal/nuclei` | `crates/jsscan-nuclei` | External binary, tech-matched tags. Default = 6 high-signal tags measured at 1,366 req/target (old 13-tag set: 12,978); cap 8 targets (`unlimited` lifts). One row per (template,host) + raw match count. Partial results persisted on timeout (§3.31). |
| Auth-diff | `internal/crawl/authdiff.go` | `crates/jsscan-crawl/src/authdiff.rs` + runner replay | Opt-in. Authenticated vs second/anonymous replay; `potential_bac` → identifier mutation → `confirmed_idor`; create/read sweep (≤10 objects). Status-page guard prevents login-page FPs. |
| Evidence | `internal/evidence` | `crates/jsscan-evidence` | Operator action only. OpenAPI discovery (root→Swagger UI→initializer→doc, same-host redirects), targeted Wayback index, archived bundles (`archived_bundles`, off by default, 25 captures/8 MiB, via `AnalyzeJSBody`). Verifier: GET/HEAD/OPTIONS, 1 req/s, scope-filtered. |
| Render | `internal/render` | `crates/jsscan-render` | Operator action (`POST /render`, ≤10 alive in-scope hosts). Headless Chrome `--dump-dom`, netguard-pinned, 8 MiB cap, group kill. Discovers URLs (`source='render'`); fragment canary `#jsscan=<token>` opt-in. Never a scan stage. |
| Exports | `cmd/serve` | `crates/jsscan-server/src/export.rs` | json, names, alive(-all), excluded, urls(-all), js, routes, routes-verified, takeovers, cnames, params, params-wordlist, skeletons, secrets, secrets-high, secrets-values, secrets-signal, evidence, **openapi (3.0.3), postman (v2.1)** (`export.rs:18,300-306,422-538,664-765`). Values verbatim everywhere. |
| Store/dashboard | `internal/platform`, `cmd/serve` | `crates/jsscan-store` (7,134 lines), `jsscan-server` (8,268 lines) | SQLite (Go: modernc pure-Go; Rust: rusqlite bundled). Shell payload (no row arrays) + row endpoints. BatchWriter one-transaction flush. SSE+JSONL. Loopback-only. Platform module registry (`/api/m/<id>`). |

Detector-count note (counts drift — itself a small finding): `AGENTS.md:236-238` says
**131 unique types, 53 verifiers, bench 191 rows**; `STATE-OF-PLAY.md:236` says **136
types, 198 bench rows, 59 verifiers**; `README.md:985` says 131/53; `README.md:147` says
120. The Rust bench parity claim is go=rust=199 (git `aa97c71`). Recommend one counted
source (the discipline test) quoted everywhere — included as backlog item Q5.

Top recent commits (git log, newest first) show the current frontier is exactly this
noise problem: `14bc048 typed-key depth, severity policy`, `3768408 secret signal
quality, crawl host priority`, `63ff2c9 webpack context gate, lower entropy cap to 50`,
`699b807 credential_context_string sub-classifiers`, `c307a47 dangerouslyAllowBrowser
escalation`, `f01bb66 wire verify_secrets`, `e2d8e2e firebase_service_account +
database_connection_string`. The ably.com defects below are therefore *known and partly
in-flight*, not undiscovered.

---

## 3. Rust/Go divergence inventory

The Rust server (`crates/jsscan-server`) is the served path; Go is the oracle until
cutover (`README.md:37-40`, `RUST_PORT.md:62-79`). Explicit in-code divergences found by
grep (`divergen*|stub|placeholder|does not branch/work yet`), significant ones only:

| # | Divergence | Evidence (file:line) | User-visible effect |
|---|---|---|---|
| D1 | `Options.live` flag ignored by Rust pipeline | `crates/jsscan-core/src/model.rs:115-117` — “The Rust pipeline does not branch on this yet — recorded divergence.” | Enum-only scans (`live=false`) cannot be expressed in Rust; a silent always-probe. **Correctness.** |
| D2 | Source-map originals fetched once post-crawl, not enqueued | `crates/jsscan-runner/src/pipeline.rs:985-988`; restated `docs/RUST_PORT.md` Phase 6 (source maps) | Fewer follow-on edges/links from originals; no robots check on originals in that path (runner does re-check scope+robots at `pipeline.rs:993-1001`). **Completeness.** |
| D3 | Lazy chunks: one level only, not enqueued into crawl | `crates/jsscan-runner/src/pipeline.rs:1145-1147`; `crates/jsscan-runner/src/chunk_stage.rs:7` | Chunk→chunk chains missed where Go follows them. **Completeness.** |
| D4 | Auth-diff requester is GET-only | `crates/jsscan-runner/src/pipeline.rs:1078-1095` (“injected fetch is GET-only… recorded as a limitation”); `RUST_PORT.md` Phase 3 auth-diff | Write-route replay returns `None`; create/read sweep cannot create objects via this seam. **Correctness/completeness.** (Classifier+mutation logic itself is ported: `crates/jsscan-crawl/src/authdiff.rs`.) |
| D5 | No HTTP/2; ALPN offers http/1.1 only | `docs/RUST_PORT.md` Phase 5 live results (“diverges from Go's ALPN deliberately until an h2 client exists”) ; `crates/jsscan-crawl/src/tls_analyze.rs:10` | Different wire fingerprint/body-hash coverage vs Go on h2-preferring hosts. **Correctness (parity).** |
| D6 | GraphQL introspection probe missing in Rust | `README.md:39-40` (“Still Go-only: … the GraphQL introspection probe”); `RUST_PORT.md:66-68` crawl extras table | Rust scans get *body-declared* GraphQL params only; no `{__schema}` field harvesting. Note: body regex flaw (§4) affects both. **Completeness.** |
| D7 | Cross-host external-script pass missing in Rust | `README.md:39-40`; `RUST_PORT.md:68` | `fetch_external_scripts` is a no-op/divergent in Rust. **Completeness.** |
| D8 | Form login / token refresh: config + login logic exists in `jsscan-auth`, wiring is the gap | Config structs `crates/jsscan-auth/src/lib.rs:74-116`; `login()` at `:332`, refresh at `:502-534`, tests `:914-1099`. But `RUST_PORT.md:69,1655-1663` records the replay still lacks form-login/refresh wiring; verifier note `crates/jsscan-auth` header docs. | Authenticated crawl/auth-diff can silently degrade to anonymous mid-scan → false `auth_walls`/`potential_bac`. **Correctness.** Verify wiring end-to-end before cutover. |
| D9 | Enum fabrication rules + full registry wiring incomplete | `README.md:39-40`; `RUST_PORT.md:71` (“fabrication rules and the remaining source registry wiring” ~570 Go lines); `crates/jsscan-enum/src/resolve.rs:13` (sequential vs Go 8-concurrent) | Rust enum quality gates differ; slower 5k-name resolves. **Completeness/speed.** |
| D10 | CLIs missing (`cmd/enum`, `cmd/triage`); Pi model listing missing; `/api/debug/goroutines` deferred | `README.md:39-40`; `RUST_PORT.md:70-74` (929 CLI lines); `RUST_PORT.md:38` (61/61 routes, 1 deferred) | Operator tooling parity gap; cutover blocker (`RUST_PORT.md:74`). **Completeness.** |
| D11 | Sitemap XML decoding differs | `crates/jsscan-crawl/src/sitemap.rs:10` (“One known divergence. Go decodes with encoding/xml…”) | Edge-case sitemap parse differences. **Correctness (low).** |
| D12 | Live resolution DoH-first in Rust | `crates/jsscan-runner/src/live.rs:21` (“Divergences from Go, recorded: resolution is DoH-first (Go resolves through the system resolver…)” — read the full block before changing) | Different NXDOMAIN/timing behaviour. **Correctness (parity).** |
| D13 | Verifier failure-body table: Go `unpinnedFailureBodies` incomplete | `crates/jsscan-secrets/src/verify.rs:217`; `RUST_PORT.md` Phase 2 verify entry (PostHog/DeepSeek/Vercel/Netlify unpinned in Rust vs 1 in Go map) | Rust is *more* conservative (inconclusive vs rejected). **Correctness (divergent, arguably better).** |
| D14 | `brute` crate has no DNS resolver of its own | `crates/jsscan-brute/src/lib.rs:10` (“which the Rust tree does not have yet — jsscan-net carries the wire…”) | Bruteforce wiring depends on caller supplying resolution. **Completeness.** |

Dead/placeholder code: no `TODO`/`FIXME`/`unimplemented!` stubs found in `crates/`
(grep hits were the word “placeholder” in secret-value contexts and test stub binaries in
`jsscan-nuclei/src/process.rs:366+`, `jsscan-render/src/lib.rs:431+`). The port's debt is
recorded as divergences + the `RUST_PORT.md` “What remains” table, not as TODO comments.
Go tree grep for TODO-class markers was clean except the word “hackerone” etc. (false
positives) — the Go debt lives in `STATE-OF-PLAY.md §2-3`, which is unusually honest.

**Key point for §4:** none of D1–D14 causes the ably.com secrets/params noise. Both
engines share the relevant code paths (entropy floor, GraphQL regex). Fixing divergence
will not fix noise; fixing noise must be done once per engine (or in shared logic) with
bench/field-precision gates on both.

---

## 4. Noise problem analysis (secrets + params)

Live-scan evidence given in the task: scan `1796374488200940544` on ably.com —
**1,211 secret rows**, early snapshot ~252/254 low `high_entropy_string`, **1 high
`api_key`**; **2,768 param rows** including junk GraphQL fields (`and`, `of`, `is`) from
minified vendor code. The scan id does not appear in the repo (grep: no hits) — it is
live-store data, consistent with `data/` being gitignored operator data (AGENTS.md:106).
Root causes below are from code.

### 4a. Secrets: why ~99% `high_entropy_string`

**What fires.** The generic family pattern is last in registry order (specific →
claimless → generic; `AGENTS.md:813-817`, `crates/jsscan-secrets/src/entropy.rs:22-33`):

- min length **20**, floor **4.2** (`ENTROPY_THRESHOLD`, `entropy.rs:25`; README says
  4.0 — code is 4.2, lowered cap commit `63ff2c9`), config-like floor **3.5**
  (`CFG_ENTROPY_FLOOR`, `entropy.rs:31`), common-word escape **5.0** (`entropy.rs:28`),
  per-body cap **50** highest-entropy generic hits (`MAX_ENTROPY_HITS_PER_BODY`,
  `entropy.rs:33`; applied `engine.rs:876-890`), Go cap was 200/body.
- `entropy_ok` (`entropy.rs:85-129`) rejects: <20 chars, value stopwords, single
  character class (`has_mixed_character_classes` required), all-digits, identifier-
  shaped (`looks_like_identifier`, ~150-word `ID_STOPWORDS` incl. design tokens,
  `filters.rs`), single repeated char, leading `/` or `://` anywhere, hex <32, **8-char
  sequential run** (alphabet constants), known FP shapes (`is_false_positive`: data
  URIs, SVG paths, source-map mappings, `SECRET_DO_NOT_PASS…`, bare UUIDs), common-word
  containment unless entropy ≥5.0. This is a *good* filter chain — and minified vendor
  bundles still pass it wholesale, because chunk hashes, SRI/config blobs, JWT-shaped
  nonces, base64 fragments and framework IDs are ≥20 chars, mixed-class, non-identifier,
  non-sequential, ≥4.2 bits. There is **no context requirement** beyond “quoted string
  in a chunk”: the generic family needs no keyword, no assignment shape, no AST label.
  `STATE-OF-PLAY.md:351-353` says it plainly: *“The entropy family is the noise floor.
  98% of the corpus is unnamed high-entropy strings… the Secrets tab still opens on a
  list that is mostly them.”* Baseline corpus table (`STATE-OF-PLAY.md:160-171`): e.g.
  auspost 4,294 rows / 31 typed; sprinto 2,099 / 65 typed; nokia 2,142 / 835 typed.
  Ably (1,211 rows, 1 high typed in snapshot) is the same distribution, worse tail.

**Where the remaining gates fail / are missing:**

1. **Per-body cap ≠ per-scan cap.** 50/body × hundreds of vendor bodies = thousands of
   rows. No global entropy budget, no per-host/per-file-type budget, no
   cross-body dedupe by value shape. The cap picks the *highest-entropy* 50 — i.e. it
   preferentially keeps the most random-looking junk (hashes) and drops the marginal
   real keys. (`engine.rs:878-885` sort desc + truncate.)
2. **Webpack-context demote exists but only demotes severity, still stores.**
   `engine.rs:861-870`: `high_entropy_string` in webpack context → severity `info` +
   note, row kept. Go has the richer version in `internal/policy` (Tier-0: SVG paths,
   bootstrap config, `uuid-` assets, `hc-` blobs, CSS-module names, module map keys,
   alphabet tables — `crates/jsscan-policy/src/policy.rs`, `docs/RUST_PORT.md` Phase 2
   twentieth pass) **but Tier-0 “only ever touches `high_entropy_string`” and is applied
   at Go ingest (`internal/platform/ingest_enrich.go`, AGENTS.md:273-278); the Rust
   runner ingest (`crates/jsscan-runner/src/stages.rs:369-427`) applies only
   `is_public_by_design` suppression + `note_for`. No Tier-0 demote/suppress call in the
   Rust secrets sink was found.** → Rust (served path) stores what Go would demote.
3. **Public-by-design gate is narrow by design.** `stages.rs:387-390` suppresses only
   `is_public_by_design` types (Stripe/Mapbox publishable, GA4 secret — `note.rs`);
   Google/Firebase/Sentry intentionally kept at low with advisory note
   (`engine.rs:577-581`, AGENTS.md:1050-1053). Publishable *values* without a typed
   prefix fall through to the entropy family and are stored as unnamed rows. The
   remaining B1 deny-list work is still open (`STATE-OF-PLAY.md:534-537`: 26 named
   values “labelled, not gated” at baseline; partially shipped since for Stripe/Mapbox/
   GA4).
4. **No field precision measurement for the generic families.** Bench precision is
   1.0000 on a hand-built 191-row corpus (`STATE-OF-PLAY.md:354-356`: “generic families
   (`generic_api_key`, `bearer_token`, `jwt`, `high_entropy_string`) have no measured
   field precision”). `harness/tools/field-precision.py` exists (AGENTS.md:1287-1292)
   but thresholds (4.2/3.5/5.0 common-word escape) have never been tuned against labelled
   field samples. Without that, raising the floor is guessing.
5. **Context evidence not stored.** Keyword/AST label that justified a context-tier hit
   is not persisted (`STATE-OF-PLAY.md:367-369`), so operators cannot tell a labelled
   `apiKey:` hit from a bare blob in the UI — both are “low”.
6. **Long-value context window was 40 chars** (now 200 per AGENTS.md:1056-1058 — verify
   Rust parity: `claimless.rs:83-85` doc still discusses lifting 40→200; the engine
   uses ±200/±300/±400 windows at `engine.rs:603-629`). Residual: values >40 chars with
   entropy <3.5 still fail `validContextValue` long-value rule by design.

**Why “only 1 high api_key” is expected, not a bug:** typed detectors are
prefix/keyword-anchored and case-sensitive on purpose (scars documented at
`docs/RUST_PORT.md` Phase 2 seventh pass: `gh[pousr]_`, `xox[baprs]-`, OpenAI `sk-` +
`T3BlbkFJ`). A real key whose provider prefix was minified away or whose name is a
two-letter variable lands in the entropy family at **low** by construction
(`entropy.rs` generic severity low; README:1012). The UI severity chips then bury it
under §3.71's fixed filter bug (now fixed, AGENTS.md:1019-1027). The 1 high row is the
system working as designed; the defect is that the low tail is unusable for triage.

### 4b. Params: why `and`/`of`/`is` GraphQL junk

**Root cause (both engines, identical):** `graphql_params` runs a bare regex over the
whole body with **no requirement that the body is GraphQL at all**:

```rust
// crates/jsscan-jsparse/src/params.rs:615-616
r"(query|mutation)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\(([^)]{0,200})\))?"
// internal/crawl/extract_params.go:82 — identical pattern
```

- It fires on any occurrence of the words `query`/`mutation` followed by an identifier:
  `querySelector`, `query and of is…` prose in comments/vendor code, minified
  `.query(e)`, `mutationObserver` fragments, English text in strings. Captured group 2
  (`and`, `of`, `is`) becomes a `graphql` ParamCandidate named e.g. `and`.
- `bound = !endpoint.is_empty()` (`params.rs:639`) — endpoint comes from
  `graphql_endpoint_literal` (`params.rs:648-660`), which returns the first quoted
  string containing `graphql`/`gql` *anywhere in the file*. In a vendor bundle that
  names a GraphQL client once, **every** junk match in the file becomes “bound” POST.
  In a file with no such literal, junk is stored unbound but still stored — there is no
  drop rule for unbound GraphQL rows, no stopword list (`and/of/is/the/to/a`…), no
  minimum name length, no requirement of `{`, `$variable`, `gql` tag, or `query(`
  call context.
- Dedupe is per-file by name only (`seen` set, `params.rs:622-628`); store PK is
  `(name, verb, endpoint-path)` (AGENTS.md:1098-1100) so junk names from many files/
  endpoints accumulate — 2,768 rows is the expected integral.
- Go `ast.go:336` calls the same `extractGraphQLParams`; Rust `params.rs:86` calls
  `graphql_params` unconditionally alongside bound query/body/path extraction. The
  “global query pass is a fallback” discipline (AGENTS.md:1101-1104) was applied to
  `?name=` query params but **never to the GraphQL regex pass**.

**Secondary contributors:** (i) unbound query params from the fallback pass are kept as
“evidence” rows by design (`extract_params.go:119-121` comment) — correct for triage,
noise at scale on vendor bundles; bound% baseline was 0–13% on minified estates
(`STATE-OF-PLAY.md:160-171`). (ii) No vendor/first-party split: third-party SDK code
(`fetch_external_scripts` off by default mitigates crawl-time, but first-party bundles
*embed* vendor code) gets the same extraction weight as app code. (iii) `kind_from_name`
fallback makes junk names look structured (slug kind) in the UI.

**Fix shape (backlog Q1):** gate `graphql_params` on (a) a GraphQL endpoint literal or
`gql` tagged template in the same file/chunk, (b) operation context (`{`, `$`, `(` args
or `query(`), (c) name not in English/JS stopword set + length ≥3, and store unbound
GraphQL matches only as suppressed counts. This is a small, bench-testable change in
both engines; Go `graphql_test.go` fixtures exist to pin it.

---

## 5. Performance findings

**Store architecture (verified in code):** one writer `Mutex<Connection>`
(`crates/jsscan-store/src/store.rs:40-47,110-112`); read-only pool of 4 connections
*only* when `PRAGMA journal_mode=WAL` succeeds (`store.rs:310-347`
`open_reader`, `read_db()` at `:102-107` falls back to writer otherwise); pragmas:
WAL attempted on every mount incl. DrvFS (`store.rs:235-249`, with the Go-quirk note
that Go's `Exec` couldn't read WAL result so TRUNCATE branch was unreachable), on
failure `locking_mode=EXCLUSIVE`, `cache_size=-65536` (64 MiB, `:260`) reader /
`-32000` (32 MiB, `:302`) TRUNCATE path, `synchronous=NORMAL`, `busy_timeout=10000`,
`temp_store=MEMORY`. DrvFS redirect via `JSSCAN_WORK_DIR` + `evacuate()` (`store.rs:15-17,129+`);
warning when still WAL on DrvFS: “reads will be very slow” (`store.rs:288`). Leftover
`-wal`/`-shm` never deleted (recovery is the point; AGENTS.md:337-347).

**Measured pain (docs, consistent across AGENTS/STATE/CHANGELOG):**

- Cold DrvFS page cache: heavy dashboard reads “minutes-slow… ~10 min first hit after
  restart, ~1.5–3 s warm” (`AGENTS.md:303-307`); harness compensates with **120 s fetch
  timeout + single retry** (`.pi/extensions/jsscan/index.ts:60`, `harness/README.md:276`).
  The dashboard-smoke therefore picks a tractable scan (≤3,000 params / ≤5,000 secrets)
  because the minimal DOM OOMs on the 23,611-param sprinto scan (AGENTS.md:1175-1177) —
  the “smoke timeout” is a symptom of cold-cache reads + unbounded row render, mitigated
  by shell payload (§3.66/§3.106: worst scan-open now 27 KB / 33 ms,
  `STATE-OF-PLAY.md:577-582`) and 500-row render caps.
- Gap-19 history: scheduler `GetScanSummary` on every terminal scan every 60 s held the
  single connection hostage on a 430 MB store (AGENTS.md:243-256) — fixed by cheap-field
  gating + expression indexes + context-cancellable heavy reads + WAL reader pool
  (§3.36/§3.65/§3.94). “Single connection is still the structural ceiling” (AGENTS.md:974-977).
- Write path: BatchWriter one-transaction flush (5 kinds, 100 rec / 500 ms) — on DrvFS
  each tx commit is a 9p-grade WAL lock round-trip; five per flush “serialised a whole
  crawl” before §3.109 fix (AGENTS.md:1307-1313). Progress persistence coalesced to 1/s
  write / 4 s UI refresh (§3.68) — keep; do not throttle `emit`.
- Rust wins already measured: largest export 113 MB in 3.3 s (Rust release) vs 7.4 s Go
  (`RUST_PORT.md:39-40`); crawl connection reuse 787 ms→~30 ms/page steady-state
  (`RUST_PORT.md` Phase 5 measurements, with honest variance correction).
- No NDJSON store path exists (grep: no NDJSON in `jsscan-store`); streaming is
  SSE/JSONL at the API layer (`handleEvents`/`replayStreamEvents` read shell/progress,
  never `GetScanSummary` — AGENTS.md:924-930). Query patterns to avoid are documented:
  never `loadHosts` on URL pages, never correlated subqueries in history list,
  `lower(kind)` needs its expression index (AGENTS.md:959-977).

**Remaining perf risks:** (1) TRUNCATE-fallback deployments lose the reader pool entirely
— every read queues behind the writer; the code warns but the dashboard still degrades
silently to slow. (2) Cold-cache first-hit after restart remains minutes on /mnt/d
stores; `JSSCAN_DATA` ext4-native path is documented (AGENTS.md:1314-1316) but not
default. (3) Rust sequential enum resolves (D9) and GET-only auth-diff (D4) are
throughput cliffs on large estates. (4) Entropy scan cost is per-body regex sweep ×136
patterns over 4096-char chunks (`engine.rs` sweep) — fine today, but any “raise floor”
experiment must re-measure; the registry compile-once (`OnceLock`) is already done.

---

## 6. External landscape

> Flagging rule: **[repo]** = claim sourced from this repo's own research notes
> (`research/03-bundle-credentials.md`, `research/01…`, `STATE-OF-PLAY.md` Tier lists,
> `docs/JS_SECRET_RESEARCH.md`) which cite upstream; URL given for re-verification.
> **[verify]** = not re-verified live this session (web dispatcher failure, see header) —
> re-check the URL before acting. No blog-only claims are relied on; where only a repo
> note exists it is labelled as such.

| Tool / source | Technique relevant to jsscan | Evidence | Fit / verdict |
|---|---|---|---|
| **gitleaks** (github.com/gitleaks/gitleaks) | Allowlist (stopwords ~1,000 entries), fingerprinting (commit:path:rule:line), entropy+regex+context tiers; per-rule `allowlist` regex/stopword conditions; “gitleaks:allow” inline suppression | [repo] `STATE-OF-PLAY.md:539-541` (B2: gitleaks ~1,000-entry stopword list + detect-secrets `is_likely_id_string` called “single highest-leverage artefact”); [repo] `research/03-bundle-credentials.md:321` (Gibberish Detector noted). URL: https://github.com/gitleaks/gitleaks **[verify]** | jsscan already has the shape (stopwords, FP table, bench) but lacks gitleaks-style *per-rule stopword conditions* and baseline fingerprint suppression across rescans. Highest-leverage external artefact per own research. |
| **trufflehog** (github.com/trufflesecurity/trufflehog) | Live verification: detector-specific API checks (`verified`/`unverified`/`unknown`), 700+ detectors; context/allowlist, base62/hex decoders | [repo] `STATE-OF-PLAY.md:595` (846 trufflehog providers vs 114 uncovered gitleaks — Class A/B/C split); [repo] AGENTS verifier discipline (§3.86+, 43 table-driven) mirrors this. URL: https://github.com/trufflesecurity/trufflehog **[verify]** | jsscan's verifier design (decisive failure body, tri-state, context-bound) is already trufflehog-grade; gap is *coverage* (53–59 of 136) and the unpinned-body set, not approach. |
| **nuclei** (github.com/projectdiscovery/nuclei) | Template ecosystem (tags, severities, fuzzing/workflow helpers); JS-aware helpers; `-var` auth injection | [repo] measured locally: 6-tag default 1,366 req/target vs 12,978 old set; CVE set 6,682 req/target (`AGENTS.md:614-623`, pinned `nuclei_budget_test.go`); wrapper already handles v3 nested `info` + partial-persist. URL: https://github.com/projectdiscovery/nuclei **[verify]** | Correctly *not* chasing template count: budget-pinned high-signal set is the documented position. JS-specific value is in targeting (verified routes + skeletons) which jsscan already does; no action beyond keeping CVE opt-in. |
| **katana** (github.com/projectdiscovery/katana) | Headless Chrome crawling, passive vs headless modes, JS endpoint extraction (jsluice lineage), dedup by normalized URL, depth/concurrency controls, filter for static assets | [repo] `research/10-route-and-param-extraction.md:66` cites katana `-headless` as the class static analysis cannot reach, “excluded by policy”; render pass exists as operator action instead. URL: https://github.com/projectdiscovery/katana **[verify]** | Borrow *dedup/filter discipline* (already largely present: normalize, junk-path, static filtering) — do **not** borrow in-scan headless default (conflicts with stated direction, §8). Katana's headless is the right comparison for the render-pass roadmap item only. |
| **Secret FP research** (SecretBench / PassFinder / SecretHunter lineage) | High-entropy FPs dominated by hashes, IDs, sample strings; `has_words` common-word test; config-filename tier; AST label >> keyword; public-by-design deny lists | [repo] `STATE-OF-PLAY.md:534-548` B1/B2/B3 with concrete numbers (26 deny values; 792-candidate histogram ask; 40→200 window); `README.md:1002-1008` (has_words escape 5.0, config floor 3.5 both shipped); `research/03:278,318,321` (field precision needs human labels; LLM classifier F1 0.9852 measured but privacy cost; Gibberish Detector). SecretBench labelled set gated via BigQuery (`README.md:389`). **[verify URLs via research/03]** | jsscan has *implemented* most of this literature already. The unimplemented remainder is measurement (field labels), not technique. Any new ML/Gibberish tier must pass the privacy/bar in §8. |
| **jsdetect knowledge packs** | Repo-local: `data/knowledge/jsdetect/unmigrated.json` generated from `internal/secrets/*.go` typeNames; every type needs a detector record or stated reason (`unmigrated.json` note; reasons all “detector record not yet authored” in sampled head). Runtime reads `data/knowledge/` only (AGENTS.md:67-77) | Direct file inspection this session: keys `generated_from, note, reasons, schema_version, types`; reasons map sampled = uniformly “detector record not yet authored”. URL: none upstream identified in-repo **[verify — search “jsdetect” upstream before syncing]** | No upstream equivalent was found cited in-repo; do not assume sync target exists. Value is internal: finishing detector records closes the knowledge gate and gives one counted type list (fixes §2 count drift). Treat any external “jsdetect” sync as unverified until a canonical repo is confirmed. |

**Concrete citable numbers already in-repo (prefer these over new web claims):**
exposed `.git` repos 3.5M hosts → 28,000 repos → 400 AWS / 107 Stripe / 123 OpenAI keys
(`STATE-OF-PLAY.md:513-514` citing research 02); archived-bundle discard 52% / 47% larger
corpus (`:525-526`); header-row repetition 122,795 rows → 10,743 facts, 91%
(`:584-586`); nuclei 12,978 vs 1,366 req/target (`AGENTS.md:617-619`); DOM-XSS +15%
findings with browser (SWIPE, `STATE-OF-PLAY.md:644`).

---

## 7. Prioritized improvement backlog

Ordered by (impact × evidence strength) / effort. Effort = scope (S/M/L), not time.
**Conflict ⚠** = recommendation tensions a stated direction in AGENTS.md/STATE-OF-PLAY;
flagged explicitly, not silently recommended against.

### Quick wins (days-scale scope)

**Q1. Gate GraphQL param extraction on real GraphQL context.**
- *What:* Require endpoint literal or `gql` tag or `{`/`$` operation context in the
  same chunk; stopword-filter names (`and/of/is/the/to/a/in/on/for/query/mutation`…);
  store ungated matches only as suppressed counts. Both engines.
- *Evidence:* `crates/jsscan-jsparse/src/params.rs:610-660`; `internal/crawl/extract_params.go:76-106`;
  ably junk names in task brief. No endpoint gate exists today (verified by reading both).
- *Impact:* noise ↓↓ (likely most of 2,768 rows), correctness ↑. *Effort:* S. *Scope:* shared (Go+Rust, mirror logic + bench row).

**Q2. Port Go policy Tier-0 demote/suppress into Rust ingest for `high_entropy_string`.**
- *What:* Apply `jsscan-policy` Tier-0 rules (SVG/bootstrap/uuid-/hc-/CSS-module/module-key/alphabet) at `scan_and_store` sink; demote to info or suppress-with-count like `is_public_by_design` (`stages.rs:387-390` pattern). Keep typed findings untouched (Tier-0 invariant).
- *Evidence:* Go ingest `internal/platform/ingest_enrich.go` (AGENTS.md:273-278); Rust policy engine exists (`crates/jsscan-policy/src/policy.rs`) but no ingest call found in `stages.rs:369-427`; `STATE-OF-PLAY.md:351-353`.
- *Impact:* noise ↓↓ on served path. *Effort:* S–M. *Scope:* Rust-only (Go already has it; add parity test).

**Q3. Per-scan entropy budget + vendor down-weighting (store-side, reversible).**
- *What:* Cap stored `high_entropy_string` per scan/host (e.g. highest-entropy N per host), keep overflow as count-only warning; optionally down-weight unbound params from known vendor paths. Never delete typed/context hits.
- *Evidence:* per-body cap only (`engine.rs:876-890`, 50/body); corpus table `STATE-OF-PLAY.md:160-171` (4,294 rows/31 typed). ⚠ *Tension:* “never mask/truncate” rule (AGENTS.md:43-44) is about *values*, not row counts — count-cap with warning preserves verifier access via re-crawl; state this explicitly in UI to avoid silent loss reading as “no secrets”.
- *Impact:* noise ↓↓, speed ↑ (store/UI). *Effort:* S–M. *Scope:* shared (runner sink both engines; Go bench pin first).

**Q4. Field-precision labelling run before any threshold tuning.**
- *What:* Use `harness/tools/field-precision.py` on ably + 2–3 estate scans; label stratified samples per type (`high_entropy_string`, `generic_api_key`, `bearer_token`, `jwt`, `credential_context_string`); publish precision per type; only then tune 4.2/3.5/5.0.
- *Evidence:* `STATE-OF-PLAY.md:354-356` (no measured field precision); instrument exists (AGENTS.md:1287-1292); `triage record` appends bench rows.
- *Impact:* correctness of all later tuning. *Effort:* S (operator labelling time dominates). *Scope:* shared/process.

**Q5. One counted detector/verifier list.**
- *What:* Generate counts from discipline test (`jsscan-secrets/src/discipline.rs` gates) into docs; fix 120/131/136 and 53/59 drift (§2 note).
- *Evidence:* conflicting counts AGENTS.md:236-238 vs STATE-OF-PLAY.md:236 vs README.md:147,985.
- *Impact:* correctness (docs), auditability. *Effort:* S. *Scope:* shared docs.

**Q6. Rust `live=false` branch (D1) + GET-only auth-diff honesty warning.**
- *What:* Branch pipeline on `Options.live` (`model.rs:117`); surface “GET-only replay” in auth-diff coverage note until method-capable fetch lands.
- *Evidence:* `crates/jsscan-core/src/model.rs:115-117`; `crates/jsscan-runner/src/pipeline.rs:1078-1095`.
- *Impact:* correctness ↑ (no silent always-probe / false BAC). *Effort:* S. *Scope:* Rust-only.

### Strategic (weeks-scale scope)

**S1. Finish GraphQL completeness in Rust (introspection probe) — gated, GET-first.**
- *What:* Port Go `graphqlTypenameProbe`/`graphqlAPQProbe`/`introspectGraphQLFull` sequence (AGENTS.md:1135-1138) into `jsscan-crawl`; schema fields become params only post-fingerprint.
- *Evidence:* missing per `README.md:39-40`, `RUST_PORT.md:66-68`; Go impl `internal/crawl/graphql.go:310-397`.
- *Impact:* completeness ↑↑ (real schema fields replace regex junk once Q1 lands). *Effort:* M. *Scope:* Rust-only (Go oracle exists).

**S2. Source-map originals enqueued + chunk chains followed (close D2/D3).**
- *What:* Enqueue reachable originals as crawl items (robots+scope checked) and allow chunk→chunk following, matching Go; keep post-crawl scan as fallback.
- *Evidence:* `pipeline.rs:985-988,1145-1147`; `STATE-OF-PLAY.md:382-388` (~70% binding depends on originals served).
- *Impact:* completeness ↑ (bound%, AST labels). *Effort:* M. *Scope:* Rust-only.

**S3. Method-capable fetch seam → write-route auth-diff + create/read sweep live.**
- *What:* `(url, headers, method, body)` fetch signature through runner/crawl/server (the change scoped at `RUST_PORT.md` Phase 6 auth-diff); wire form-login/refresh (D8) into replay identities.
- *Evidence:* `pipeline.rs:1084-1086` GET-only return; `RUST_PORT.md` auth-diff limits; `STATE-OF-PLAY.md:403-411` (99.8% routes lack verb).
- *Impact:* correctness/completeness ↑↑ (real IDOR confirmation). *Effort:* M–L. *Scope:* Rust-only (+ Go verb-harvest parity C9 already done in Go).

**S4. HTTP/2 crawl client + chunked-reuse safety.**
- *What:* h2 via ALPN where offered; finish `#[ignore]`d chunked-reuse test (`RUST_PORT.md` Phase 5 connection entry) then enable pool for chunked.
- *Evidence:* D5; `connection.rs`/`framed_len` notes in RUST_PORT Phase 5.
- *Impact:* speed ↑, parity ↑. *Effort:* M–L. *Scope:* Rust-only.

**S5. Cutover pack: CLIs + fabrication + model listing + launch scripts.**
- *What:* Port `cmd/enum` (436) + `cmd/triage` (493), enum fabrication/registry extras (~570), Pi model listing (~160); flip `_start_serve.sh` to Rust binary; run store-differential gate (`RUST_PORT.md:70-74`).
- *Evidence:* `RUST_PORT.md:62-79` table; README.md:39-40.
- *Impact:* completeness (deploys what scans claim). *Effort:* L. *Scope:* Rust-only.

**S6. Cold-cache / TRUNCATE-fallback UX: ext4-native default + reader-pool observability.**
- *What:* Default `JSSCAN_DATA` to ext4 path in launcher on WSL; surface “reader pool: off (TRUNCATE)” + cold-read warning in `/api/health`/UI banner (code already logs at `store.rs:288,347`).
- *Evidence:* AGENTS.md:303-307,1314-1316; `store.rs:235-310`.
- *Impact:* speed ↑↑ for /mnt/d installs. *Effort:* S–M (below quick-win bar only because launcher+UI). *Scope:* shared (Go launcher + Rust UI).

**S7. ⚠ Headless-in-scan crawl mode — only as explicit opt-in flag.**
- *What:* Katana-class headless discovery inside scan, off by default, capped hosts, limiter-visible.
- *Evidence:* katana comparison §6; SWIPE +15% (`STATE-OF-PLAY.md:644`).
- *⚠ Conflict:* stated direction is operator-action render, never a scan stage (AGENTS.md:866-870,1155-1157), because browser subresource traffic escapes the limiter. Recommend *only* if operator explicitly reverses that — flagged, not smuggled.
- *Impact:* completeness ↑. *Effort:* L. *Scope:* shared decision, Rust-first impl.

---

## 8. Non-goals / anti-goals

1. **Never mask, truncate or redact secret values** in store/API/JSONL/exports/UI
   (AGENTS.md:43-44,188-189,301-302; harness must never log tool-result bodies,
   AGENTS.md:437-441). Any noise fix that hides values (vs. suppressing whole
   public-by-design rows *with a counted warning*, the existing sanctioned pattern at
   `stages.rs:387-425`) violates the project's core verifiability rule. Q3's count-cap
   must therefore warn loudly and remain re-crawl-recoverable.
2. **No in-scan headless browser by default; no payload execution.** Render is an
   operator action (≤10 hosts); DOM canary is fragment-only, never query/state feed
   without explicit operator decision (AGENTS.md:1296-1303,1158-1164). Target code is
   never run in-process (CVE-2026-76819 precedent, `STATE-OF-PLAY.md:623`). S7 is
   flagged as a direction reversal for this reason.
3. **No write verbs at unfingerprinted endpoints; no credential chaining.** Verifiers
   are read-only GETs (+ Slack `auth.test` POST exception, AWS SigV4); route
   verification/auth-diff stay GET/HEAD/OPTIONS-fingerprinted (AGENTS.md:1076-1081,1226-1227);
   a found credential is never chained into further hunting or webhook-firing
   (`STATE-OF-PLAY.md:620-622`). “Just verify it / just POST to confirm” suggestions are
   out of scope.
4. **No taint analysis / no local LLM reading every credential by default.** Module
   binding is deliberately one-hop same-host (“Do not turn this into taint analysis”,
   AGENTS.md:1118-1119); LLM classifier tier measured F1 0.9852 but rejected on
   dependency + privacy (every credential would be read by the model,
   `STATE-OF-PLAY.md:645`). Gibberish/ML entropy tiers face the same bar + Q4 first.
5. (Corollary) **Do not re-add broad nuclei families or un-gate config probes for
   coverage**: CVE set stays operator opt-in (6,682 req/target, AGENTS.md:121-123,1148-1150);
   fingerprint-gated probe sets stay gated or per-host cost explodes
   (`STATE-OF-PLAY.md:389-395`).

---

## 9. Sources

**Internal (verified this session — file:line in text above):**
- `AGENTS.md`, `README.md`, `docs/STATE-OF-PLAY.md`, `docs/RUST_PORT.md`,
  `docs/PROJECT-CHANGELOG.md` (excerpts), `docs/JS_SECRET_RESEARCH.md` (via refs)
- Secrets: `crates/jsscan-secrets/src/entropy.rs`, `engine.rs`, `filters.rs`, `verify.rs`;
  `internal/secrets/secrets.go` (+ precision/selfbench tests); `crates/jsscan-policy/src/policy.rs`;
  `internal/policy/policy.go`, `internal/platform/ingest_enrich.go`
- Params/GraphQL: `crates/jsscan-jsparse/src/params.rs`; `internal/crawl/extract_params.go`,
  `ast.go`, `graphql.go`, `graphql_test.go`
- Runner/store: `crates/jsscan-runner/src/pipeline.rs`, `stages.rs`, `live.rs`, `chunk_stage.rs`;
  `crates/jsscan-store/src/store.rs`, `write.rs`; `internal/platform/store.go`
- Core divergences: `crates/jsscan-core/src/model.rs:115-117`; `crates/jsscan-auth/src/lib.rs`;
  `crates/jsscan-crawl/src/{authdiff,sitemap,tls_analyze}.rs`; `crates/jsscan-server/src/export.rs`
- Knowledge: `data/knowledge/jsdetect/unmigrated.json` (inspected directly)
- Git: `git log --oneline -30` (HEAD `14bc048`); status clean except untracked research output

**External (canonical URLs — re-verify live before acting; see header caveat):**
- gitleaks: https://github.com/gitleaks/gitleaks — allowlist/entropy/fingerprint approach
  (via repo research `STATE-OF-PLAY.md:539-541`, `research/03-bundle-credentials.md`)
- trufflehog: https://github.com/trufflesecurity/trufflehog — live verification
  (via `STATE-OF-PLAY.md:595`)
- nuclei: https://github.com/projectdiscovery/nuclei — templates (local budget
  `AGENTS.md:614-623`)
- katana: https://github.com/projectdiscovery/katana — headless crawling
  (via `research/10-route-and-param-extraction.md:66`)
- SecretBench/data: `README.md:389` (gated labelled set); PassFinder/SecretHunter
  lineage via `docs/JS_SECRET_RESEARCH.md` + `STATE-OF-PLAY.md` Tier B
- jsdetect upstream: **not confirmed** — no canonical URL cited in-repo; search required

*Assumptions stated: (1) ably.com numbers taken from task brief (live store, not in repo);
(2) “served path = Rust” per task + `README.md:17-40`; (3) effort S/M/L = scope tiers.
Skipped: live web re-verification (dispatcher failure above) and reading full
`PROJECT-CHANGELOG.md` (4k+ lines; sampled §3.31–§3.109 via AGENTS.md cross-refs).*

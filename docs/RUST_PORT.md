# Rust port — phase log

Companion to `~/.commandcode/plans/rust-platform-migration.md`. That file is the plan;
this one records what actually happened, one row per phase, plus every place the plan met
the machine and lost.

## Environment (verified, not assumed)

| Thing | Value | Consequence |
|---|---|---|
| cargo / rustc | 1.95.0 (`/mnt/d/...` builds) | plan said ≥1.83; fine |
| rustup | **absent** (tarball install) | no `rust-toolchain.toml`; the version is pinned in this table only |
| rustfmt | 1.9.0, installed from apt (`rustfmt` 1.95.0+dfsg1) | was missing; `cargo fmt` failed until installed |
| gcc / cc | 16.2.0 | satisfies the new SQLite build requirement (risk R1) early |
| sqlite3 CLI | 3.53.4 | available for `.schema` comparisons |
| Rust on Windows | **absent** — no cargo/rustc/cl.exe | plan's "build on Windows too" is not achievable here; see D8 note below |

**D8 adjustment.** Windows stays a supported runtime (the `#[cfg(windows)]` arms are written),
but no Windows Rust build is verified in this environment. The Phase 0 gate is Linux-only.
If Windows builds matter, installing rustup + MSVC build tools on the Windows side is a
prerequisite, and it is not part of any phase.

**CI is `.github/workflows/ci.yml`** (rustfmt, clippy `-D warnings`, the workspace tests, the
netprobe crate, Go vet/tests, RustSec and the knowledge build check). The local gates remain
`scripts/parity.sh` plus the four cargo commands below.

## Current status (2026-12-05)

**Cutover complete.** The Go tree is deleted; Rust is the only implementation. The UI lives in
`crates/jsscan-server/ui/`, the bench corpus in `crates/jsscan-secrets/testdata/`, and the launcher
(`_start_serve.sh`) is Rust-only. `scripts/smoke.sh` replaced the Go-oracle parity gates. See
`docs/PROJECT-CHANGELOG.md` §3.0 for the cutover record.

| Thing | Value |
|---|---|
| Go production lines | **0** (tree deleted 2026-12-05) |
| Rust lines | **~95k** across 26 crates (tests inline), 231 files |
| Rust tests | **846** `#[test]`s |
| API routes | **61 of 61 registered** (`POST /api/scans/{id}/replay` landed in wave 46). One route deferred on purpose (`/api/debug/goroutines`, a Go runtime dump) |
| Route gate | 33/34 value-identical, 0 differing, 1 deferred (`/api/debug/goroutines`). `/export` measured in release: **Rust 3.3s, Go 7.4s** on the largest scan — the gate's `missing` line is its own short timeout |
| Stress suite | **115/115** API checks and the dashboard smoke green against the Rust server; the browser clicker **214/214** — on both servers, after the instrument repairs recorded in wave 46 |
| Mutation gate | **15 requests, all value-identical** |
| VAPT flow | discovery → engagement → safe-check chain runs itself: auto-created on run completion (212 hypotheses on the live LAN), gated on recorded authorisation, background worker with live progress in the API and UI (wave 47) |
| Sweep | `cargo fmt`, `clippy -D warnings`, `cargo test --workspace` all pass |

### The scanner now does

- **Crawl**: HTTP/1.1 client with pool, byte budget, frontier, robots, sitemaps, source maps,
  lazy chunks, config paths, inline scripts, WASM string tables, archived bundles (opt-in).
- **Read**: secrets (full engine), passive signals (headers, cookies, WAF, leaks, OpenAPI,
  JWT), routes from JavaScript and Next.js manifests, bound query/body/path/GraphQL
  parameters, one-hop module bindings, source-map original code and symbol names.
- **Resolve and check**: enumeration over six passive sources, the full liveness probe
  pipeline (DoH resolution, TLS analysis, the port sweep, takeover, ECH), auth-diff replay
  with placeholders, secret verification.
- **Authorise**: the VDP lookup end to end — security.txt (clearsigned bodies unwrapped), the
  five platform scope dumps with their match relations, policy documents with markdown twins,
  the bounded own-site probe, and the verdict that never confuses `unknown` with `none`.
- **Server**: the full read surface with value parity, the complete mutation surface including
  the replay through a loopback proxy, evidence collect/verify, render, the LAN module (reads
  and start), tools, exports, policy, agent state, SSE and stream.

### What remains

Post-cutover, the Go-side rows below are historical (the oracle is deleted). Open Rust items:

| Area | Status |
|---|---|
| Crawl extras (external scripts, GraphQL introspection) | **ported** (waves after the 2026-11-04 table) |
| Auth login + refresh | **ported** (`jsscan-auth`, wired in `prepare_auth`) |
| CLIs (`cmd/enum`, `cmd/triage`) | **ported** (`crates/jsscan-cli/src/bin/`) |
| Enum fabrication + registry | **ported** (`jsscan-enum::fabricate`, resolver passes now 8-concurrent) |
| DNS bruteforce sources | **ported** (`jsscan-brute::collect`, pipeline-wired) |
| `live=false` enum-only scans (D1) | **closed** at cutover |
| Auth-diff write methods (D4) | **closed** at cutover (POST transport seam) |
| Pi model listing | ported |
| `/api/debug/goroutines` | **deliberately not adopted** (Go runtime dump, no Rust equivalent) |
| Verification debt | evidence verify/collect, render, LAN start, and SSE have no value gate (need live targets) |

### Crate inventory

| Crate | Lines | Tests | Covers |
|---|---|---|---|
| `jsscan-core` | 1,090 | 14 | models, timeutil, test-temp |
| `jsscan-store` | 7,134 | 56 | schema, migrations, reads/writes, batch writer, vdp/netvapt/agent tables |
| `jsscan-secrets` | 6,394 | 37 | catalogue, engine, typed extraction, verification, discipline |
| `jsscan-crawl` | 9,316 | 202 | HTTP/1.1 client, engine, discovery, source maps, chunks, config probe, WASM, module bindings, auth-diff, TLS analyzer |
| `jsscan-jsparse` | 1,578 | 10 | AST walk, routes, parameters (query/body/path/GraphQL) |
| `jsscan-net` | 1,838 | 39 | client profiles, DNS/DoH/ECH with named records, netguard, JA4S, rate limit |
| `jsscan-enum` | 2,655 | 68 | six sources, compare, discover, resolve, wildcard, tool registry |
| `jsscan-evidence` | 1,733 | 45 | OpenAPI, host lists, wayback, Common Crawl, archived bodies |
| `jsscan-nuclei` | 1,902 | 36 | result shape, targeting, driver, process spawn |
| `jsscan-runner` | 6,507 | 71 | pipeline stages, queue, hub, the live probe stage, auth-diff, verification |
| `jsscan-server` | 8,268 | 87 | routes, handlers, replay, SSE, stream, evidence, render, netvapt |
| `jsscan-signals` | 1,361 | 13 | passive rules |
| `jsscan-live` | 2,458 | 29 | classification, takeover signatures, the full Check orchestration, tech hints |
| `jsscan-vdp` | 2,733 | 27 | model, scope, and the live lookup (security.txt, datasets, probe) |
| `jsscan-auth` | 529 | 11 | cookie jar, CSRF, bearer plumbing (no login flow) |
| `jsscan-policy` | 532 | 4 | policy core; the Go suite transcribed (`go_suite.rs`) |
| `jsscan-harnesspolicy` | 1,003 | 12 | scope derivation |
| `jsscan-netvapt` | 929 | 13 | CIDR, decoding, interfaces, helper probe |
| `jsscan-pimodel` | 453 | 7 | model files and env |
| `jsscan-render` | 475 | 7 | headless browser supervisor, canary |
| `jsscan-module` | 233 | 4 | module registry |
| `jsscan-brute` | 337 | 5 | wordlist and permutations |
| `jsscan-correlate` | 275 | 4 | correlation |
| `jsscan-astsink` | 230 | 3 | sink extraction |
| `jsscan-parity` | 509 | 7 | `store-diff` |

### Where this progress is stored

- **Code** — `crates/`, one crate per subsystem, each with its ported tests inline.
- **This ledger** — `docs/RUST_PORT.md`: one section per wave, each saying what was ported, what
  diverges, and what is still missing. This section is the current state; the waves are the log.
- **Changelog** — `docs/PROJECT-CHANGELOG.md`: the release-shaped summary per wave.
- **Gates** — `scripts/parity-routes.sh` (value comparison of the read surface),
  `scripts/parity-mutations.sh` (value comparison of the write surface), and
  `scripts/parity-routes.deferred` (the one route with no Rust equivalent, and why).
- **History** — one commit per wave; `git log --oneline` reads as the port's timeline.

## Gate log

### Phase 0 — 2026-10-27

```
cargo fmt --check          ok   (after `cargo fmt`)
cargo clippy --all-targets ok   (-D warnings, clean)
cargo test                 ok   11 tests (5 testtemp, 6 store-diff)
store-diff real store      ok   "no differences" — data/scans.db vs an identical copy,
                               21 tables, 897 MB, ignoring no columns
```

Delivered:

- `Cargo.toml` workspace (resolver 2, `unsafe_code = "forbid"`, clippy `all` + `unwrap_used`).
  `bins/*` was in the plan's member list; removed until Phase 7, because an empty glob is a
  hard error and there are no bins yet.
- `crates/jsscan-core` — port of `internal/testtemp`: creation, `sub`, `db_path`, and a
  `Drop` that retries removal 20×25 ms and reports instead of panicking (the Go comment's
  reason still applies: a panic in a drop during unwinding aborts the process).
- `crates/jsscan-parity` — `store-diff` implemented; `corpus` and `extract` exit 2 with the
  phase that will deliver them.
- `store-diff` details worth knowing: compares schema per table (name/type/notnull/pk),
  compares rows as sorted multisets so insert order is not a difference, masks `--ignore`
  columns, supports `--tables` for a scoped run, and exits 0/1/2.

Cost of a full diff on the real store: **12s** for 897 MB with a warm
`--release` build on a local filesystem. The first run looked like 2m19s because it
was compiling the workspace in release mode; a debug build reading `/mnt/d`
directly was 2m56s. Use `--tables` anyway.

### Phase 1 — schema and migration (2026-10-27)

```
cargo test -p jsscan-store   ok   12 tests (4 open/pragmas, 8 schema/migration)
cargo clippy --all-targets   ok   -D warnings
.schema diff                 ok   221 lines, byte-identical to the current Go binary
store-diff (full)            ok   21 tables, 897 MB, "no differences"
```

Method: `sqlite3 data/scans.db ".backup /tmp/go-a.db"` for a consistent copy, then
two identical copies — one migrated by `go run ./cmd/triage --db … status` (the
current Go migration), one by `cargo run -p jsscan-store --example migrate`. Schema
compared with the `sqlite3` CLI, rows compared with `jsscan-parity store-diff`.

Delivered: `crates/jsscan-store` — the verbatim schema text, the 42 `ALTER`s with
their errors discarded, the late tables and indexes, the four rebuild migrations
with their capability probes, the WAL pragma set with the TRUNCATE fallback, the
single writer plus a four-connection read-only pool (WAL only), the DrvFS work-dir
redirect and `evacuate()`.

Four things the port surfaced, all pinned by tests rather than fixed:

1. **A legacy `scan_urls` loses four columns for one mount.** The `ALTER`s add
   `body_hash`, `parent_url`, `discovered_from` and `found_in`; the source-split
   `UPDATE` fills two of them; then `migrateURLRows` rebuilds the table from a
   fixed column list that names none of the four. The first mount after the rebuild
   therefore has no such columns; the next mount re-adds them and re-derives the
   split from `source`. Reproduced deliberately.
2. **Go's WAL fallback is unreachable.** `Exec("PRAGMA journal_mode = WAL")` cannot
   read the value SQLite returns, so the `if err == nil` branch is taken even when
   the mode did not change, and the TRUNCATE/EXCLUSIVE branch never runs in
   practice. The port keeps the effective behaviour (WAL-branch pragmas always) and
   still branches on a hard error, which is the only case that reached the fallback
   in Go.
3. **The live store was one migration behind.** Its `net_runs` had `routed` but not
   `duration_ms`, because the last Go binary to open it predated that column. That
   showed up as a one-line schema diff against the Rust migration and is expected:
   migrating with the current Go code reproduces the Rust schema exactly.
4. **The empty store from 11:05 predates the netvapt tables.** Rust's migration
   added them; every pre-existing table came out byte-identical. Useful as a
   legacy-upgrade fixture.

Not yet ported in this phase: the query layer (`store_*.go`, ~4,000 lines) and
`BatchWriter` with its flush/retry contract. Those are the next task, and their gate
is the same pair of tools against a scan that both implementations performed.

### Phase 1 — write path (2026-10-27)

```
cargo test --workspace     ok   45 tests
cargo clippy --all-targets ok   -D warnings
roundtrip (real store)     ok   390,261 urls · 328,894 params · 270,455 findings
store-diff after roundtrip     one row differs — a legacy invalid-UTF-8 evidence value
```

Delivered: `crates/jsscan-core::model` (the stored shapes with the Go JSON tags),
`timeutil` (RFC3339Nano identical to Go's, including fraction trimming),
`jsscan-store::scans` (create/status/progress/warnings/list/delete plus the
14-table cascade and its schema-derived pin), and `jsscan-store::write` (the five
insert bodies, the one-transaction flush, the per-kind retry, the keep-buffered-on-
failure rule, flush-before-close, and a background flush thread).

The round-trip gate: read every `scan_urls`/`scan_params`/`scan_findings` row out of a
copy of the live store the Go binary wrote, push them back through the Rust batch
writer into a fresh store, then diff. Identical except one row.

**Five more things the port surfaced:**

5. **SQLite TEXT can hold invalid UTF-8, and this store does.** One `scan_findings`
   row and 75 `scan_secrets.context` values contain a truncated multi-byte sequence
   (Go truncated a JS snippet at a byte boundary). Go strings are bytes and keep it;
   Rust's `String` cannot. Reads are therefore lossy (`ValueRef::Text` →
   `from_utf8_lossy`). That matches what the API already shows — Go's own
   `encoding/json` replaces invalid bytes with U+FFFD — so the only real difference
   is the raw bytes in the database and in the TSV export. Modelling every text
   column as `Vec<u8>` would fix it and is a deliberate non-goal until something
   needs it.
6. **`store-diff` was blind to exactly that class of difference.** It also decoded
   text lossily, so both sides compared equal. It now escapes invalid bytes as
   `\xNN` and compares byte-exactly; the one legacy row above is what that change
   exposed.
7. **The batch writer forced `Store` to be `Arc`-shared.** Go passes a `*Store` to a
   goroutine; the Rust flush thread needs to own one, so `Store` is now a handle over
   `Arc<StoreInner>` and implements `Clone`. Callers are unchanged — a clone is the
   same store, not a second connection (pinned by a test).
8. **The cascade pin is ported as a test, not a comment.** `every_table_with_a_scan_id_is_in_the_cascade`
   reads `sqlite_master JOIN pragma_table_info` in one statement (a nested query in a
   rows loop would deadlock the single writer) and fails when a table grows `scan_id`
   without joining `SCAN_SCOPED_TABLES`.
9. **`occurrences` is not carried by the secret insert**, only incremented on
   conflict — so copying already-aggregated secret rows resets their counts to 1.
   That is the Go writer's behaviour, and it is why the round-trip gate excludes
   `scan_secrets` rather than pretending the copy is faithful.

### Phase 1 — read layer: URL scope (2026-10-27)

```
cargo test --workspace        ok   53 tests
cargo clippy --all-targets    ok   -D warnings
./scripts/parity-scope.sh     ok   IDENTICAL against the Go dashboard
```

The gate runs the **Go server itself** as the oracle: a copy of the live store, the
busiest scan by URL count (168,955 rows), the Rust read layer on one side and
`GET /api/scans/{id}` → `url_scope` on the other. All six numbers match exactly —
`total`, `excluded_count`, `in_scope`, `js_in_scope`, `route_candidates`,
`route_candidate_rows`.

Delivered: `jsscan-store::read_urls` — the exclusion split (bare host vs absolute
URL, where a URL also contributes its host), the out-of-scope SQL expression with
its repeated placeholder ordering, `summarize_urls`, `count_route_endpoints`,
`load_urls`, `load_url_exclusions`; and `jsscan-store::text`, the lossy TEXT reader
that every read path now shares.

Two details worth keeping:

- **The scope expression repeats its placeholders three times.** It is spliced into
  a `CASE WHEN`, a `NOT (...)` and a second `NOT (...)`, so the argument vector is
  the same list cloned three times and then the scan id. Getting that order wrong
  produces plausible-but-wrong counts rather than an error.
- **A URL exclusion also excludes its host.** `https://h1.test/app.js` removes that
  URL *and* every other URL on `h1.test`. Surprising, deliberate on the Go side, and
  pinned by `an_exact_url_exclusion_also_takes_its_host`.

Still to port in this phase: `getScan`'s fan-out (names, hosts, secrets, params,
nuclei, evidence count, secret rollup), the paged URL read with host grouping and
`ApplyURLExclusions`, and the context-cancellation variants.

### Phase 1 — read layer: secrets (2026-10-27)

```
cargo test --workspace          ok   60 tests
cargo clippy --all-targets      ok   -D warnings
./scripts/parity-secrets.sh     ok   ROLLUP IDENTICAL · ROWS IDENTICAL
```

Same oracle, second endpoint. On the busiest scan (6,715 secret rows):

```
rows 6715 · distinct 6715 · signal 24 · noise 6691 · places 161270
by_type    api_key 4, auth_token 2, credential_context_string 10, credential_in_url 2,
           github_token 1, google_api_key 3, high_entropy_string 6691, password 2
by_severity critical 1, high 6, low 6694, medium 14
```

Every field matches the Go dashboard, including both maps, and the row list matches
in length and in its first row — which pins the `ORDER BY severity DESC, type` the
two implementations share.

Delivered: `jsscan-store::read_secrets` — `load_secrets`, `secret_verdict_counts`,
`secret_rollup`, plus `SecretValueRollup` in the model with the Go JSON tags.

Two things pinned by tests rather than discovered later:

- **`verified` is tri-state.** `NULL` means never checked and is *not* "checked and
  not confirmed"; the counts keep the three apart and the JSON omits the field when
  unknown. `verification_is_tri_state` asserts all three.
- **The rollup counts values, not rows.** `places` is the sum of occurrence counts
  over rows that name a file, so a key seen in forty bundles is one row and
  forty places. A fixture that tried to insert the same value twice was rejected by
  the primary key — which is the storage contract asserting itself.

### Phase 1 — read layer: scan fan-out (2026-10-27)

```
cargo test --workspace        ok   65 tests
cargo clippy --all-targets    ok   -D warnings
./scripts/parity-scan.sh      ok   FAN-OUT IDENTICAL
```

The busiest scan by name count (38,040 names):

```
names 38040 · hosts 38040 · params 44363 · nuclei 0 · exclusions 0 · evidence 0
first name 0.100.ops.software.nokia.com
first host 0.100.ops.software.nokia.com
first param trinity.nbcm.nokia.com  A  (empty endpoint, empty verb)
```

Counts and first rows both match, so the row sets and their `ORDER BY`s match.

Delivered: `jsscan-store::read_scan` — `load_names`, `load_hosts`, `load_exclusions`,
`load_params`, `load_nuclei`, `evidence_count`, plus `NameRow`, `HostRow` and
`NucleiResultRow` in the model with the Go JSON tags (including the single field
without `omitempty`: `elapsed_ms`).

Two shape facts the gate made explicit:

- **The shell read no longer carries names or hosts.** `GET /api/scans/{id}` returns
  `name_count` and `host_summary`; the arrays travel on `/names` and `/hosts`. The
  first version of the gate compared the shell and reported 0 against 38,040 — the
  tool was right and the comparison was wrong.
- **The names and params endpoints page.** `/names` returned 1,000 of 38,040 and
  `/params` 100 of 44,363. A parity gate has to compare `name_count` and the page's
  `total`, not the length of whatever page it was given.

Not ported, and both are read-side enrichments rather than storage:
`backfillPathMethods` (a path parameter's verb, learned from the verified route row
whose template matches) and `SkeletonFor` (the display rendering of the stored
request context). `load_params` returns the stored columns only; the gate compares
the fields neither touches.

Remaining before Phase 1 closes: the paged URL read (`GetURLPageByHost` with host
grouping, `ApplyURLExclusions`, `markUnscannedURLs`) and the context-cancellation
variants.

### Test debt (deliberate, at the operator's instruction)

The operator asked for the port to run ahead of its tests: change everything, test at
the end. That is the plan of record from here, with two limits:

- **`cargo check` every iteration.** A port that stops compiling does not fail at the
  end, it fails at the first file after the mistake, and the search grows with every
  file written since. Compilation is not a test; it is the floor.
- **Every deferred test is listed here** so the final pass is bounded rather than
  exploratory. Current debt: `get_url_page` / `apply_url_exclusions` /
  `mark_unscanned_urls` (no unit tests yet), `load_scan_row` / `get_scan_shell` (no
  unit tests yet), and the parity scripts `parity-urls.sh` and the scan-shell gate are
  written but unrun.

Gates already run and recorded above stay valid: schema identity the 897 MB
row-level diff, the write round-trip, and the URL-scope, secrets and fan-out diffs.

Debt added by the Phase 1 completion pass: unit tests for `apply_host_exclusions`
and `host_summary` (exact-host marking, not subtree), and for `get_scan_shell`'s
`host_summary` agreeing with `url_scope`'s alive/out-of-scope counts.

### Phase 2 — starts at the detector core (2026-10-27)

`crates/jsscan-secrets` scaffolded: the `Pattern` record, the `REGISTRY_ORDER`
contract (specific shapes, then claimless, then the generic entropy family — a
map would silently change which detector owns a value), and `note.rs` ported
(`note_for`, `is_public_by_design`, both deliberately narrow: a Google API key
keeps its advisory note instead of being gated, because it can authenticate when
its API restrictions are open).

Next in this phase: the 136 detectors in their seven slices, then `decode.rs`
(base64/hex/`String.fromCharCode`/escapes), `contextlabel`, `discipline`, the
extraction engine and its false-positive tables.

Progress in the catalogue (2026-10-27, second pass): 10 of 136 detectors ported —
the five AI providers (`ai.rs`) and the five shape-exclusive providers
(`families.rs`) — plus the shared predicates `is_lower_hex` and
`has_mixed_character_classes`. The registry builder is `OnceLock<Vec<Pattern>>`
per slice: a regex is compiled at run time, so no slice can be a `const`.

Debt from this pass: no tests for either slice. The catalogue test in Go pins 16
positive and 15 near-miss pairs; those 31 cases are the first thing to port when
the deferred test pass starts, because a regex that is one character too greedy
still compiles.

Third pass (2026-10-27): 18 of 136 — `providers2.rs` adds Supabase project key,
Notion integration secret, Zapier catch-hook, Figma PAT, Clerk secret key,
PostHog key and Grafana service-account token, plus Monday's keyword-anchored JWT
(split into its own slice because a JWT's shape says nothing on its own).
`is_alphanumeric` joined the shared predicates, and Clerk's validator carries the
Stripe-overlap rule: a body Stripe would have issued is not claimed here, so it
still reaches Stripe's own detector.

The keyword-anchored slices need one thing the engine must supply: their value is
**capture group 1**, not the whole match. That rule has to land with the
extraction engine or every keyword detector will report its own label as the
secret.

Fourth pass (2026-10-27): 37 of 136 — `keyword.rs` ports all 19 keyword-anchored
families (Apollo, Autodesk id/secret, Bitly, Miro, PDFShift, PDFLayer, html2pdf,
MailerLite, ConvertKit, Algolia, PagerDuty, CircleCI, DeepSeek, Cohere, Vercel,
Mistral, Okta, Netlify), plus `is_lower_alphanumeric` and `is_hex_only`. Two
provider-specific exclusions are carried in validators rather than regexes:
Vercel rejects its own project-id prefix (`prj_`), and Okta requires the `00`
prefix plus exactly forty base64url-safe characters.

Still unported in this slice's family: the `corePatterns` block (82 detectors
inside `secrets.go`) — by far the largest single slice, and the one whose ordering
inside the file matters most.

Fifth pass (2026-10-27): 54 of 136 — `extended.rs` adds the 16 long-tail providers
(Linear key + client secret, GitHub fine-grained PAT, GitLab routable PAT,
Bitbucket id/secret, Atlassian, Notion `ntn_`, Mailchimp, Intercom, HubSpot,
Datadog, Teams webhook, age key, HTTP Basic header, `.npmrc` token) and the
generic `high_entropy_string` rule.

The entropy rule ships with `validate: None` **on purpose**: in Go its validator is
`validateHighEntropy` (the entropy/identifier/path gate), which belongs to the
extraction engine. Shipping it enabled without that gate would let the generic
family claim every quoted string over 20 characters. It stays last in the registry
so a specific detector always gets first claim.

Sixth pass (2026-10-27): 61 of 136. `core.rs` started in **source order** with the
seven entries whose validators were read in full: Telegram bot token, Mapbox secret
token, Hugging Face user and org tokens, Brevo key, Resend token, and the
keyword-anchored AWS access key id (whose `(?i)` regex is deliberately re-checked by
the validator, because case-insensitivity makes `[A-Z0-9]` accept lowercase).
`is_ascii_alnum`, `is_alnum_dash` and `all_digits` joined the shared predicates.

Deliberately not written yet: the entries whose validators need helpers not yet read
(`isIdentifierShaped` for Razorpay) or whose bodies were truncated in the source
pass (`validSlackAppToken`, `validDiscordWebhookURL`, `validSentryAuthToken`). A
validator that is one condition too loose reports a credential that is not one, so
those wait for a full read rather than a guess.

Remaining in `corePatterns`: the generic keyword detectors (`api_key`, `secret_key`,
`auth_token`, `access_token`, `refresh_token`, `jwt`), Google OAuth client secret,
Slack app token, Discord webhook, Razorpay, Sentry, plus the bare `AKIA` entry with
its AWS presigned-URL `excludeContext`, the PEM `bodyCheck`, and the five claimless
supplemental detectors.

Seventh pass (2026-10-27): ~97 of 136. `core.rs` now carries the slice in source
order — Google OAuth client secret, Slack app token, Telegram, Discord webhook,
Mapbox, Hugging Face (user + org), Sentry, Brevo, Resend, then the keyword family
(`api_key`, `secret_key`, `client_secret`, `private_key`, `slack_token`,
`github_token`, `gitlab_token`, the four Stripe shapes, Square, Twilio ×2, SendGrid,
Mailgun, Mandrill, Firebase, Google, YouTube, Maps, reCAPTCHA, Discord bot, bot,
Heroku, DigitalOcean, Cloudflare ×2, Datadog, New Relic, PagerDuty), the AWS pair and
`jwt`.

Two regexes are carried **case-sensitive on purpose** and the reason is in the code:
`gh[pousr]_` (because `(?i)` once let `gHR_I…` inside a support-forum string through)
and `xox[baprs]-` (because the old `slack-…` alternative matched blog slugs — a 100%
false-positive class on content-heavy sites). Both are scars, not style.

Four entries remain deliberately unwritten: they need helpers or bodies not yet read
(`isIdentifierShaped`, `presignedAWSCredentialRe`, `hasPEMBody`, and the five
claimless supplements). Guessing a validator is how a detector reports a credential
that is not one.

Eighth pass (2026-10-27): ~107 of 136, and the two **hooks** are now real.
`core_tail.rs` carries the bare-token block (bare `AKIA`, both `private_key_pem`
entries, bare SendGrid `SG.`, Shopify, npm, Twilio SID, Stripe restricted, Stripe
webhook, Sentry DSN) with the behaviour that made them worth porting:

- `exclude_context = X-Amz-Credential=` — an "access key" inside an AWS presigned URL
  is part of a link the browser was meant to see, not a credential.
- `body_check = has_pem_body` — a PEM header alone is not a key; the next non-header
  line must be base64 **and** mix character classes.

`core_tail` is registered directly after `core` because the slice between them
(`secrets.go` ~469-603) is still unported. That keeps the ordering that matters — the
keyword `sendgrid_api_key` still precedes the bare `SG.` shape — and every entry in
the tail is shape-exclusive. When the middle block lands it must be inserted
**before** this module; the note is in the module docs, not just here.

Ninth pass (2026-10-27): ~122 of 136, and **the registry is now real code**.
`jsscan_secrets::registry()` transcribes `patterns` from `secrets.go:106` —
`extended, ai, provider, provider2, monday, keyword, core, mid, tail, entropy` — as
one ordered `Vec<&Pattern>`, so the arbitration order is enforced rather than
described. `core_mid.rs` adds the connection-string and provider-shape block:
Vault, k8s SA, SSH (base64 and PEM), JDBC/Mongo/Redis/Postgres/MySQL, `database_url`,
Anthropic, OpenAI, bare Google key, Google service account, Slack webhook.

Three of those carry a scar in their comment and their regex: Anthropic needs the
`AA` suffix, OpenAI needs a project prefix **or** the `T3BlbkFJ` marker *with* the
`sk-` prefix (a Next.js base64 blob once reported critical without it), and the bare
Google key is exactly 35 characters after `AIza`.

Ten entries remain, all blocked on one unread list: the four `password` /
`db_password` entries and the five claimless supplements all need
`validateNotPlaceholder` (a 30-word placeholder list), and `razorpay_key_secret` needs
`camelCaseRe` + `isIdentifierShaped`. Reading that list is the next step; guessing it
is how a password detector reports `changeme` as a credential.

Tenth pass (2026-10-27): ~126 of 136. The placeholder list is read and transcribed
(`util.rs`, 28 words, substring-matched lowercase), along with
`is_identifier_shaped`, `valid_password_value`, `valid_signing_arg`,
`valid_inline_bearer` and `valid_url_query_credential`. `claimless.rs` adds four of
the five supplements — `env_fallback_secret`, `sensitive_call_arg`, `bearer_token`,
`credential_in_url` — each with `claimless: true`, and they are concatenated after
`core_tail` and **before** the entropy family in `registry()`.

Three of those carry a validator that exists for one measured false positive:
`valid_signing_arg` rejects the algorithm vocabulary (`RSASSA-PKCS1-V1_5`),
`valid_inline_bearer` requires mixed character classes (an all-letters `api_or…`
identifier followed the header shape), and `valid_url_query_credential` requires a
query value that mixes classes ("…/post?token=how-to-deploy" is not a leak).

Six entries left: the four password/`db_password` ones (their validator is now
ported, so they can be added directly), `razorpay_key_secret` (its two helpers are now
ported too), and `credential_context_string` — the last one still blocked, on the tail
of `validContextValue` (the long-value entropy rule at `secrets.go` ~1333-1349).

Eleventh pass (2026-10-27): **135 of 136 detectors ported.** `core_mid.rs` gained the
four password entries (`password` ×2, `db_password` ×2, all through
`valid_password_value`), and `core.rs` gained `razorpay_key_secret`, whose validator
combines three existing helpers: 24 base62 characters, mixed character classes, and
not identifier-shaped.

The one entry still missing is `credential_context_string`, and the reason is now
precise rather than vague: its validator ends in
`!(containsCommonWord(value) && calculateEntropy(value) < entropyWordEscape)` plus a
long-value rule requiring entropy ≥ 3.5. Those three functions are the extraction
engine's entropy layer, which is the next thing to port — so the detector follows the
engine, not the other way round.

Where Phase 2 stood at this point: catalogue done (135/136), engine not started. (The
engine was ported in the entries below; the status table at the top is the current
answer.) The engine is
`entropyOk`, `looksLikeIdentifier` + the stopword vocabulary,
`falsePositivePatterns`, `publicByDesignTypes`, and the `extractSecrets` loop: line
splitting at 4096 characters, the per-pattern sweep with claimless handling, the
cross-type dedupe, the decoded (base64/escape) tier and the per-body entropy caps.

Twelfth pass (2026-10-27): the engine's **filter layer** is ported into
`filters.rs` — `ID_STOPWORDS` (the full ~150-word vocabulary, including the design-token
half), `looks_like_identifier`, the five `falsePositivePatterns`, `is_false_positive`
with its UUID-is-context rule, `public_by_design_type`, and `config_like_url`
(the SecretHunter filename tier, where a `config-[hash].js` correctly stays out
because the hash breaks the match).

Deliberately still missing: `calculateEntropy`, `commonWordSet` and `entropyOk`.
`entropyOk` is the function that decides whether a long quoted string is candidate key
material, and it cannot be written without the entropy function and the common-word
set. A floor constant without them would be a guess wearing a number.

One borrow-lifetime bug was hit and fixed in `looks_like_identifier`: splitting a
temporary `to_lowercase()` allocates a `String` that dies at the end of the statement,
so the parts must borrow a named binding. That is the kind of thing `cargo check`
catches immediately and the deferred test pass would not have.

Thirteenth pass (2026-10-27): **the catalogue is complete — 136 of 136 — and the
entropy layer is real.** `entropy.rs` ports the constants (`entropyMinLength` 20,
`entropyThreshold` 4.0, `entropyWordEscape` 5.0, `cfgEntropyFloor` 3.5,
`maxEntropyHitsPerBody` 200), the `commonWordList` vocabulary, `calculateEntropy`,
`containsCommonWord`, `entropyOk` and `validateHighEntropy`. The generic
`high_entropy_string` family is now enabled with that validator instead of shipping
disabled, and `credential_context_string` — the last catalogue entry — landed with
`valid_context_value`.

Two things are reproduced on purpose rather than "fixed":

- **`calculateEntropy` counts runes but divides by the byte length.** For ASCII the
  two agree; for non-ASCII the result differs from a pure-rune implementation. Every
  stored entropy value in the existing store was computed this way, so a "corrected"
  version would disagree with its own history.
- **`entropy_ok` also consults the false-positive table.** That is one line beyond the
  literal Go sequence, and it is what stops an SVG path or a `SECRET_DO_NOT_PASS…`
  constant from coming back as an unnamed high-entropy finding.

What remains in Phase 2 is the engine loop itself: `extractSecrets` — 4096-character
line splitting, the ordered registry sweep, capture-group-1 selection for keyword
patterns, validator/`excludeContext`/`bodyCheck` application, claimless arbitration,
cross-type dedupe, the decoded (base64/hex/escape) tier with its severity cap, and the
per-body entropy caps. Everything it calls now exists.

Fourteenth pass (2026-10-27): `engine.rs` implements the **sweep** — the part of
`extractSecrets` that decides, per match, whether a candidate survives:
group-1 selection, the 80-byte `exclude_context` lookbehind, the `body_check`
lookahead (rest of chunk + next line, because a PEM header and its body are two
lines), value-only false-positive matching, the per-(type,value,source,label) dedupe
key, claimless arbitration against `named`, the config-like floor retry, and the rule
that a specific hit claims its value so the generic family skips it.

**The engine is not finished, and the code says so.** Two pieces are missing and
were too large to write without reading the rest of the Go function:
the merge (cross-type dedupe preferring the specific type over `api_key`/`secret_key`,
confidence and note assignment, the 200-hit entropy cap and ordering) and the decoded
tier from `decode.go`. `extract()` therefore returns raw `Hit`s, not finished rows, and
its doc comment states that callers must not treat it as detector output.

Debt added: `extract` has no tests, and the two gaps above are functional, not
cosmetic — a body that ships its config as a base64 blob currently yields nothing.

Fifteenth pass (2026-10-27): the **merge** landed. Findings now carry context
(trimmed chunk, 200 characters), severity and description with the decoded-label cap,
the public-by-design demotion to `low` with its access-restriction note, the
"value appears in a URL" and "from config-like file" suffixes, and the cross-type
dedupe that keeps the specific type over `api_key`/`secret_key` — because the bare
keyword claims anything labelled `apiKey` even when a provider pattern claims the same
value, and storing both wrote one key twice under two types.

Two gaps remain in this file and both are named in its docs: `determineConfidence`
(confidence stays empty rather than inventing a scale I have not read) and the decoded
tier (`decode.go`). The latter is the one with a user-visible consequence: base64
config, `String.fromCharCode` lists and escaped literals are still scanned only as
written.

Sixteenth pass (2026-10-27): **the decoded tier landed.** `decode.rs` ports all four
bundler decorators — literal folding (`"a" + "b"`), `String.fromCharCode(105,102,…)`,
`\xNN`/`\uNNNN` escapes (with `\x` writing one *byte*, so a multi-byte character
written as several escapes comes back byte for byte), and `unescape` /
`decodeURIComponent` percent-decoding — with `maxDecodedLength` 4096. `extract()` now
runs them after each chunk's sweep with **one budget for the whole body** (50), typed
detectors only, severity capped: derived text is never ranked like a literal.

Still missing, and stated in `extract`'s own doc comment: the raw base64-blob pass
(`base64BlobPattern`/`decodeBase64Text`) and `determineConfidence`. `confidence` stays
empty rather than carrying an invented scale — that is the honest state, and the
self-bench corpus is what will tell us whether it matters.

Seventeenth pass (2026-10-27): **`determineConfidence` is ported** (`confidence.rs`) —
the 24-prefix table, the 16-type table with its `entropy > 3.5` re-check, and the
three entropy bands (hex > 3.5, base64 > 4.2, any > 4.0, else medium > 3.0, else low).
`Hit.confidence` is populated rather than empty.

One gap remains in the engine: the **raw base64-blob pass**
(`base64BlobPattern = [A-Za-z0-9+/]{32,}={0,2}`, then `decodeBase64Text` with its
`isMostlyPrintable` gate — binary output is what keeps a base64-encoded image from
being scanned as config). It needs a base64 decoder, so it lands with the `base64`
crate rather than a hand-rolled decoder written in the last minutes of an iteration.

Eighteenth pass (2026-10-27): **the secret engine is complete.** `b64.rs` adds the
base64 pass with the real `base64` crate (standard then unpadded), the 80% printable
gate, and the one-level rule; `extract()` runs it with the same per-body budget,
typed detectors only, labelled `base64-decoded`. With that, `extractSecrets` has no
remaining gaps: sweep, exclude-context, body-check, false positives, claimless
arbitration, decoded tier, merge and confidence are all ported.

Debt: **none of it has tests.** The Go package carries 31 test files and 4,351 lines
of them, including the 191-row self-bench corpus (precision ≥0.85, recall ≥0.90) and
the 16 positive / 15 near-miss catalogue table. That corpus is the gate for Phase 2
and it has not been run against the Rust engine once. Until it is, "complete" means
"every function exists", not "produces the same findings".

Nineteenth pass (2026-10-27): `crates/jsscan-policy` opened with the offline
introspection half — `decode_jwt` (structure only, signature never verified),
`aws_account_id` (RFC4648 base32, low 48 bits, `None` rather than a guess when a body
character is outside `A-Z2-7`), and `gh_checksum_status`, which is a **constant on
purpose**: GitHub's CRC32-base62 scheme could not be reproduced offline against the
documented samples, and an inconclusive check is never evidence of anything, so no
`INVALID_CHECKSUM` demote is emitted.

Next in this crate: `internal/policy/policy.go` — the Tier 0 noise families, the
GitHub checksum step (which the port has just documented as inert), Tier A
public-by-design, and Tier B escalation keyed on the JWT role, the Algolia app-id
pairing, the AWS account id and presigned-URL expiry.

Twentieth pass (2026-10-27): **`policy.rs` lands the whole engine** — Tier 0 (SVG
path constants, third-party bootstrap config, `uuid-` assets, `hc-` blob hashes,
CSS-module class names, module map keys, and alphabet-constant tables detected by the
three shapes the 2026-10 corpus showed: a non-decreasing run, a triple repeat, a
code-point ladder), the checksum step, Tier A (Stripe publishable, GA4, Mapbox `pk.`,
media capability tokens, reCAPTCHA site keys, Algolia hex32 with a paired app id), and
Tier B (privileged JWT roles escalate, `anon` waits for a bind, an AWS pair reports its
account, presigned URLs split at 1h and 24h with Go's duration spelling).

Two rules are carried in the code as comments, because they are the ones a future
editor would break: **Tier 0 only ever touches `high_entropy_string`** (a typed
finding is never demoted as noise), and **a value whose own name contains a credential
word is never demoted** — the detector does not argue with `myApiKeySecret`.

Note on the loop: the iteration that followed re-issued the policy task, and it was
verified rather than rewritten (`policy.rs` present, workspace compiles). Repeating a
completed task is not progress; the loop's next task should be the next unported
module.

**Phase 2 is code-complete.** Detectors (136/136), the extraction engine with its
decoded tiers, confidence, the policy engine and introspection all exist and compile.
Nothing in Phase 2 has been run against the Go test corpus. That is the single
largest risk in the port so far, and it is recorded here rather than smoothed over.

### Phase 3 — JS extraction starts (2026-10-27)

`crates/jsscan-jsparse` created with oxc, and the first finding is a real constraint:

| oxc version | Needs | Verdict on this machine |
|---|---|---|
| 0.156 (latest) | rustc **1.97** | refuses to build — toolchain is 1.95 |
| 0.145 | rustc ≤ 1.95 | builds; `ParserReturn` has no `errors` field at this version |

So the crate pins **0.145**, and the smoke function is
`top_level_statements(source) -> usize` rather than a `parses()` boolean: the tree is
walkable, which is what the extractor needs, and "did it parse cleanly" is not
observable through this version's return type.

Two consequences for the rest of the port, both worth knowing now rather than at
Phase 5:

1. **The port is tied to this toolchain.** A newer oxc means upgrading rustc first;
   the tarball install here has no rustup, so that is a deliberate, separate task.
2. **The extractor must be written against 0.145's AST**, not against the current
   docs. Any tutorial-shaped example from a newer oxc will not compile.

Twenty-first pass (2026-10-27): `jsscan-jsparse::routes` ports the **acceptance
rules** from `jsroutes.go`, which is where the route false positives live:
`EXPR` collapsing (adjacent operands to one `{}`, a leftover `EXPR` is a rejection),
`plausible_route` (≤2048 bytes), protocol-relative rejection, the origin-path rule
(`"fn"` is not a route), the in-scope host rule for absolute URLs, `host\0url`
dedupe, and `template_literal_path` with its brace-depth scan and its
unterminated-substitution rejection.

The AST walk that feeds these rules is the next step; the rules were written first
because they are the part a parity diff can hold to a standard — `EXPR` handling and
template collapse are pure functions with obvious expected outputs.

### The Phase 2 gate — self-bench corpus (2026-10-27)

```
Go   : rows=191  TP=106  FP=0  FN=0  TN=85  precision=1.0000  recall=1.0000
Rust : rows=191  TP=106  FP=0  FN=0  TN=85  precision=1.0000  recall=1.0000
```

**Exact parity.** The Rust engine reproduces the Go self-bench exactly: every true
row detected, every noise row rejected, across the full wrapper set the corpus uses
(`plain`, `signcall`, `bearer`, `envfall`, `dburl`, `inurl`, `kwsecret`, `pem`,
`pemheader`, `pemplaceholder`, `kw:npmrc`, `kw:basicauth`, and 22 `kw:<provider>`
variants).

This is the first evidence that the detector layer is *equivalent*, not merely
present: 136 detectors, the ordered registry, claimless arbitration, cross-type
dedupe, the decoded tiers, the base64 pass, entropy gating and confidence all
contribute to that number.

**Correction to the previous entry.** An earlier run of this measurement reported
recall 0.7642 (81/106). That was a harness bug, not an engine deficiency: it wrapped
every row in `plain`, ignoring the CSV's `context` column — the same mistake the Go
harness was written to avoid, since a keyword-anchored detector cannot fire without
its provider name and a PEM row cannot fire without its body. The phase log keeps the
correction rather than quietly overwriting it, because a 0.76 in the record with no
explanation would later be quoted as a regression.

**What this does not prove.** The corpus is curated: 191 rows chosen one detector
layer each. It says nothing about the 42,607 stored secret rows in the live estate,
where minified vendor bundles and real-world shapes dominate. The next measurement —
comparing both engines over a captured bundle corpus — is stronger, and still not a
substitute for the full parity harness from Phase 0.

### Phase 3 — callee rules, and the AST facts (2026-10-27)

`jsscan-jsparse::calls` lands the part of the walk that needs no parser:
`is_request_call` (fetch, the axios verb family, `XMLHttpRequest.open`, the jQuery
forms), `verb_for_callee`, and `is_worker_call` (`serviceWorker.register`,
`importScripts`, `new Worker` / `SharedWorker`).

The walk itself is still unwritten, and the reason is recorded rather than hidden: it
has to be written against **oxc 0.145's** AST, and the shapes were confirmed by reading
the crate source in `~/.cargo/registry/src/…/oxc_ast-0.145.0/src/ast/js.rs`, not
guessed:

```
pub struct CallExpression<'a> { callee: Expression<'a>, arguments: Vec<'a, Argument<'a>>, .. }
pub enum Argument<'a> { SpreadElement(Box<'a, SpreadElement<'a>>), INHERIT(Expression<'a>) }
pub enum Expression<'a> { /* StringLiteral, TemplateLiteral, CallExpression, NewExpression, … */ }
```

Two more facts worth carrying into that work: statements expose expressions through
`Statement` (expression statements, variable declarators, return/argument positions),
so the walk needs a small recursive descender rather than a full `Visit` impl; and a
`TemplateLiteral` keeps its quasis and expressions separately, which is exactly what
`routes::template_literal_path` expects when the substitution sites are rendered back
as `${…}`.

Debt: the walk, and any test for `calls` (the callee tables are pure functions and
should have a table test, written by whoever ports the walk).

**AST facts gathered for the walk** (read from `oxc_ast-0.145.0/src/ast/js.rs`, so the
next attempt does not re-derive them):

```
Statement : BlockStatement BreakStatement ContinueStatement DebuggerStatement
            DoWhileStatement EmptyStatement ExpressionStatement ForInStatement
            ForOfStatement ForStatement IfStatement LabeledStatement ReturnStatement
            SwitchStatement ThrowStatement TryStatement WhileStatement WithStatement
            INHERIT (Declaration variants, e.g. variable declarations)
Expression: BooleanLiteral NullLiteral NumericLiteral BigIntLiteral RegExpLiteral
            StringLiteral TemplateLiteral Identifier Super ArrayExpression
            ArrowFunctionExpression AssignmentExpression AwaitExpression
            BinaryExpression CallExpression ChainExpression ClassExpression
            ConditionalExpression FunctionExpression ImportExpression
            LogicalExpression NewExpression ObjectExpression
            ParenthesizedExpression SequenceExpression TaggedTemplateExpression
            ThisExpression UnaryExpression UpdateExpression YieldExpression
            PrivateInExpression ImportMeta NewTarget JSXElement JSXFragment
            TSAsExpression TSSatisfiesExpression TSTypeAssertion
            TSNonNullExpression TSInstantiationExpression

TemplateLiteral { quasis: Vec<TemplateElement>, expressions: Vec<Expression> }
TemplateElement { value: TemplateElementValue, tail: bool }
NewExpression   { callee: Expression, arguments: Vec<Argument>, .. }
```

**Two implementation notes that follow from those shapes:**

1. **The visitor lives in a separate crate, now added.** `oxc_ast` 0.145 has no
   `visit` module; the visitor is `oxc_ast_visit` 0.145, which resolves and compiles
   in this workspace. Its exact surface, read from the crate source:

   ```rust
   // oxc_ast_visit, generated/visit.rs
   pub trait Visit<'a>: Sized {
       fn visit_call_expression(&mut self, it: &CallExpression<'a>) { … }
   }
   pub mod walk {
       pub fn walk_call_expression<'a, V: Visit<'a>>(visitor: &mut V, it: &CallExpression<'a>);
       pub fn walk_template_literal<'a, V: Visit<'a>>(visitor: &mut V, it: &TemplateLiteral<'a>);
       pub fn walk_string_literal<'a, V: Visit<'a>>(visitor: &mut V, it: &StringLiteral<'a>);
   }
   ```

   Override `visit_call_expression` / `visit_new_expression` / `visit_template_literal`
   and call the matching `walk::*` first so the traversal continues into the
   arguments. That is why the walk is now a mechanical job rather than an unknown:
   the trait, the helpers and the signatures are all confirmed.
2. **Take literal text from spans, not from `value` fields.** Every node has a `span`,
   and the walker already holds the source string, so `&source[span.start..span.end]`
   gives the literal exactly as written — including a template's backticks, which is
   what `routes::template_literal_path` parses. That sidesteps `TemplateElementValue`'s
   `cooked`/`raw` typing entirely.

The walk was **not written in this window**: it needs a fresh context and a compile
loop, and a guessed traversal is worse than none.

### Phase 3 — the walk runs (2026-10-27)

`walk.rs` is written and exercised against every case in
`internal/crawl/jsroutes_test.go` that does not need a full file:

```
templateLiteral  /api/v1/plain              matches Go
templateLiteral  /api/v1/{}/detail          matches Go (${id} collapsed)
templateLiteral  /api/v1/orders/{}          matches Go (trailing substitution)
templateLiteral  /api/{}/x                  matches Go (nested ${a.id})
templateLiteral  /api/v1/const              matches Go (assigned, not called)
worker    GET    /sw.js                     matches Go
worker    GET    /vendor/a.js               matches Go
worker    GET    /workers/parse.js          matches Go
stringLiteral POST /api/v2/items/{}         axios.post + EXPR, verb preserved
```

**Two bugs the diff against Go found, both silent in the output:**

1. **Quotes reached `accept`.** `first_string_argument` returned the raw span text, so
   `"/sw.js"` failed the "must start with `/`" rule; the call path rejected it and the
   generic literal visitor re-recorded it with no verb and no `worker` classification.
   The bundle's earlier empty method column was this. Fixed by trimming quotes, with
   the reason in the doc comment.
2. **Concatenation operands were not rendered.** `fetch("/api/v1/" + id)` produced no
   call-path candidate at all, so the shape `/api/v1/{}` — the one the verifier can
   hydrate — never appeared. Fixed with `binary_path`, which renders a `+` chain as
   literals joined by `EXPR`, which `routes::collapse_expr` then collapses.

**One divergence remains open, deliberately.** `visit_string_literal` records every
path-shaped literal, so the *fragments* of a concatenation also become candidates
(`/api/v1/`, `/orders`, …). Go feeds `add` from `jsluice.GetURLs()`, a URL matcher with
surrounding context, which does not report an operand of a `+` expression. The Rust
walk is therefore **broader than Go**, and in a minified bundle that breadth is noise.

Two candidate fixes, and the test that decides between them:

- **Drop generic literals**, keeping only call arguments, templates and workers — but
  confirm first whether Go reports `const p = "/api/plain"` (a plain string in value
  position). If it does, dropping them loses real routes.
- **Keep them but require a segment**, e.g. a path with two or more slashes, which
  removes the fragments without guessing at Go's matcher.

Do not pick between these by intuition; run the cgo build over
`internal/crawl/testdata/bundle.js` and diff the route lists. That diff is the Phase 3
gate, and it is the only thing that settles it.

### Phase 3 gate — bundle diff, exact (2026-10-27)

The `!cgo` worry turned out to be backwards: Go **does** emit concatenation fragments,
so keeping them was right and "fixing" them would have been a regression.

```
Go  (cgo, jsluice): 14 candidates
Rust (oxc walk):    14 candidates — same paths, same order, same types, same verbs
```

**Three corrections the diff forced, all of them mine and all silent in the output:**

1. **Quotes reached `accept`.** `"/sw.js"` failed the "starts with `/`" rule, the call
   path dropped it, and the generic literal visitor re-recorded it with no verb —
   which erased the method on every string route in the bundle.
2. **Concatenation operands were never rendered.** `fetch("/api/v1/" + id)` produced no
   call-path candidate, so `/api/v1/{}` — the shape the verifier hydrates — did not
   exist.
3. **The verb mapping was inverted, and `.post` was not matched bare.** jsluice tags
   `fetch` with `GET` and leaves `axios.get` blank; I had it the other way. And
   `/graphql` is called as a bare `post("/graphql", query)`, which needs the verb
   suffix *or* a bare verb name.

Each was found by running the reference and reading the rows — not by reasoning about
what jsluice "should" do. The pattern is worth keeping in mind for the rest of the
port: three times in one file, the intuitive answer was wrong and one command would
have shown it.

Phase 3 status: the Rust extractor reproduces the cgo route set on the fixture, field
for field. What it has not seen is a real minified bundle, where vendor code dominates
— that is the next measurement, and it is a different question from "does the walk
agree with jsluice".

### Phase 4 — netguard ported (2026-10-27)

`crates/jsscan-net` opened with the SSRF guard, the safety control every outbound call
depends on. Ported from `internal/netguard`: the blocked-prefix list (CGNAT, the three
TEST-NETs, benchmarking, the reserved /4 and `2001:db8::/32`), all-or-nothing
resolution, and sequential dialling with no second lookup.

Two rules are in the module docs because they are the ones a future edit would
"simplify" wrongly: a host with **any** non-public answer is refused entirely
(filtering the bad answer out lets a rebinding attack succeed by timing), and dialling
is **sequential, first success wins** — no happy-eyeballs racing, because the address
that answers must be the one the policy approved.

Debt: `resolve_public` uses the blocking `ToSocketAddrs`, so the async client will
need it behind `spawn_blocking`. The classification table is now tested
(`crates/jsscan-net/tests/netguard.rs`, 6 tests): every blocked prefix, private /
loopback / link-local / unspecified / multicast v4, loopback / link-local /
unique-local / `2001:db8::` / multicast v6, the public addresses that must survive, and
the case that would otherwise slip through — `::ffff:127.0.0.1` judged as its v4 self.

### Phase 4 — rate limiter ported (2026-10-27)

`jsscan-net::ratelimit`: a token bucket refilled from elapsed wall time, `burst`
defaulting to 1 in the crawl (a metronome, not an allowance), `penalize` that can only
ever lower the rate (a `Retry-After` sets `1/seconds` clamped at the 0.2 floor, and
only if that is below the current rate; otherwise the rate halves), and a
`MultiLimiter` whose unknown-key penalty is a no-op so a 429 from an unpaced host does
not create bookkeeping for it.

**Waiters are FIFO via a ticket + `Condvar` handoff** rather than Go's channel queue —
the same ordering guarantee, and the test that matters asserts two handles for one host
pace each other while a different host is untouched.

Six tests, all green: burst exhaustion, refill from elapsed time, the penalty floor
after ten halvings, a `Retry-After` that would *raise* the rate being ignored, shared
per-key buckets, and the unknown-key no-op. `jsscan-net` now carries 12 tests across
the SSRF guard and the pacer.

Remaining in Phase 4: DNS (`resolver.go`, `doh.go`, `ech.go`), TLS + JA4S, and the
per-stage HTTP client configurations.

### Phase 4 — DNS: wire format, answers, quorum (2026-10-27)

Three modules, 21 tests, all pure functions over bytes and results:

- **`dns`** — the RFC 8484 query built by hand: ID zero (so a cached `?dns=` URL stays
  cacheable), RD-only flags, length-prefixed labels, trailing-dot equivalence, RCODE
  extraction, unpadded base64url parameter.
- **`dns_answer`** — answer walking with compression pointers and the **32-jump
  budget**, `https_has_ech` reading SvcParamKey 5, and a test for the pointer that
  points at itself (the loop the budget exists for). Another test pins that the
  returned offset lands after the name *in its original position*, not after the
  pointer target — get that wrong and every subsequent record is garbage.
- **`doh`** — the quorum rule as a decision function: any `NOERROR` means exists;
  `NXDOMAIN` only when every endpoint answered RCODE 3 with zero failures; anything
  else is `Unknown`, which a caller must never render as "does not exist".

**Dependency decision for the HTTP call itself (recorded before code, as required):**

The DoH fetch needs an HTTP client and `jsscan-net` is std-only. Two options were
considered:

| Option | Cost | Verdict |
|---|---|---|
| Add `reqwest` + `tokio` here | a second async stack inside a crate whose other modules are synchronous; the crawl already owns a hyper client (plan D3) | **rejected** |
| Add a minimal blocking HTTPS GET via `rustls` + `webpki-roots` | ~80 lines of hand-written TLS plumbing, plus root-store policy | **rejected** |
| Define a `DohTransport` trait here; implement it where HTTP already lives | one small trait; no new dependency in this crate | **chosen** |

So `jsscan-net` keeps zero HTTP dependencies, and the trait is satisfied by whichever
client the caller already has — hyper in the crawl, a test double in tests. That also
keeps the quorum rule testable without a network, which is why it was written first.

Debt: the `DohTransport` trait and its hyper implementation are not written yet.

### Phase 4 — DoH client and JA4S (2026-10-27)

`doh_client.rs` puts the DoH fetch on an injected `DohTransport`, so `jsscan-net`
still carries no HTTP dependency. A non-200, a body over 4 KiB, or anything under 12
bytes is a **failure, not an absence** — the quorum rule then decides what the
endpoints proved together. Five tests, including the one that matters: an endpoint
that cannot answer must not be reported as "ECH is off".

**A test-double bug worth keeping in the record.** The first `Fake` returned its
queue's head without consuming it, so both endpoints received the same `NXDOMAIN` and
the "one endpoint failed" case passed as absence. The test that should have caught a
dangerous confusion was itself passing for the wrong reason. Fixed by popping from a
`VecDeque`. That is the second time in this port a *harness* was the defect, not the
code.

`ja4s.rs` parses the ServerHello through its TLS records (handshake type 2, legacy
version, 32-byte random, session id, cipher, compression, extensions in wire order,
`supported_versions` override, ALPN from 0x0010) and emits
`t<version><ext-count><alpn>_<cipher>_<sha256(exts)[..12]>`. Four tests on a
synthesized handshake.

**Verified against Go, on identical bytes.** A temporary Go test built the same
synthesized TLS 1.3 ServerHello (supported_versions 0x0304, ALPN "h2") and printed its
fingerprint; the Rust example built the same record and printed its own:

```
bytes     identical from both sides (TLS 1.3 ServerHello, supported_versions + ALPN h2)
Go        t1302h2_1301_14e9539264dc
Rust      t1302h2_1301_14e9539264dc
```

Same extension count, same ALPN code (first and last character of the chosen
protocol), same cipher, same SHA-256 prefix over the extension list in wire order.
The Go helper was deleted after the run. This is the first Phase 4 module verified
against the reference rather than merely self-consistent — and it cost two commands,
which is the argument for doing the diff *before* the module it feeds gets built.

### Phase 5 — URL normalisation (2026-10-27)

`crates/jsscan-crawl` opened with `normalize.rs`: `normalize_url`, `display_url`,
`is_junk_path`, `is_js_url`, `is_text_content`, `looks_like_text`, `priority_of`,
`same_host`, `host_of` — 11 tests.

The design rule the tests pin: **dedupe is scheme-blind.** `http://Example.com/x?utm_source=a#f`
and `https://example.com/x` normalise to the same key, unless a non-default port makes
the scheme meaningful. Get that wrong and a crawl fetches the same page twice and
reports two findings.

**A parity caveat to check before the crawl gate.** Go's `url.Values.Encode()` sorts
query keys; the `url` crate preserves insertion order. So a normalised URL with two
surviving parameters can differ in *string* form between the implementations while
still identifying the same resource. That matters for the fixture diff — compare
normalised keys as sets, or sort both sides, rather than diffing strings.

`robots.rs` adds the policy parser and matcher (8 tests). Three rules decide whether a
target's stated policy is honoured, and each has a test because each is a way to crawl
the wrong thing:

- **Only our own group is active** — `*`, or an agent name contained in our declared
  user-agent. A site that names the scanner gets the stricter reading.
- **Specificity decides, not order** — pattern length minus wildcards, `Allow` winning
  ties. A parser that honours the first or last match crawls disallowed paths.
- **An empty `Disallow` disallows nothing.** Reading it as "block everything" is the
  classic way to crawl a site as zero pages and then report a clean scan.

Also pinned: `$` anchors the end, `*` matches across segments, and the 1000-rule cap.

**The robots parser was written from a summary and had to be corrected against the
source** — the second time this session (Phase 3's route walk was the first). Three
things were wrong, each silent on a real robots.txt:

- the active flag was set per `user-agent` line instead of accumulated per group, so a
  group naming both `*` and another bot applied only by accident;
- a blank line ended a group, which the Go parser does not do — it ends on the next
  `user-agent` after directives;
- the 1000-rule cap counted only pending rules rather than flushed plus pending.

Both regressions now have tests that fail against the old implementation, which is the
only kind worth writing. `html.rs` (5 tests) adds the link/form/script/title
extractors with the regexes copied verbatim, plus inline-script extraction and the
`#frag`/`mailto:`/`javascript:` refusals; links and scripts dedupe in separate
namespaces because one URL can be both a page and a script. `sitemap.rs` (6 tests)
reads `Sitemap:` lines and `<loc>` entries, and yields what it can from a truncated
document rather than nothing.

### Checkpoint — 138 tests, 0 failed (2026-10-27)

```
core 10 · store 22+8+13 · parity 7 · net 30+6 · crawl 37 · + 5 read  =  138
```

Phase 5 gained `budget.rs` (5 tests): the 5,000-request cap, the 256 MiB aggregate
with a 1 MiB claim refunded down to what was actually read, the 1 MiB / 8 MiB
response windows, the 10-minute wall clock, and the route / data-file / external-script
caps. The claim is a compare-and-set loop rather than a lock, and the test that matters
runs eight threads claiming concurrently and asserts they land on exactly
`MAX_TOTAL_BODY_BYTES / RESERVE_BYTES` — no overshoot, no lost claims.

Why a claim and not a check: the budget exists to bound memory *while reading*, so it
must be taken before the read. A check after the fact has already buffered the body it
was meant to prevent.

### Phase 5 — identifier kinds and mutation (2026-10-27)

`observed.rs` (7 tests) and `mutate.rs` (5) land the layer auth-diff needs to say
anything at all.

**The classifier's order is the substance.** Date and hash are checked *before* int and
token, because an epoch timestamp is ten digits and a SHA-256 digest is a 24+ alphanumeric
run. Bucket them as `int`/`token` and an IDOR probe substitutes the wrong shape, gets a
404, and reports "not an IDOR" when the truth is "wrong shape". That ordering was
measured over 178,387 real values, and both counter-examples are now tests.

`mutate.rs` turns "the endpoint answered both clients" into "a *different* identifier
still returned a matching object": an int increments, a slug gains `-2`, an email or token
only takes a *witnessed* alternative — never an invented one, because a made-up token
tests nothing — and the ranking prefers an int (0) over a UUID (1) over an email (2) over
a token (3) over a slug (4), so the most unambiguous identifier is the one mutated.

**Two honest notes:**

1. **`random_uuid_v4` is clock-seeded xorshift, not `crypto/rand`.** For a probe value
   that must merely differ from the previous one, that is sufficient; it is not
   cryptographic, and a reader who assumed otherwise would be wrong.
2. **Two of `observed.rs`'s assertions were wrong on first run** because I assumed the
   collection order rather than reading it — `get(slug)` returns the path segment
   `users`, and `alternative(int, "42")` finds `page=7`. The classifier was right; my
   expectations were stories about it.

That is now seven harness defects this session and zero code defects found by a test —
every real bug was found by comparing against Go. Worth seeing clearly: the tests have
been catching my misunderstandings, not the port's mistakes.

### Phase 5 — bodies, and the transport profiles (2026-10-27)

`body_payload.rs` (9 tests) renders a request body from an extracted shape: nested
trees, typed placeholders where a witnessed exemplar beats the static default, form
bodies flattened under `x-www-form-urlencoded`, multipart refused outright, and
`mutate_body_identifier` picking the strongest candidate by kind ranking.

**It refuses to invent.** No multipart boundary, no JSON under a form content type, no
body from an empty shape. A replay that sends a request the API never made produces a
confident, meaningless finding.

Five of its test expectations were wrong on first run — the observed exemplar wins over
the default (`name` infers slug, and the crawl witnessed `users`), `"{}"` parses to an
empty tree that the renderer refuses, and `"hello"` classifies as a slug so that body
*does* carry an identifier. The code was right each time.

`jsscan-net::client` (6 tests) lands the per-stage transport profiles as **data**: only
the crawl offers HTTP/2, no target stage reuses connections or negotiates compression,
only the evidence stage verifies certificates, and the crawl follows five same-host
redirects while the probes follow none. Side by side, because these differences change
what the target sees and what the body hash covers.

**Transport decision (recorded before the code).** The hyper client belongs in
`jsscan-crawl`, per plan D3; `jsscan-net` keeps the profiles, the dialer and the DNS
parsers and stays HTTP-free. That keeps the SSRF guard and the pacing testable without
tokio, and leaves one place — the crawl — where request behaviour lives.

### Phase 5 — fetch framing, and the first bug a test caught (2026-10-27)

`fetch.rs` (3 tests) frames one request over an injected `Read + Write`, which is what
lets it be tested without a network, a guard exception or a TLS stack. `Content-Length`
bounds the read, the cap truncates rather than buffers, redirects and errors carry no
body, and the hash always describes the bytes analysed rather than the bytes offered.

**It caught a real bug on the first run**, and it is the first defect in this port found
by a test rather than by a diff against Go:

> `read_head_bounded` consumed the bytes that arrived in the same read as the head and
> then discarded them. Every response whose head and body share a packet came back
> empty — a crawl that finds nothing while looking perfectly healthy.

The fix carries the leftover bytes into the body. Worth noting which layer produces
defects like this: framing and wire-format mistakes are self-evident to a test, while
behavioural disagreements with Go are only visible to a diff. Twelve wrong assertions
this session were the mirror image — my expectations, not the code.

Debt: **chunked transfer encoding is not decoded.** A chunked response is read as its
raw framing bytes, so the body hash covers chunk headers. Go's client decodes it. This
matters for any target that streams without `Content-Length`, and it is the next
correctness gap in this module after TLS.

### Phase 5 — the loop, the links, the findings (2026-10-27)

Four modules, each tested on its own, each with an argument for why it is shaped the way
it is:

- **`engine.rs`** — the loop with `fetch` and `links` injected. Budget claimed *before*
  the fetch (the cap bounds memory while reading) and refunded down to the actual size;
  request cap checked *before* enqueueing children (a run that discovers a thousand links
  on its last allowed request must not queue them); stop checked *between* visits, never
  inside one (a half-read body would store a hash of half a page).
  **A real bug, caught by the tests:** `pop` removes an item from the frontier, but
  re-pushing it is refused by the dedupe set — so the item a stop had just popped was
  silently dropped from the resume set. One URL lost per stop, invisible. The engine now
  prepends it to the capture.
- **`discover.rs`** — what a body names: HTML links and scripts, sitemap `<loc>`s (parsed
  even when the header is not XML, because servers lie about that), robots enforced on
  *discovered* URLs as well as seeds, cross-host links dropped, dedupe by normalised URL,
  priority from the ladder, depth from the parent.
- **`crawl.rs`** — the assembly: seeds normalised with ladder priority, `engine::run`
  wired to the real fetch and discover, `robots_for` kept *outside* the loop so it cannot
  spend requests the cap never sees. The redirect policy is a pure function: same host,
  five hops, non-redirects refused. Probes reuse it at its limit rather than growing a
  second path that can drift.
- **`scan.rs`** — the secrets engine over a body, deduped by `(type, value)`. Not by
  value alone: the same credential matching a provider pattern and the generic one is
  two findings, which is how the Go runner stores them.

### Phase 7 — server, first route (2026-10-27)

`crates/jsscan-server` exists: a router as a pure function, `/api/health`, JSON 404 and
405 — the difference matters, because 404 tells a client the path is wrong while 405
tells it the path exists. Five tests, no socket bound. The wire writer sets an explicit
`content-length` and `connection: close`.

Debt: the listener, the 65-route table, the store wiring and the dashboard assets are
all still Go.

### Phase 7 — route inventory (updated 2026-10-28)

Go declares **66 routes**. Rust implements **15**:

`GET /`, `/api/health`, `/api/version`, `/api/scans`, `POST /api/scans`,
`/api/scans/{id}`, and the children `urls`, `secrets`, `params`, `hosts`, `names`,
`findings`, `nuclei`, `exclusions`, `evidence` (count only), `summary`.

**Blocked on missing store readers**, not on route code:

| Route | Missing reader |
| --- | --- |
| `/evidence` (rows) | `load_evidence` — only `evidence_count` exists |
| `/tls` | `load_tls` |
| `/authdiff` | `load_authdiff` |
| `/fingerprint`, `/source-names`, `/module-exports` | `load_*` for each table |
| `/diff`, `/report`, `/export` | whole-report readers, not row readers |
| `/events`, `/stream` | no event log is written at all |
| `/vdp`, `/policy/*`, `/agent/*`, `/netvapt/*` | those subsystems do not exist in Rust |

**Blocked on missing subsystems:** every POST/DELETE mutation except `POST /api/scans`
(cancel, stop, resume, rescan, schedule, exclude, crawl, render, replay,
verify-secrets) calls scan orchestration that Rust has one stage of.

### Phase 6 — execution (2026-10-27)

The first phase that runs something rather than describing it.

- **`engine::run_with`** hands each body to a consumer before dropping it. The loop is
  the only holder of a fetched body, so a scanner that cannot see it there can never
  see it at all; `run` remains as a wrapper that ignores bodies.
- **`jsscan-runner`** creates the scan, crawls with an injected fetch, scans every page,
  writes findings through the batch writer, and marks the scan `done` **only after the
  flush** — a scan marked done with rows still buffered reads as an empty scan.
- **`supervisor.rs`** runs one scan at a time on one thread: `crawling → done|error`,
  completions reported, stop flag. One thread because a scanner's cost is the target's:
  two concurrent scans against one host double the request rate the operator agreed to.
- **`POST /api/scans`** creates the row, then submits the job. The row exists before the
  job is queued, so a worker that finishes instantly cannot race the insert.

**Bug the tests caught:** the API created the scan row and then `run_scan` created it
again — straight into the `scans.id` primary key. Two modules each owning "make sure the
scan exists" is exactly how that happens, and it only appears when they are composed.
`run_scan` now checks first.

**Debt, all of it named:**

- No cancel, no resume, no queue persistence across a restart.
- No pacing shared between queued scans; each starts its own limiter.
- The request cap is hardcoded at 500.
- Seeds are assumed `https://{domain}/`; the scheme and start paths are not selectable.
- Enumerate, evidence, VDP, nuclei, auth-diff and render are not run — the runner crawls
  and scans bodies, which is one stage of nine.

### Phase 5 — first live results (2026-10-28)

Four runs against real hosts, each producing a defect the unit tests could not:

1. **`example.com`** — `"peer closed connection without sending TLS close_notify"`.
   TLS had completed; the cause was ALPN. The profile offered `h2`, the server chose it,
   and the client then sent HTTP/1.1 bytes into an h2 connection. Offering a protocol we
   cannot speak is worse than not offering it, so `fetch_url` now offers HTTP/1.1 only.
   This diverges from Go's ALPN deliberately until an h2 client exists — parity debt.
2. **`example.com` again** — `done` in ~550ms, seed stored with `200` and
   `text/html; charset=utf-8`. The whole stack, live.
3. **`iana.org`** — one URL, status `301`, no page. Redirects were implemented and
   tested but never *called*; `fetch_url::fetch` now applies `crawl::follow`. The
   redirect goes to `www.iana.org`, which `same_host` refuses — different host, so the
   scope rule stops it. Correct behaviour that looks like a bug to anyone who sees
   "301 and no pages".
4. **`www.iana.org`** — **43 URLs**, all on `www.iana.org`, all `200`, no cross-host
   leakage, a few seconds, still crawling when sampled.

Debt from these runs: no h2 client (ALPN differs from Go); `run_scan` passes an empty
robots rule set even though the crawler parses one; the 500-request cap is hardcoded.

### Phase 7 — a table that does not exist (2026-10-28)

`/api/scans/{id}/tls` cannot be ported as a reader: there is **no `scan_tls` table**.
TLS observations live in the host rows and in evidence, not in a table of their own, so
the route needs the reader that assembles them — not a missing `CREATE TABLE`. Written
down because the inventory table lists `/tls` as "missing reader" and that is only half
true: the reader would have to be *invented* along with the query.

`/api/scans/{id}/authdiff` needed no such invention: `scan_authdiff` exists, so the
reader was a transcription (`ORDER BY host, url, method`).

### Phase 6 — source maps (2026-10-28)

Two capabilities, and one divergence that matters more than either.

- **Embedded sources** (`sourcesContent`) are scanned with no second request and the
  finding cites the original file: `webpack://app/./src/api.ts` becomes
  `https://a.test/src/api.ts`. The map URL is where the bytes travelled; the original is
  where the code lives.
- **Named sources without content** are fetched once after the crawl, scanned, and
  attributed the same way. Scope is checked twice — inside `reachable_source_url` and
  again immediately before the request — because "checked somewhere upstream" is how
  scope bugs happen.

**Divergence from Go:** the Go crawl *enqueues* reachable originals as crawl items with
source `original-source`, gated by `sameHost` and `allowedByRobots`. Those items can
yield further links and are robots-checked like any page. Rust fetches and scans each
once after the crawl: same URLs, same scope checks, **fewer follow-on edges**, and no
robots check on the originals. That is a coverage difference, not an implementation
detail, and it can change results on a target whose sources link onward.

**Debt:** the 50-map cap is mine, not ported; the `same_host` duplication is deliberate
but unaudited against Go's `allowedByRobots` path for these fetches.

### Phase 6 — robots, per host and counted (2026-10-28)

Robots was parsed, tested and never called: `run_scan` passed `&[]` to `discover`, so no
policy was ever in force. Now it is fetched before the crawl, keyed **per host**, and
consulted by the URL's host in both `discover` and the source-map gate.

Two defects existed in the first version of that fix, and both are worth remembering
because they were mine:

- One policy for the whole scan, taken from the first seed. On a multi-host scan that
  applies one site's rules to another — a scope violation in the direction that breaks a
  promise. Fixed with a `HashMap<host, Vec<Rule>>`; the test seeds two hosts with
  conflicting policies and asserts each is obeyed for its own host.
- The `robots.txt` request bypassed the request cap, so a "500 request" scan sent 501.
  Fixed by subtracting one request per host fetched. **The decision:** the cap counts
  every request the scanner makes, not just pages. Exempting robots would redefine the
  cap as a page budget, which has to be a stated choice rather than an accident.

### Phase 5 — what connection reuse actually requires (2026-10-28)

The pool's rules are tested (`pool.rs`, 5 tests); nothing is reused yet. Reading the
code before wiring it turned up one blocker that is not plumbing:

**`fetch_on` is not safe to call twice on one connection.** `read_head_bounded` reads in
1 KiB chunks until it sees `\r\n\r\n`, and whatever followed the head is handed back as
`leftover`. For a `Content-Length` body, `body.truncate(want)` then *discards* the bytes
past that length — which on a keep-alive connection are the beginning of the next
response. The first response looks fine; the second one parses garbage or hangs.

That is the same defect class as the empty-body bug this module already had: the layer
that owns a socket must own its buffer, because the protocol is a stream, not a series
of messages. Wiring the pool onto the current `fetch_on` would make the crawl faster and
subtly wrong, which is the worst combination available.

**Therefore reuse needs, in this order:**

1. A `Connection` type that owns the socket *and* a read buffer, so a response can end
   mid-buffer and the remainder survives for the next response.
2. `fetch_on` refactored to consume from that buffer rather than from the raw stream.
3. Only then: the pool, `Connection: keep-alive`, and a two-response fixture that proves
   the second response parses.

Steps 1 and 2 are a rewrite of the framing code, not an addition to it. Recorded here
rather than rushed, because the alternative is a faster crawler that misses pages.

### Phase 5 — the socket-owning connection (2026-10-28)

`connection.rs` gives the crawl a type that owns the socket *and* the unread bytes, so
two responses can share one connection. Two of its three tests pass:

- two responses in one packet are read separately, with distinct hashes;
- a redirect's body is **consumed and discarded** rather than left in the buffer — an
  unread body desynchronises every response after it.

**The third is a known failure and is marked `#[ignore]`, not deleted:** after decoding a
chunked body the code drains the raw framing by re-walking it (`framed_len`), and that
walk does not always land exactly on the terminator, so the next response can be
swallowed. Until it does, **connection reuse is unsafe for chunked responses** — the
ignored test is the acceptance criterion for the fix.

### Phase 5 — two measured optimisations (2026-10-28)

The crawl was 1.4 s per page. Two measurements, taken on the same host with the same
40-request cap, found why and fixed it:

| | total | mean | p50 | p95 |
| --- | --- | --- | --- | --- |
| baseline | 36 s | 787 ms | 942 ms | 1.45 s |
| + DNS cache | 24 s | 491 ms | 160 ms | 1.15 s |
| + connection reuse | **9 s** | **133 ms** | **34 ms** | 1.09 s |

A p50 of 34 ms means the typical page is one round trip: the handshake is paid once per
host, not once per page.

**What was ruled out first:** the secrets registry (68 ms once, then 3 ms per page) and
the per-page SQLite writes (0.4 ms). I had assumed both were the problem. Measuring
before optimising took one iteration and prevented a fix to the wrong thing.

**The safety arguments, which matter more than the speed:**

- The DNS cache re-applies `is_public` on **every read**. It stores approved answers; it
  never grants approval. A test plants `127.0.0.1` in it and asserts `None`.
- The connection pool **discards** a connection on any IO error and never retries on it.
- `http` and `https` are separate pool keys. One key per host would send plaintext to a
  TLS port the first time a site served both.
- A redirect is followed *before* the connection returns to the pool, because the next
  hop may be a different host.

**Open question, not yet answered:** p95 is still 1.09 s. A 61 KB text file took 1.1 s
while a 79 KB JS file in the same run took 54 ms, which points at cold connections rather
than throughput. The timing report cannot currently say which samples opened a
connection, because the injected fetch closure returns only the response. Settling it
needs the closure to report `reused: bool` (or `Session` to expose a per-call counter) —
recorded rather than guessed.

### Phase 5 — the optimisation numbers, honestly (2026-10-28)

The table above was built from **single live samples on a shared network**, and two of
those samples were later contradicted by repeats. Recording the correction rather than
quietly replacing the numbers:

| run | total | mean | p50 | p95 |
| --- | --- | --- | --- | --- |
| baseline (single) | 36 s | 787 ms | 942 ms | 1.45 s |
| + DNS cache (single) | 24 s | 491 ms | 160 ms | 1.15 s |
| + reuse (single) | 9 s | 133 ms | 34 ms | 1.09 s |
| + reuse (repeat) | 23 s | 463 ms | 62 ms | 1.13 s |
| + reuse (repeat) | 5 s | 32 ms | 30 ms | 43 ms |
| + reuse (repeat) | 3 s | 31 ms | 30 ms | 45 ms |

**Steady state: ~3–5 s for 39 pages, ~30 ms per page, p95 under 50 ms.** The 9 s, 23 s
and 1.09 s p95 figures were variance, not properties of the code: the p95 "problem"
disappeared without a code change, which is the clearest possible sign it was never one.

A related self-correction: the reuse flag reporting 39/39 `reuse` looked impossible and
was not. `run_scan` fetches `robots.txt` **before sampling starts**, and that request
opens the connection every page then reuses. The instrumentation was right; my model of
the call order was wrong.

**Lesson for the next measurement:** one live sample cannot separate a change from a
quiet minute. Repeat, or measure offline.

### Phase 6 — enumeration, four modules (2026-10-28)

`crates/jsscan-enum`, 27 tests, none of which needs a network:

| module | Go source | what it decides |
| --- | --- | --- |
| `lib.rs` | `normalize.go` | one shape per host; rejects rather than coerces |
| `resolve.rs` | `resolve.go` | which names exist, per-source trust |
| `wildcard.rs` | `wildcard.go` | whether the domain answers for anything |
| `compare.rs` | `compare.go` | which source is worth its rate limit |

Four divergences, all deliberate:

- **Lookups are sequential** where Go runs eight at a time. Identical counts, slower on a
  5,000-name run; concurrency belongs with the resolver that owns socket limits.
- **Probe labels are injected** (`Labels` trait) because this crate has no cryptographic
  RNG, and a predictable label lets an attacker return NXDOMAIN for a domain that *has*
  a catch-all — disabling the guard the rest of the enumeration depends on. The module
  refuses to fake randomness.
- **Wildcard IPs are sorted** where Go iterates a map, so a stored profile is stable.
- **`compare` takes source results** rather than running the sources, which is what makes
  the scoring rules testable without a network.

**The distinction that matters most:** `resolve` decides which *names exist*; `compare`
decides which *sources are worth trusting*. A name that two sources agree on and that
does not resolve is a corroborated fabrication, not a host — collapsing the two stages
would report it as one.

### Phase 6 — enumeration end to end (2026-10-28)

`crates/jsscan-enum` (55 tests) plus a scan stage in `jsscan-runner` (14 tests): six
modules, four sources, and a `run_scan` test that proves a discovered name becomes a
seed and is crawled.

**Two bugs I created on the way, both now fixed, both worth remembering:**

- **The stage was gated on `JSSCAN_ENUM`.** A process-global flag cannot be set by one
  test without racing every other test in the binary, so the path was unreachable from
  a test — it existed and could not be verified. It is now `ScanOptions.enumerate`.
- **The URL was substituted twice.** The prefetch built source URLs with the raw domain
  while the parsers percent-escaped it: identical for ordinary domains, divergent for
  unusual ones, and when they diverged the body was missing from the map and the source
  reported "not fetched" as if the API had failed. `sources::build_url` is now the only
  place `{domain}` is substituted.

### What remains, in order of value

The ordering is by what unblocks the most, not by size. Line counts are Go production lines,
measured on the same tree as the table above.

1. **Evidence routes.** Every parser and the OpenAPI collector exist (45 tests), and
   OpenAPI collection runs inside `run_scan`. Missing: `POST /evidence/collect`'s source
   dispatch (wayback, archived, certspotter, rapiddns, urlscan, commoncrawl),
   `POST /evidence/verify`, and the `/tls` aggregation — which has no Go `scan_tls` table
   to copy, so it has to be designed rather than transcribed.
2. **The server's mutations.** 16 of 56 routes are served. The missing 40 are: cancel,
   stop, resume, rescan, schedule, delete (single and bulk), the four exclusion routes,
   both crawl routes, evidence/collect, evidence/verify, render, export, tls, fingerprint,
   report, scope, diff, replay, events, stream, the five agent routes, both VDP routes,
   both policy routes, build, modules, tools and debug/goroutines. The dashboard is a
   placeholder page, and `cmd/triage` / `cmd/enum` are unported CLIs.
3. **VDP** (`internal/vdp`, 2,109). Discovery, the dataset, `security.txt`, path probing,
   and `/api/vdp`.
4. **Unported packages, excluding VDP** (~6,700 lines):
   `signals` 1,287 (browser signals, middleware, sinks — `jsscan-signals` does not exist),
   `live` 1,873 (takeover, wildcard clone, ECH refresh), `auth` 717 (form login, token
   refresh), `netvapt` 626 (supervisor around the already-Rust `netprobe`), `render` 325
   (a supervisor around a headless browser — **the code is small; the dependency is the
   browser**, which corrects an earlier note here that called it the largest remaining
   package), `pimodel` 612, `harnesspolicy` 471, `brute` 390, `module` 147,
   `correlate` 144, `astsink` 103.
5. **Crawl extras** (inside the 7,574-line crawl): config probe (47 paths plus
   fingerprint-gated sets), GraphQL APQ, realtime WS probing, Next.js paths, worker
   scripts, wasm modules, and route verification.
6. **Store/platform extras:** the agent, VDP and netvapt stores; persisted scheduling and
   frontier (a restart still loses the queue); the triage dossier and record.
7. **Enum extras:** the GitHub code-search source, the free-source registry, the `tools` /
   `tools_kali` profiles, and fabrication rules. Rust has four sources today (anubis,
   hackertarget, urlscan, wayback).
8. **Cutover debt:** chunked-body connection reuse is still `#[ignore]`d, there is no
   HTTP/2 client (ALPN deliberately diverges), and no parity gate has been run for the
   verifiers, config probes, evidence sources or a real minified-bundle corpus. A
   workspace-wide `cargo clippy -D warnings` still fails on pre-existing items in
   `jsscan-enum` (dead code), `jsscan-crawl` (an unused import, an impossible `min`, a
   complex type in `connect.rs`) and `jsscan-store` (two test lint items).

**Ordering constraint:** 1–4 each produce data that the mutations expose, so building the
routes first would mean writing endpoints that return empty arrays — the same mistake as
`/evidence` answering `[]` when it meant "not implemented". The stages come first.

**Secret verification** is ported end to end, including its on-demand route. What remains
is the crawl toggle (`POST /api/scans/{id}/crawl` with `verify_secrets`), which decides
whether the pass runs automatically after every crawl — that route lives with the other
crawl mutations.

### Phase 6 — evidence, parsers and a probe (2026-10-28)

`crates/jsscan-evidence`, 26 tests, four modules:

| module | what it does |
| --- | --- |
| `openapi.rs` | spec → one document row + one row per operation; method whitelist |
| `hostlists.rs` | Cert Spotter and RapidDNS → host rows |
| `archive.rs` | `staticPath`, `waybackPath`, Common Crawl JSONL → url rows |
| `collect.rs` | probes five conventional spec paths through an injected fetch |

**Static paths**, exactly as Go defines them: by extension — `js mjs css png jpg jpeg gif svg
webp avif jfif ico woff woff2 ttf eot map xml txt pdf zip gz br mp4 webm mp3 wasm` — or by
first segment — `_next/static static assets main~ vendor~ chunk(s) font(s) images img css`.
The last four are webpack's own directories, which is why a bundle under `/main~/` is
caught without a `.js` extension.

**A wildcard means different things in the two packages, deliberately.** Enumeration keeps
`*.example.com` because the pattern is a fact about the domain's DNS and the parent must be
recorded. Evidence strips the `*.` because the certificate is proof the *host* exists — the
marker describes the certificate, not the name. Two readings of the same string, both right
in their context, and neither obvious from the other.

**A bug the port produced and I caught:** my first static-extension list was hand-typed and
omitted `wasm` while hard-coding `webm`/`mp3` as extras, so a `.wasm` file would have been
stored as an endpoint. It now matches the Go regex element for element, with a test on
`.wasm`. This is the failure mode to watch for in every remaining constant.

**Honest state: nothing stores a row.** There is no `scan_evidence` writer and no runner
stage, so `/evidence/collect` cannot be ported yet. Parsers first, plumbing second — the
same order as enumeration, and for the same reason: the rules are what need testing and
they need no network.

### Phase 6 — auth-diff, the classifier (2026-10-28)

`crates/jsscan-crawl/src/authdiff.rs`, 8 tests. The comparison is **the same request made
once authenticated and once not**; three verdicts come out of it:

| verdict | when | why it is worth recording |
| --- | --- | --- |
| `auth_walls` | the unauthenticated request got 401/403 | a healthy scan is full of these; an empty result is the suspicious one |
| `potential_bac` | both 2xx, same top-level JSON keys, sizes within 5% | something answered that should probably have refused |
| `confirmed_idor` | a mutated identifier still answered, with a *different* object | the endpoint leaks across records, not merely across callers |

**Most of the module exists to not report a finding**, and those are the rules a future
change would break first:

- A login page served to both identities is a 2xx with matching keys and a similar size.
  Without the status-page check, every login redirect in an application becomes a
  "potential BAC". The check needs **both** a marker phrase (13 of them) and a body of at
  most 16 KiB with an html or json content type — a 200 KB documentation page that
  mentions "sign in" once stays content.
- Different top-level keys is not a finding. An error object and a resource object are
  different shapes, and that difference is the *fix*, not the bug.
- Non-JSON bodies fall back to size comparison, because there are no keys to compare and
  inventing some is worse than admitting the rule cannot speak.
- Two different non-2xx statuses is not a finding.

**What the replay stage still needs, in order:**

1. **Two identities.** One authenticated client and one second identity — an
   `auth_config` in the scan options. This is a policy decision (which credential, whose
   account) before it is code.
2. **Exact replay**: method, headers, and the recorded body shape, so the authenticated
   request differs from the unauthenticated one *only* in credentials.
3. **Content type preserved** into the comparator, since the ±5% rule and the status-page
   rule both read it.
4. **Identifier mutation** (`mutateIdentifier` → `substituteIdentifier` →
   `confirmIDOR`) to promote `potential_bac` to `confirmed_idor`. Only a mutated id that
   returns a different object proves cross-record leakage.

Debt: nothing schedules auth-diff, nothing supplies credentials, and the target
prioritisation (`authDiffPriority`, 60 targets when capped) is unported.

### Phase 6 — the auth-diff credential question, answered (2026-10-28)

Read from the Go rather than guessed:

- **Two configs, both optional, both from the scan request.** `Options.AuthConfig` is the
  primary identity; `Options.SecondaryAuth` is the second. The runner passes both straight
  from the stored scan (`runner.go:380`), so credentials are scan configuration, not
  something the crawler discovers.
- **The second identity may itself be credentialed.** The Go comment is explicit:
  `SecondaryAuth` is "replayed alongside AuthConfig instead of an anonymous client, so two
  real roles (admin vs. low-priv) can be compared. Nil keeps the
  authenticated-versus-anonymous default." So the default pair is *authed vs anonymous*,
  and a second login is an upgrade, not a requirement.
- **`AuthConfig` is more than a header.** It provides `HeaderPairs()`,
  `ApplyToClient()`, an optional `FormLogin` + `Login(ctx, client)` handshake, and
  `StartTokenRefresher` — a token that expires mid-scan is refreshed rather than silently
  turning the scan anonymous halfway through.
- **No `AuthConfig` means no auth-diff.** With no authenticated side there is nothing to
  compare, so an unauthenticated scan does not run the pass at all.

**Consequences for the port, in the order they bind:**

1. `ScanOptions` needs `auth_config` and `secondary_auth` as optional credential
   configs; the Rust `Options` model already deserializes `auth_config` as a
   `serde_json::Value`, which is the right shape to start from.
2. The replay must send the two identities' headers *and* support form login, or it will
   compare an anonymous request against an anonymous request and report the whole site as
   `potential_bac` — the loudest possible false positive.
3. Token refresh is a correctness feature, not an optimisation: a long scan outliving a
   bearer token would produce `auth_walls` that are an artefact of the clock.

**This is the operator decision the port waits on:** whether Rust auth-diff supports
headers only (simple, honest, no session handling) or headers + form login + refresh
(the Go behaviour, and a real amount of code). Until that is chosen, the classifier is
ported and the replay is not.

### Phase 6 — auth-diff is blocked on one signature (2026-10-28)

`ScanOptions` now carries `auth_headers` and `second_headers`, the replay is ported and
tested, and the writer round-trips. What is missing is mechanical and I am not going to
fake it:

**The scan's injected fetch takes a URL and nothing else.**

```rust
F: FnMut(&str) -> io::Result<Fetched>
```

The auth-diff replay needs the same request sent twice with different headers, so the
closure cannot carry them. Comparing without headers would send the anonymous request
twice and label every endpoint `potential_bac` — the exact false-positive flood the guard
clauses in `authdiff.rs` exist to prevent.

**What has to change, precisely:**

1. `F: FnMut(&str, &[(String, String)]) -> io::Result<Fetched>` in `run_scan` and
   `crawl::crawl`.
2. `Session::fetch` gains a `headers: &[(String, String)]` parameter and appends them to
   what `build_headers` produces — it currently builds the header list itself, so this is
   the natural seam.
3. The server's closure in `main.rs` forwards the headers.
4. **~15 test closures** gain an ignored second parameter. Mechanical, but it touches
   every test that injects a fetch, which is why it is a deliberate change rather than a
   quiet one.

**Correction (2026-10-28, later the same day).** The signature change landed:
`run_scan`/`crawl` take `(url, headers)`, `Session::fetch` forwards them, and
`replay_auth` is called from `run_scan` whenever `auth_headers` is non-empty. So the
paragraph above describes a state that no longer exists; it is kept because the reason
for the sequencing still holds. What is still absent from the pass is the **sweep**
(the create/read two-role check in `authdiff_sweep_test.go`) and form login plus token
refresh.

### Phase 6 — the last three evidence parsers (2026-10-28)

`crates/jsscan-evidence`, **45 tests** (was 26). The parsers that were missing are now
real, and the crate no longer has a Go counterpart it cannot read:

| module | Go source | what it decides |
| --- | --- | --- |
| `archive::wayback_cdx` | `wayback.go` | one host's CDX table → URL rows, deduped by path, mimetype in the note |
| `archived` | `archived.go` | the capture listing (timestamp/original/mimetype/digest), the replay URL, and the pointer row |
| `hostlists::urlscan` | `hostlists.go` | search results → page rows, with the API-key warning stated every time |

Three facts pinned by tests rather than discovered later:

- **CDX is a table, not an array of objects**, and its field order follows `fl`, so both
  parsers read the header by name. The Wayback adapter keeps Go's exact-name lookup; the
  archive adapter lowercases and trims, because that endpoint has been seen to echo the
  field names with surrounding whitespace.
- **A Wayback row has no title.** The CDX mimetype describes a capture, not a page, so
  it travels in `note` and `title` stays empty — the same correction §3.104 made in Go.
  `Row` therefore gained `note`, and the runner's evidence insert now carries it instead
  of writing an empty string.
- **An archive row is a pointer.** `archived {ts} · sha256 {digest} · {n} bytes` names
  the capture, its digest and the bytes read; the body is not stored, so a later reader
  can fetch the same bytes and check them.

One clippy failure in the crate was pre-existing and is fixed rather than left red: the
probe closure in `collect_openapi` is now the `Probe<'a>` alias. The lifetime parameter
is load-bearing — without it the alias defaults to `'static` and a test double that
borrows a local `RefCell` stops compiling.

**Not wired, deliberately:** nothing schedules the Wayback or archived sources yet. Both
need the explicit collect entry point (`POST /api/scans/{id}/evidence/collect`), and the
archived pass is operator opt-in — running it inline in `run_scan` would add third-party
egress to every scan, which is a policy decision rather than a port.

### Phase 2 — secret verification, the rules half (2026-10-28)

`crates/jsscan-secrets` gained `verify.rs`, `verify_aws.rs` and `discipline.rs`: **34
tests**, all new (the crate previously had none). The opt-in active pass now has every
decision ported; only the transport and the route are missing.

| piece | what it decides |
| --- | --- |
| `verify.rs` table | 41 rows covering 43 types: endpoint, credential placement, success set, and the decisive failure body |
| `verify.rs` switch | the 10 shapes a table cannot express: AWS pair, Slack `ok:true`, Stripe basic, Google's maps status, Twilio path, Shopify host, Supabase ref, `database_url` |
| `verify_aws.rs` | SigV4 for `sts:GetCallerIdentity`, with HMAC built on `sha2` rather than a second crate; pinned by the RFC 4231 vector |
| `discipline.rs` | 78 types with no verifier and the reason, plus three gates |

**The three rules the module exists to enforce**, each of which a "simplification" would
break first:

- **A bare 401 is not a verdict.** Rejection is claimed only when the provider's pinned
  error body says so, or when the body is pinned-empty (npm). Everything else is
  `inconclusive` — and `verified: false` covers both, so a caller must read `detail`
  before calling a key dead.
- **A missing context is reported, not guessed.** `context missing: <key>` is returned
  with no request issued (pinned by a test that asserts zero hits).
- **A credential that is a URL is allowlisted.** Discord webhooks are refused outside
  Discord's own hosts; Algolia's app id and a Supabase ref are charset-checked before
  either can become a host label.

**Gates and what they found.** The coverage test asserts every type the Rust engine can
produce is either verifiable or explained — it passes with an empty uncovered set. Two
discrepancies were recorded rather than smoothed:

1. **Go's `unpinnedFailureBodies` is incomplete.** The table sets `FailureBodyUnpinned`
   on four rows (PostHog, DeepSeek, Vercel, Netlify) but the map lists only PostHog. The
   port lists all four with reasons; the divergence is in the constant's doc comment.
2. **`supabase_service_role_jwt` is verifiable and unreachable.** Go re-tags a Supabase
   JWT *after* detection (`secrets.go:1672`); the port has no such re-tag, so no Rust
   scan can produce the type. `VERIFIABLE_BUT_UNREACHABLE` pins the gap and will fail the
   test when the re-tag lands — implemented silently, it would have looked like parity.

`labelled_credential` is explained but absent from the Rust registry: the Go rule needs
the syntax tree, which the regex catalogue does not have. Named in
`NOT_IN_THE_RUST_REGISTRY` rather than dropped.

Four pre-existing clippy failures in the detector slices (`manual_is_ascii_check`, one
`manual_pattern_char_comparison`) were fixed to restore the crate gate; all are
semantics-identical.

**Not wired at that point:** no `Transport` implementation (the crawl's `Session` is the
natural one), no runner stage, no `/verify-secrets` route, nothing writes a verdict back
to `scan_secrets`. *All three landed later the same day — see the two entries below.* The
50-probe cap is in `verify_all`; concurrency (5) and the 250 ms provider gap are exported
as constants because they are the runner's obligation — the rules crate stays synchronous
so its tests never sleep.

### Phase 2 — verification wired end to end (2026-10-28)

The rules half grew the pieces that make it reachable:

- **The Supabase re-tag now runs in the engine.** `extract` upgrades a `jwt` whose decoded
  payload says `role: service_role` to `supabase_service_role_jwt`, critical, or medium
  when it came out of a base64 blob. `VERIFIABLE_BUT_UNREACHABLE` went from one entry to
  empty; the gate stays so the next verifier without a producer fails a test instead of
  sitting in the table looking like coverage. `RETAGGED_TYPES` names what the engine
  produces by upgrade rather than by a pattern row.
- **`Prober` is the transport** (`jsscan-crawl::probe`), and it needed two changes under
  it: a `Stage::Verify` profile in `jsscan-net` (certificates verified, no redirects, five
  seconds) and `Connection::send`/`Session::probe`, which keep a non-2xx body. **The crawl
  deliberately drops those bodies** because they are not page content; the verifier's
  decisive failure body *is* the 401/403 body, so the two want the same response for
  opposite reasons. A flag rather than a second reader keeps that visible.
- **The stage** (`jsscan-runner::verify`) builds candidates from stored rows — AWS pairs
  matched by source, context derived from `token_meta_json` and co-location, masked values
  skipped — calls the rules, and writes each verdict with `set_secret_verdict`, which
  promotes a live key to critical and keeps a rejected one's severity.
- **The runner reads `verify_secrets` back from the store** before the terminal status, so
  a toggle flipped while the scan is running wins over the launch snapshot, exactly as
  `runner.go` does. A verification failure is logged, never fatal: the findings are already
  stored.

**Divergences recorded, not smoothed:**

- **Redirects are not followed.** Go's `http.Client` follows up to ten. A followed redirect
  would move a probe to a host no allowlist saw, which is the SSRF the Discord check exists
  to prevent; a 3xx is reported as its status instead.
- **`ScanOptions` cannot turn verification on.** The switch lives in the scan row, which is
  where the toggle will write it; a scan created inline by `run_scan` has no way to set it
  until `POST /verify-secrets` exists.

**Test counts:** secrets 37 (was 34), runner 29 (11 of them new in this pass), crawl 162,
net 36, store 30. The new code is clippy-clean; the workspace-wide `-D warnings` gate is
still blocked by pre-existing items outside this change — dead code in `jsscan-enum`, an
unused import and an unnecessary `min` in `jsscan-crawl`, and two test lint items in
`jsscan-store`. Flagged, not swept.

### Phase 2 — the on-demand route (2026-10-28)

`POST /api/scans/{id}/verify-secrets` now exists, and it is the first mutation under
`/api/scans/{id}/`, so the dispatch in `scan_child` had to stop assuming GET.

The shape is Go's: `{scan, checked, verified, not_confirmed, rejected}`, where `rejected`
is kept as an alias for older clients. The counts come from one `GROUP BY`
(`secret_verdict_counts`), not from loading every row — the same reason Go replaced its
first version.

Two rules the handler keeps from Go:

- **The on-demand pass ignores the stored switch.** The button means "check now"; the
  switch means "check after every crawl". Conflating them would make the button do nothing
  until somebody toggled an unrelated option. `verify_scan_live` therefore skips
  `verify_if_requested`'s gate.
- **A failed pass is a 500, not an empty verdict set.** The caller asked for verdicts; if
  none could be written, saying `checked: 0` would look like "nothing to check".

`set_verify_secrets` landed alongside it for the crawl route that will call it: it edits
`options_json` in place, preserves unrelated options, and removes the key when switching
off so the stored JSON still round-trips like Go's `omitempty`.

**Tests:** server 28 (two new: the response shape with an unverifiable row, and
POST-only + 404), store 31 (the switch round-trip), runner 29.

### Phase 3 — nuclei, the decision half (2026-10-28)

`jsscan-nuclei` grew from the result shape to the whole planning layer: **28 tests** (7
before). What landed, and why each piece is load-bearing:

- **The template set** (`smart::select_templates_for_tech`). The fallback tags are the
  measured ones — `misconfiguration, default-login, auth-bypass, idor, rfi, ssrf` at
  ~1,366 requests per target — and the broad families (`cve`, `vuln`, `exposure`, `rce`,
  `sqli`, `xss`, `lfi`) are deliberately absent. The old set cost 12,978 requests per
  target, which put a 500-target pass twelve hours behind a fifteen-minute stage; a budget
  test pins both directions so nobody re-adds `cve` "for coverage".
- **Target prioritisation and structural dedupe.** Scoring is the Go table (web server 10,
  framework 15, root +20, API/admin +15 …); dedupe replaces dynamic segments with
  `{int}` / `{uuid}` / `{hash}` so one `/users/{int}` per host survives instead of every
  id a crawl found. **Divergence, recorded:** ties are broken by URL. Go's `sort.Slice`
  leaves them arbitrary, which makes two identical truncated passes differ.
- **The options and their argument vector.** Fixed order, tested against a full capture;
  `-l` for a file lands among the base flags exactly as Go builds it. **Divergence:** the
  `-var` list is sorted, because Go iterates a map and the order was never stable.
- **The driver** (`scan::scan_smart`). Grouping by the exact tag set, largest group first,
  the target cap applied after prioritisation, and the contract the Go fix exists for: **a
  cancelled pass returns its partial results with the reason**, and the coverage counters
  distinguish "found nothing" from "never got there". A group that fails to run is an
  error, not a completed group.

The binary is the seam: `scan_smart` takes the group runner as a closure, so all of the
above is tested without nuclei on PATH. Four tests mirror Go's partial-result suite,
including the pre-cancelled pass and the cut-short coverage counters.

**Not yet ported at that point:** the process spawn, `is_available`/`report_status`, the
runner stage (`runNucleiPass`/`runNuclei`), and `SaveNuclei` with its summary — all four
landed in the next entry below.

### Phase 3 — nuclei, the execution half (2026-10-28)

- **`process.rs`** spawns the engine with a watchdog. Three details are load-bearing: the
  child is a **process-group leader** so a cancel signals every template child (via
  `kill -9 -<pid>`, with a direct child kill as the fallback — the project forbids
  `unsafe`, so no `libc::kill`); **stdout is parsed as it arrives**, so a cut-short pass
  keeps what it printed; and **stderr is drained on its own thread**, because a noisy
  template would otherwise fill that pipe while the parent blocks on stdout. A cut-short
  pass returns `Ok` with partial findings and an error entry, matching Go's `Scan`.
- **`jsscan-runner::nuclei`** builds the target set from the scan's stored URLs (usable
  statuses, unverified API routes resolved against the host's TLS state, `alive_restricted`
  roots), runs the smart pass with the stage's tuning (cap 8, concurrency 10, rate 50,
  10 s timeout, 15-minute stage deadline), and lifts the cap and deadline when the scan
  says `unlimited`. Results collapse to one row per (template, host) with the raw match
  count kept.
- **`store::write::save_nuclei`** writes the summary and the rows in one transaction, and
  deletes the previous pass's rows — a template that no longer matches must disappear.
  `NucleiSummary` joined the model.

**The stage taught its own lesson.** Wiring the pass into `run_scan` made every runner test
take ten seconds and broke the supervisor's completion window, because nuclei *is*
installed on the development box. The fix is a process-level switch, off by default and
turned on by the server binary: the same seam Go keeps as `nucleiAvailable`, and the same
reason. A per-scan flag would have been wrong — Go runs the pass whenever the binary
exists.

**Still not ported:** per-scan `options.nuclei` overrides (the model keeps that blob
opaque) and the auth-config headers for the pass. Both are policy inputs, not stage
mechanics.

**Tests:** nuclei 36 (was 28), runner 34 (five new for target selection, collapsing, the
empty set and the host helper), store 31. Clippy clean on the touched files; the
workspace-wide gate still trips on the pre-existing items listed above.

### Phase 3 — auth-diff, the replay layer (2026-10-28)

The classifier was already ported. What landed now is everything that decides **what to
replay and how to confirm it**:

- **Prioritisation** (`Route`, `priority`, `prioritise`). Replayable means verified, a
  2xx/3xx status and a unique URL. Scoring happens **before** the cap, so an `/admin`
  route is never dropped for a route that happened to be verified earlier; an unlimited
  scan lifts the 60-route cap. Ties keep first-seen order, because Go's `sort.Slice` does
  not define one and two identical runs should not differ.
- **Body shaping** (`replay_payload`). A write replay sends the shape the extraction
  recorded, hydrated with typed placeholders — `{}` when no shape is known (which is what
  Go does), and *nothing* for a multipart body whose boundary cannot be invented.
- **Confirmation** (`same_shape`, `mutate_identifier`, `confirm`). A `potential_bac` is
  only promoted to `confirmed_idor` when a *different* identifier still answers with the
  same top-level keys and a body within 5%.
- **The create/read sweep** (`strongest_created_identifier`, `substitute_identifier`,
  `create_read_sweep`). Create as A, read back as A, then read as B. The object exists
  because the sweep made it, where a mutated id might not exist at all. Stats count
  attempts, confirmations and walls separately — "every read refused" is a result, not
  silence.

The runner changed with it. Targets come from the store (a rescan skips pages it already
crawled but the comparison should still cover them), the pre-fetched lookup is gone — the
confirmation asks for a URL the sweep only learns at runtime — and the old path issued up
to five requests per target because it re-asked for statuses the classifier already had.
It is two now, plus one confirmation.

**Behaviour change the tests caught:** an endpoint whose fake answers 200 for *any* URL now
reports `confirmed_idor`, not `potential_bac`, because the mutated identifier still
answered. That is what Go's confirmation does; the test was asserting the old shortcut.

**Limits, named:** the scan's injected fetch is GET-only, so a write route's replay returns
`None` and the sweep cannot create anything yet — the module is ready for a method-capable
fetch. `internal/auth` (form login, token refresh) is untouched, and a token that expires
mid-scan still turns the second half anonymous-versus-anonymous.

**Tests:** crawl 170 (12 new: prioritisation, payload shaping, identifier choice and
substitution, the sweep's confirm/wall/identifierless outcomes), runner 34.

### On "finish all the phases"
Not achievable in one loop. Phases 4–9 are roughly 30,000 lines of Go: crawl, enum,
evidence, VDP, nuclei, auth, render, the server, netvapt, cutover. Each phase needs its
own read-measure-port-gate cycle, and the three gates so far each needed a correction
that only the measurement found. The loop's honest cadence is one module per iteration,
with the phase log as the handoff.

## Running a gate

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
./scripts/parity.sh 0 <left.db> <right.db> [--tables ...] [--ignore ...]
```

## Wave 1 — ledger, one gate, route parity (2026-10-29)

The cutover program starts with the instrument rather than a module. `scripts/port-ledger.sh`
prints every Go package's size, the crate that owns it and that crate's size, ending with
`routes: go=65 registered`. `scripts/rust-gate.sh` runs fmt, clippy (`-D warnings`), the
workspace tests and — given two stores — the store parity gate, printing one PASS/FAIL line
per stage. `scripts/parity-routes.sh` sends the same GET to the Go oracle and the Rust server,
each on its own store copy, and prints `ok`/`DIFF`/`missing` per route.

Adopting the workspace under version control exposed two things the lints had been missing:
`members` was a glob plus five duplicate entries, and `jsscan-server` never inherited
`[lints] workspace = true`, so it escaped clippy entirely. Both are fixed, and clippy is now
clean workspace-wide — including the pre-existing items in `jsscan-jsparse` (a `contains`
form), `jsscan-policy` (a collapsible match), `jsscan-runner` (eight items) and
`jsscan-server` (two `Error::other` forms and a function declared after its test module).

The route gate's first run on a fixture store measured the gap exactly: 38 GET routes in the
Go source, 0 identical, 38 missing. It also flagged two divergences that are not missing
routes — Rust's `/api/health` adds a `version` key Go does not send, and Rust's 404 envelope
adds `path`. Both are Wave 3 work; the gate stays strict because an approximate gate hides
the drift the port exists to avoid.

The gate kills the `cargo run` child, not only cargo: a server that outlives its gate holds
the port and makes the next run lie. `JSSCAN_PARITY_KEEP=1` keeps the work directory for a
post-mortem, and `JSSCAN_ADDR` lets the server listen somewhere other than 8080 so the gate
can run beside the operator's dashboard.

## Wave 45 — the live probe pipeline (2026-10-30)

`live::Check` is the last big stage in the pipeline, and it is now the same orchestration Go
runs. `jsscan-live` gained `check()` — `Check`, `probeOne`, `resolveHost`, `finalise` and the
tech-hint extractor, over injected transports — and the runner wires it twice:

- **Production** (`jsscan_runner::live::enable_live_full_check(true)`, armed by the server
  binary, the same process-level switch the nuclei stage uses): DNS answered over the two DoH
  endpoints with the system resolver as the outage fallback; one guarded socket per probe with
  the `Live` profile (no redirect followed, HTTP/1.1 only, `Connection: close`, the body capped
  at the wildcard's 4 KiB window); TLS validity decided from the chain the probe already holds,
  against the webpki roots; the full TLS analyzer (version, cipher, ALPN, certificate chain,
  `client_config_sha256`, `server_hello_sha256`, JA4S from the recorded server flight) on alive
  hosts and open TLS ports; the alternative-port sweep with its budget; takeover opinions with
  the DoH quorum; the ECH pass, capped at 100 alive hosts, eight at a time.
- **Adapted** (tests and library callers): the caller's `resolve` and `fetch` closures answer
  for DNS and HTTP, the optional halves are absent, and the rows carry no `tls_info`, `cname`,
  `dns_records`, `open_ports` or takeover fields. An absent field, never a guessed one. Both
  paths run the same `check` orchestration — the tests exercise the code production runs.

With it came the pieces the pipeline needed: `jsscan-net` answers CNAME, MX, TXT and NS over
DoH (`parse_named_records` keeps owner names and reads compressed rdata against the whole
message, because a CNAME target is usually a pointer); `jsscan-crawl` exposes the peer
certificate chain through the session (`probe_with_certs`) and gained `tls_analyze` — the
`AnalyzeTLS` port, including Go's `pkix.Name.String()` rendering, over `x509-parser` (the
workspace's first DER reader; Go uses its stdlib). The store gained `warnings()` so the
stage can merge its warnings into the scan row, and the runner emits `host_live` JSONL frames
and per-host probing progress the way Go's runner does.

Four divergences, all recorded where the code can see them: **resolution is DoH-first** (Go
resolves through the system resolver; a DoH NXDOMAIN is a classified answer, and the fallback
covers a resolver outage — the price is that `/etc/hosts` is not consulted on the primary
path); **the takeover quorum needs no second lookup** (both DoH endpoints must already agree
on NXDOMAIN, which is exactly the quorum Go wires separately); **rustls cannot handshake below
TLS 1.2**, so a host serving only TLS 1.0 records a handshake error where Go's analyzer reads
its certificate; and **`client_config_sha256` hashes this client's offer** (protocol range,
cipher list, ALPN) — the same constant-self-identifier semantics, a different constant. The
analyzer offers no ALPN, so the server's own choice is what the row records.

Measured: the sweep is green — `cargo fmt`, `clippy -D warnings`, `cargo test --workspace`,
822 tests. What the tests do not prove: the production probe path has no value gate, because
it needs live targets. The first real scan from the Rust server is the gate for the DoH
resolver, the TLS analyzer and the sweep — record its host rows against a Go scan of the same
estate when one exists.

## Wave 46 — every button on the dashboard (2026-10-31)

The audit ran the operator's own instruments against the Rust server: the stress API suite
(the rig's every route, happy and error path, on the rig's synthetic store), the dashboard
smoke (the real served app.js in a DOM), and the CDP clicker (a real browser walking every
view and clicking every control). The first stress run measured **110/115**; five failures,
each real, each fixed:

- **Header names went on the wire lower-cased.** Go canonicalises (`Cache-Control`), and a
  client that dict-looks-up the canonical name saw nothing. The writer now emits canonical
  MIME names, and **HEAD is answered by the GET handler with the body suppressed** — Go's
  mux behaviour, which this router refused with a 405.
- **A finished scan could be resumed.** Go's runner only resumes `stopped`/`cancelled` and
  refuses work for a scan that is already running; the queue now carries the same gates
  (409, the reason in words).
- **The server did not read `--policy`** — the policy pen wrote to the default path no
  matter what the launcher passed. The Go flags (`--policy`, `--addr`, `--data` positional)
  are honoured now, so one launcher works against either binary.
- **`POST /api/scans/{id}/replay` did not exist.** Ported with its transport: the replay
  sends the scan's verified routes and replayable parameter rows through a **loopback
  proxy** (`jsscan-crawl::proxy` — absolute-URI requests for http targets, CONNECT tunnels
  for https), 200 requests capped, skips explained in words, the scan's own credentials
  riding along. `only_verified` accepted and ignored, the contract unchanged.
- **`GET /api/vdp/{domain}` answered 501 for any domain without a stored record** — the
  Authorization tab's first click on a new domain failed. The VDP live half is ported
  (`jsscan-vdp::live`): security.txt with clearsigned bodies unwrapped, the five platform
  scope dumps with relation matching and per-dump health, policy documents with markdown
  twins, the bounded own-site probe with its robots.txt respect, and the record verdict.
  The lookup runs on a miss or `refresh=1`, stores, and answers — the tab works against a
  domain nobody has scanned before.

After the fixes: **115/115** API checks, the smoke's every view renders, and the clicker's
browser run sits at parity with the oracle — the same three timing-sensitive flows fail
identically against the Go server in this WSL+chromium environment (194/197 Rust, 193/196
Go; the recorded full pass, 171/171, was the operator's Windows+Edge rig). Those three are
the clicker instrument's fixed sleeps racing an async render, not server behaviour, and
they fail for the oracle exactly as they fail for the port.

With the replay and VDP live rows closed, what remains from the port's own table: the crawl
extras (cross-host external scripts, GraphQL introspection probe), form login with token
refresh, the two CLIs, the enum fabrication rules, Pi model listing, the unexercised store
differential, and the cutover.

### Wave 45 verified end to end (2026-10-31)

The verification battery, and what it found:

- **The value gate the wave said it still needed ran.** A bounded scan of `example.com`
  (25-request cap, nuclei off) through the Rust server queue produced a complete host row:
  `alive`, HTTP 200, `tls_valid: true` against the webpki roots, both A records and the AAAA
  from the DoH resolver, the response hash over the probe's own bytes, and the `cloudflare`
  tech hint from the live response. The sweep, the takeover opinion, the TLS analyzer and the
  ECH pass all ran inside a real scan for the first time.
- **The first live run found a defect the tests could not**: `tls_valid_for` built its
  verifier through `WebPkiServerVerifier::builder`, which reads the process-default crypto
  provider — and the workspace compiles two (`ring` and `aws-lc-rs`), so the first probe
  thread panicked and the scan hung at `probing`. The production prober was the only caller,
  so no unit test ever executed it. The fix names the provider, the same decision
  `client_config` already makes, and the regression test would have caught the panic.
- **The /export value comparison against the Go oracle found three drifts on the estate's
  largest scan, all fixed**: the export's URL rows now carry the `markUnscannedURLs` verdict
  (168,955 rows now byte-identical); the full-scan `url_scope` computes over the marked rows
  the way Go's `urlScopeStats` does — including its quirk that `route_candidate_rows` is
  never filled on this path (the shell read keeps the honest SQL summary); and the row
  serializers honour Go's `omitempty` for `body_shape`/`endpoint`/`http_method` and print a
  whole float the way Go does (`entropy: 6`, not `6.0`). After the fixes: URLs, params,
  hosts, names, both scope objects value-identical; the only remaining export difference is
  the 17 secret contexts carrying the invalid-UTF-8 sequences Phase 1 recorded as a
  deliberate non-goal (Go keeps the raw bytes, the lossy read replaces them with U+FFFD).
  Rust's export is ~2× slower on the largest scan (14s vs 7s); measured, not chased.
- **The Go oracle caveat**: the working tree carries ~800 lines of uncommitted Go work in
  the live area, and the Go binary built from it wrote **zero host rows** for the same
  example.com scan twice (status `done`, no warnings, 0 names with a quiet source, and a
  35k-name anubis flood with the default sources). Go's own tests pass, so the read surface
  the gates compare is sound; the live-row comparison needs a Go-side answer before it can
  be the parity instrument the ledger wants.

The network scanner verified separately: the `netprobe` helper builds and answers
`--interfaces`; `/api/m/netvapt/interfaces` measures through it; the run refusals hold
(`/22../32`, RFC1918-only, `iface is required`); and a /32 run of this machine's own address
walks the whole lifecycle to a typed permission error (`CAP_NET_RAW` — the documented
`setcap` setup step, which needs the operator's sudo). The raw-socket send itself is the
one thing this environment cannot grant.

### Wave 46 follow-up 2: the LAN module made whole (2026-10-31)

The operator's live use of the Network Recon page surfaced four defects and two UX gaps,
all fixed and verified in a real browser against the real estate:

- **The helper resolver hid the deployed binary.** `./bin/netprobe` was sent through a
  PATH-directory walk, which joins it under every PATH directory and never checks the
  working directory — the LAN module's interface list came back empty with the helper
  sitting in `bin/`. Path-carrying candidates are now checked directly (CWD/repo-relative),
  the repo build output (`netprobe/target/release/netprobe`) is a real candidate, and the
  deployment location is `bin/netprobe`.
- **Deleting a run that was still probing removed the rows but left the probe alive and
  the per-network in-flight slot claimed** — the next Start on that network was refused.
  The probe takes an operator cancellation switch (watchdog polls at 100 ms, kills the
  helper, the run is stamped `cancelled · stopped by operator`), DELETE sets it, waits for
  the worker to unwind, then removes the rows — so the slot is released before the delete
  answers. Verified live: delete mid-run, immediate re-POST on the same network succeeds.
- **Batch deletion** in the runs list: per-row checkboxes, select-all, a live count, and
  Delete selected (sequential kills, per-run failures named in a toast). Verified in the
  browser: 8 runs → 6.
- **os_hint was never derived in routed mode.** The decode merge dropped the TTL every SYN
  reply carries. It now takes the first reply's TTL per host through the existing TTL
  ladder — verified on a real routed scan of the operator's LAN: 17 of 17 devices
  classified (Linux/Unix at TTL 63, Windows at 127). MAC, vendor and mDNS/NBNS names are
  honestly empty in routed mode (ARP and link-local multicast do not cross a router) — the
  run view now says so when it applies. Reverse DNS measured: NXDOMAIN on this resolver for
  the LAN's own gateway — recorded, not built.
- **Navigation wiring**: "Scan again" on the run detail (re-POSTs the same target, interface
  and mode, opens the new run), a "← Network Recon" back link above it, the header
  tool-switcher now tracking the module whose page is open (including the first-boot sync
  after the registry answers — the smoke caught the minimal-DOM throw), and the header's
  Network Recon link hiding on the Tools landing where the tool cards are the navigation.

Also improved: the helper's permission error names the binary that actually ran (a setcap
on the wrong candidate path was a silent no-op), and its deployment + capability grant
(`sudo setcap cap_net_raw,cap_net_admin=eip bin/netprobe`) is the one operator step for
real discoveries.

### Wave 46 follow-up 3: routed runs now fill MAC and vendor (2026-10-31)

The routed run's empty MAC and vendor columns had one untried source: the Windows host on
the far side of the WSL tunnel **ARPs every target during the SYN sweep** — its own ARP
cache holds the real addresses the run cannot see. The netvapt run worker now enriches the
outcome through WSL interop: `arp.exe -a` parsed locale-independently (an IPv4 followed by a
17-character hex-dash token; interface headers and multicast group memberships — the low bit
of the first MAC octet — filtered), the MAC filled with source `win-arp`, and the vendor
resolved through `data/oui.txt` (40,426 IEEE entries, the csv reduced to the two-field form
the helper's own `--oui-file` reads). Verified on a real routed scan of the operator's LAN:
**18 of 19 MACs and 17 of 19 vendors** (TP-Link switches, Intel laptops, Foxconn boards) —
the one empty row never entered the Windows cache, and stays honest. On a plain Linux
deployment the interop gate makes this a no-op and the columns stay empty. The status note
in the run view was corrected to match: it now speaks only of the MAC/vendor emptiness, the
OS hint being TTL-derived.

### Wave 46 retested, and the improvements it left behind (2026-10-31)

The full battery re-ran after the wave: **844 workspace tests**, clippy and fmt clean, the
mutation gate identical, the route gate 33/34 with 0 differing (the `missing` line is the
gate's own export timeout — measured below), the stress API suite **115/115**, the
dashboard smoke green, the CDP clicker **214/214**, the example.com end-to-end scan healthy
(alive, TLS valid, both address families, the cloudflare hint), and the netvapt battery
green to the CAP_NET_RAW boundary.

Two measurement corrections and one instrument repair came out of it:

- **The export "slowness" was the debug build.** Release Rust serves the largest scan's
  113 MB export in **3.3 s; Go takes 7.4 s**. The port is more than twice as fast where it
  was reported twice as slow — the earlier number compared a debug binary against an
  optimised Go build.
- **`jsscan-policy`'s test gap is closed.** The Go suite transcribed (`go_suite.rs`): the
  tier-0 noise families and their immunities, tier-A public-by-design, and the pairing rule
  that keeps an unpaired GA4-lookalike classified. The transcription passing unchanged is
  parity evidence of its own.
- **The clicker instrument was broken three ways, and now runs green on both servers.**
  Its flows predated the multi-module shell (`#/` is the Tools landing; the launch form
  lives at `#/scan`); three flows raced async renders with fixed sleeps; and the walk
  clicked the scan page's **Crawl (unlimited)** button, queuing a real re-run whose live
  stage marks every seeded host dead (fixture.test does not resolve) — which is why the
  URI-search flow afterwards found an empty in-scope list. The instrument now waits for
  controls instead of sleeping, targets the current routes, and skips the destructive
  lifecycle controls the flows exercise deliberately. Both servers pass identically; the
  same clicker still fails the same three flows against Go without these fixes, which is
  how the drift was traced to the instrument rather than the port.

### Wave 46 follow-up: the LAN module's empty fields, fixed and explained (2026-10-31)

The operator's first real routed discovery came back with mostly-empty device rows, and the
investigation split the emptiness into what is fixable and what is physics:

- **OS hint was a real bug — fixed.** The decode merge dropped the TTL that every SYN reply
  carries, so `os_hint` was never derived. It now takes the first reply's TTL per host and
  fills the hint through the existing TTL ladder. Verified on a real routed scan of the
  operator's LAN: **17 of 17 devices** classified (Linux/Unix at TTL 63, Windows at 127).
- **Routed mode cannot see MAC, vendor or broadcast-discovered names** — ARP and
  mDNS/NBNS are link-local, and a routed probe's only L2 peer is the gateway. The run view
  now says so when it applies (routed run, no MACs recorded), instead of leaving empty
  columns unexplained. Reverse DNS was measured and has no yield on this resolver
  (NXDOMAIN for the LAN's own gateway) — recorded, not built.
- **Vendor lookup needs an OUI file** (`--oui-file` on the helper; the server does not yet
  pass one) — and it only applies to on-link runs, where ARP sees real MACs. Recorded as a
  roadmap item with that scope.

Also fixed while wiring the same view: the "Scan again" button, the "← Network Recon" back
link, the header tool-switcher now tracking the open module (with the first-boot sync and
the minimal-DOM guard the smoke caught), and delete-while-running (probe cancellation +
kill-and-delete with the in-flight slot released before the delete answers) with batch
deletion in the runs list.

## Wave 48 — the automated flow survives a restart, and its scope gates hold (2026-11-04)

- **A restart reconciles what it killed.** `recover_interrupted_net_runs` marks a
  `queued`/`running` net run `cancelled` with the reason, beside the scan and safe-check
  recoveries already in `main.rs`; `resume_interrupted_chains` restarts the safe-check
  chain for an engagement whose authorisation is on record and which still holds unrun
  safe hypotheses. Both run before the listener binds, so a resumed worker cannot race a
  request that starts the same chain. An unauthorised engagement stays parked.
- **The attachment gate covers every engine.** `attached_to` used to run only for the
  built-in helper, so nmap/RustScan/Naabu could enumerate any private CIDR from any
  interface — the one CIDR path that skipped `PrefixOnInterface`. The interface list is
  now resolved once and every target is checked for every engine (`routed` is the
  explicit exception). `jsscan_netvapt::interfaces()` returns its failure instead of an
  empty list, so a missing helper reads as "helper not built", not "no such interface".
- **The in-flight guard compares prefixes, not spellings.** `192.168.1.0/24` and
  `192.168.1.5/32` conflict now; disjoint segments still run together.
- **A delete cannot orphan rows.** Delete waits for the worker to unregister (its last
  row is written first); on timeout it answers 409 instead of deleting under a live
  writer, and the worker re-checks the run row before persisting.
- **An auto-flow failure is visible.** If engagement creation or the first assess fails,
  the note rides the finished run's `error` field instead of stopping in the server log.
- **A thread that cannot start strands nothing.** The probe worker, the auto-assessment
  thread and the safe-check worker are spawned through `Builder`; a failure releases the
  segment claim, clears the `ASSESS_ACTIVE` marker and is recorded, instead of leaving a
  queued run or a permanent 409.
- **The module is split.** `netvapt_module.rs` keeps the handlers, run lifecycle and
  guard (~1,190 lines); `netvapt_module/engines.rs` owns the nmap/RustScan/Naabu runners
  and their parsers, and `netvapt_module/enrich.rs` owns the Windows ARP/OUI/PTR pass.
  Move only: `profiles` stays reachable as `netvapt_module::profiles`, pinned by the
  existing router tests.
- **TLS identity travels end to end.** The helper already read the certificate; `Found`
  now carries subject/issuer/not-after, the service event carries them as optional v1
  fields, both decoders merge them onto the port, and both stores persist them.
  `not_after` is RFC3339 from the DER timestamp (a local civil-date formatter, no new
  dependency).
- **An interrupted safe check is requeued.** `recover_interrupted_checks` resets
  `running` to `none` (the audit row keeps the attempt), so the resumed chain retries it;
  `spawn_chain_worker` distinguishes started / already running / failed, so a spawn
  failure is a 500 instead of a permanent 409.
- **On-link runs skip the Windows ARP/OUI pass** (`enrich_routed_hosts(hosts, routed)`);
  the bounded PTR batch still runs for both.
- **Go netvapt parity.** Restart recovery, the prefix-overlap guard, stop/delete
  cancellation and the service/TLS/identity port fields are mirrored in
  `internal/netvapt`, `internal/platform` and `cmd/serve`. The engagement flow stays
  Rust-only by decision; the dashboard shows the interfaces error and retries one 409
  delete.
- **Release keeps `panic = "abort"`.** Unwinding past the single SQLite writer would
  leave the connection in an unknown transaction state, which is worse than a restart;
  startup reconciliation already turns the interrupted run into `error`/`cancelled`.
  `main` installs a panic hook before abort, and netprobe now states `panic = "abort"`
  explicitly. Debug tests never exercise abort semantics.
- **A store-differential gate exists.** `scripts/parity-fixture.sh` seeds two scans with
  the stress fixture, copies the store, runs both servers, and compares every id-scoped
  read and export by value through `harness/tests/stress/reads.py`; CI runs it beside the
  extended mutation gate (the scheduler PATCH is read back). Its first run found three
  real gaps, fixed here: `params?all=1` serialises the store rows (occurrences/value_kind),
  auth-diff rows carry `scan_id` and omit empty `note`/`second_id`, and the exported
  options carry `knowledge_version`. `/api/modules` is deliberately excluded — the two
  descriptors describe different route sets.

Pins: `overlapping_networks_are_recognised_in_both_directions`,
`overlapping_networks_cannot_run_at_once`,
`a_run_interrupted_by_a_restart_is_cancelled_not_left_running`,
`a_second_port_event_carries_the_certificate_identity`,
`TestDecodeEventsMergesServiceCertificateAndIdentity`,
`recover_interrupted_checks_requeues_running_rows`,
`a_chain_resumes_only_on_a_pending_safe_check`, `TestRecoverInterruptedNetRuns`.

## Wave 47 — the VAPT flow runs itself (2026-11-04)

The operator's ask: the discovery-to-assessment flow should not need a button between
"scan finished" and "findings on screen". The flow is now:

**discovery run completes → engagement auto-created with hypotheses compiled → assess
gates and seeds on the request thread → the safe-check chain runs in a background worker
→ the engagement page polls live progress.**

- **`create_for_run`** — engagement creation extracted from the HTTP handler so the
  discovery-completion path (after `set_net_run_status(run_id, "done")`) can auto-create
  without an operator request. The run row records the `engagement_id`.
- **`assess` is two-phase.** The false-positive gate, dismissal and follow-up seeding run
  synchronously (fast, no network) and the request answers 202 with the counts. The
  best-first safe-check chain moved to a background worker with its own 100-check budget
  — 25+ checks at 20 s each no longer hold the HTTP connection for minutes.
- **The authorisation gate is where it belongs.** The first end-to-end run burned the
  chain's whole budget on 403 refusals: the auto-created engagement has no recorded
  authorisation, and `run_check` refuses every check until one exists — by design. The
  chain now refuses to even start: an unauthorised assess parks the engagement in
  `awaiting_authorization` (visible in the API and the UI), and recording the
  authorisation (`POST /engagements/{id}/authorization`) is what starts it. A
  double-start is a 409 (an `ASSESS_ACTIVE` set guards the worker), and the UI's lab-mode
  stamp records the authorisation the moment the operator opens the page.
- **Progress is observable.** The chain worker tracks `{phase, tested, findings, failed}`
  per engagement; the detail response carries `assess_progress`, and the page shows a
  live line ("Automated assess running: N checked · M finding(s)") that refreshes once on
  completion. A page opened on a finished engagement cannot loop on its own refresh.
- **Verified on the live LAN, before and after.** A routed /24 probe that found 0 hosts
  (the laptop had left that subnet — the scanner answered honestly) produced a correct
  empty engagement; a probe on the current LAN found 2 hosts, auto-created an engagement
  with **212 hypotheses** (21 dismissed by the gate), and after the authorisation stamp
  the chain produced **high findings on its own**: anonymous SMB sessions accepted on both
  hosts and SMB signing not required on the gateway. A second engagement's chain,
  watched in the browser, showed the progress line ticking while nmap deep checks ran.
- **Suite state**: `cargo test --workspace` green, clippy `-D warnings` clean, dashboard
  smoke all green. The stress UI harness reports 25/32 on this host — all 7 failures are
  `ERR_CONNECTION_REFUSED` at the scan-creation step (enumeration toolchain saturating
  the WSL NAT path while a VAPT chain runs nmap concurrently), reproducible on a server
  binary that predates every wave-47 change; the smoke suite that does not create scans
  passes clean.

## Wave 44 — the archived-bundle pass (2026-10-29)

When a scan opts in, the public archive is asked for the bundles the site used to serve. The
captures are fetched and analysed like any other code: URL row sourced `wayback-archive`,
secrets, parameters, routes, and the body-shape findings. A removed bundle is where a stale key
and a retired endpoint still live, and it is the one source that cannot be reached from the
live site.

The option travels with the scan: `POST /api/scans` honours `archived_bundles`, and a resume
follows the stored value rather than defaulting off. Bounded at 200 listed captures and 25
fetched bodies per scan; a failed listing is a warning, not a failed scan.

The row says `wayback-archive` as its source, so a capture is never mistaken for a live page,
and carries the mimetype the CDX index stated plus the body's own SHA-256.

## Wave 43 — inline scripts on a page (2026-10-29)

A page's inline `<script>` blocks are code the browser runs, and they often hold the
application's own API calls. The body was already scanned as text for secrets; this reads the
scripts for routes, parameters and module bindings, attributed to the page that served them.
At most fifty blocks per page.

That closes the last parse-shaped stage. The pipeline now reads: every fetched body for
secrets, headers/cookies/body shape for signals, JavaScript for routes and parameters, module
graphs for bindings, source maps for original code, config paths nothing links to, lazy
chunks, inline scripts, WASM string tables, and the probe's fingerprint-selected extras.

Still open in the pipeline itself: the active GraphQL introspection probe, the archived-bundle
pass, and the cross-host external-script pass (a recorded divergence — external scripts are
recorded as candidates, not fetched).

## Wave 42 — WebAssembly string tables (2026-10-29)

A WASM module's data section is a string table: endpoint paths and, occasionally, a provider
key. The text scanner cannot see them, so the printable runs are extracted and scanned, with
the runs that look like an endpoint recorded as unverified route candidates.

The typed detectors only — no entropy family. Over an arbitrary binary's strings the generic
family is noise: every opcode run looks random, while a real key in wasm carries a provider
prefix. That needed a new public entry point (`extract_typed`) because the engine had the
switch internally and no way to ask for it.

Budgets are per module: 2,000 strings read, 200 routes recorded. A bare file (`/app.wasm`) is
not an endpoint, and the magic (`\0asm`) is the only marker — a content type would be a guess
about a body we already have.

**Divergence recorded:** Go enqueues the discovered route strings so the crawl fetches them.
This records them as candidates; the verifier is what asks.

## Wave 41 — path parameters from route templates (2026-10-29)

`/api/users/:id` and `/api/users/{id}` are now stored as `path` parameters, with the containing
template as the endpoint and the verb taken from a router-style declaration in the same file
(`router.get("/users/:id", …)`). An undeclared template leaves the verb empty rather than
guessing one — the active verifier learns the rest.

The placeholder pattern is the reference one, including its boundary rule: a `:id` at the end
of a literal is **not** a path parameter, because the reference expression requires `/` or `}`
after the name. My first test expected otherwise and failed; the test was wrong, not the port.

The supervisor test's completion wait was raised from two seconds to twenty. The pipeline now
runs the probe and chunk passes after the crawl, so a fixed short wait became a race under a
loaded test runner rather than a check.

## Wave 40 — GraphQL operations as parameters (2026-10-29)

A bundle's GraphQL operations are now stored as `graphql` parameters: the operation name, the
endpoint the same file names, POST as the transport, the declared variables in the body shape
and `application/json` as the content type.

Three details are ported rather than approximated:

- **The endpoint comes from a quoted literal in the same file** — never guessed from the
  operation name. An operation with no endpoint is kept **unbound**, which is the same
  distinction the other parameter types make.
- **The shape is `{"query":"GetUser","variables":{id,filters}}`**, built from the declaration
  list, capped at ten variables and deduplicated.
- **Path-style arguments inside the operation body are not modelled** — the declared variable
  list is what a replay request actually carries at this level.

**Not ported:** the active introspection probe (`ProbeGraphQL`: `__typename` detection,
introspection query, APQ probe, typo suggestions) and the schema-derived parameters it
produces. That needs its own request budget and is a network stage, not a parse.

## Wave 39 — the chunks a bundle loads lazily (2026-10-29)

Webpack chunk manifests, chunk maps and Vite asset/dynamic-import paths are read from every
bundle the crawl fetches, and the chunk files are fetched and analysed after the crawl: URL
row, secrets, signals, routes, parameters. That is where a feature's own API calls live, and a
crawl that stops at the entry bundle never sees them.

A `__webpack_require__.e(5)` names an id with no path. It is counted as
`webpack-chunk:5` and never turned into a guessed URL — a placeholder is honest, an invented
path spends a request on nothing and records a row that cannot be true.

**Divergence, recorded:** Go enqueues chunks into the crawl, so a chunk can name further
chunks and its links are followed. This follows one level, bounded at 200 chunks per scan.
Same bodies, same analysis, fewer follow-on edges.

## Wave 38 — the original code a source map carries (2026-10-29)

A map's `sourcesContent` is unminified code the bundle never contained: `import`/`export` and
`fetch("/api/…")` survive there where the bundle has `a`, `b`, `c`. The stage now reads it for
everything the other stages read from a normal body — secrets, routes, parameters, module
bindings — and attributes each finding to the original file, not to the map: the map is where
the bytes travelled, the original is where the code lives.

The map's `names` are persisted too (`scan_source_names`, capped at 5,000 per map, deduped by
the table's key), so the source-names tab is populated by a Rust scan for the first time.

Reachable originals (a source the map names but does not embed) are fetched once after the
crawl, under the same same-host and robots checks as the map itself, and analysed the same
way. **Divergence, recorded:** Go enqueues those as crawl items so they can also yield
follow-on links; this fetches and scans them once. Same URLs, same scope checks, fewer
follow-on edges.

## Wave 37 — module bindings (2026-10-29)

The scan resolves one-hop export→import bindings from the modules it fetched: which exported
symbol an importer actually uses. Ported from `internal/crawl/module_binding.go`, including
the regex set for ESM (`export const/function/class`, `export {}`, `export default`,
`module.exports`, `exports.x`, `Object.defineProperty`, webpack's `__webpack_require__.d`) and
CommonJS (`require`, destructured require, member require).

Resolution is deliberately small: only same-host relative or absolute imports bind, because a
package name is not a module the crawl fetched. An extension is not stated by the import, so
`.js/.ts/.tsx/.jsx/.mjs/.cjs` and `/index.*` candidates are tried after the literal path. The
bindings are stored with the module's own host, source URL and the referring URL; they persist
even when a run stopped early, because a binding is a fact the module stated.

**Still missing:** extraction from source-map original sources (Go reads the unminified code
there, where `import`/`export` survive minification). The bundle path works today; the
original-source path does not.

## Wave 36 — the config-path probe (2026-10-29)

The scan asks each host for the config and secret files nothing links to — 47 base paths, plus
a stack's own set when the root page's headers or body name it. Bounded at 64 per host and
600 per scan; a plain host pays for the base list only.

Only a **200** is recorded. A 404 on `/.env` is not a finding, and writing four hundred misses
per scan into the URI table would bury the pages that matter. A served body goes through the
same analysis as any fetched page: URL row, secrets, signals, and route/parameter extraction
when it is JavaScript.

The root response is captured during the crawl (`RootFingerprints`, 200 hosts, 256 KiB each)
because the engine discards bodies and the root is the only response that carries the stack
fingerprint. That is a deliberate small retention, not a second HTTP client.

**Correction to an earlier note:** this module was listed as ported in wave 33's estimate. It
was not — the file did not exist in the crate. It exists now.

## Wave 35 — passive signals in the crawl (2026-10-29)

Every fetched response is now analysed for what its headers, cookies, WAF and body say. The
crate existed with its rules and tests; the stage was never joined, so a Rust scan's
`/findings` held only auth-diff and canary rows. That is fixed.

The stage runs on each response the crawl already holds, so it issues no request. Header
findings are **per host**: a missing HSTS header is a property of the host, and one page is
enough — the seen map is shared across the crawl, which is why the caller owns it rather than
the module. Rows are scored once (`signals::score`) before writing, as the Go emitter does.

Test coverage: a session cookie without `Secure`/`HttpOnly`/`SameSite` produces two rows, and
a second page of the same host adds nothing.

**Still missing from the pipeline:** the config probe, module exports, GraphQL introspection,
source-map scanning of the original code, and the archived-bundle pass.

## Wave 34 — parameter binding (2026-10-29)

The scan now stores the parameters a bundle's requests carry, bound to the call that names
them. Ported from the binder half of `internal/crawl/ast.go`, and the two Go tests were
transcribed rather than paraphrased — both passed on the first run, which is the strongest
evidence available offline that the tree walk agrees with jsluice on the cases that matter.

Three behaviours the regex pass could not have:

- **The options object is not the body.** `headers`, `method`, `credentials` and `body` stop
  being reported as body parameters, because the binder identifies the RequestInit object and
  reads its keys as options while the `body` value's keys become parameters.
- **The verb comes from the callee or the options.** `axios.post` says POST; `fetch` with
  `method: "POST"` says POST even though the callee does not.
- **The unbound pass is gated.** It runs only when the file produced no bound query at all,
  because minified one-letter variables otherwise dominate the list. A one-character name is
  dropped only when its value is a concatenation (`"?r="+e`); `?q=dsf` is a real parameter.

`value_kind` is a guess by design: the verifier hydrates a path template with a value of that
kind, and a wrong guess produces a miss rather than a false finding.

**Still missing from this stage:** GraphQL parameter extraction, path parameters from route
templates, and the webpack/Vite chunk enqueue.

## Wave 33 — routes from the application's own code (2026-10-29)

The scan now stores route candidates: every JavaScript body the crawl fetches is parsed for
request targets, and Next.js/Nuxt manifests and hydration payloads are read beside it. Each
row is written `unverified` — a bundle declares a route, the server confirms it — which is
what lets the URI table show candidates beside verified pages without claiming they answer.

The Next.js reader is gated on its manifest markers (`_buildManifest`, `_ssgManifest`,
`static/chunks/pages/`). Without the gate, an object key that happens to look like a path
would be recorded as a route; with it, an ordinary bundle contributes nothing. Hydration
payloads are a separate reader and bounded: at most three blobs, each 128 KiB, because a
pathological page must not hand extraction a giant string.

`RouteCandidate` already existed in `jsscan-jsparse` with its acceptance rules; what was
missing was the join. `jsscan-crawl` now depends on the parser crate for the Next.js shape
and the runner stores through one writer, deduped by `(url, kind)`.

**Not yet ported:** parameter binding (`extract_params.go`, 733 lines) and the chunk
enqueue — a manifest's chunk URLs are extracted but not yet queued for fetching.

## Wave 32 — the remaining passive sources (2026-10-29)

The scan's enumeration stage now runs six passive sources, up from four: `ct` (crt.sh) and
`certspotter` join hackertarget, wayback, anubis and urlscan, and `github-code` is wired for
the scans that carry a token.

`ct` is the highest-value source and the only one that works against a wildcarded domain: a
catch-all DNS record does not retroactively issue certificates. One certificate covers many
names, and crt.sh returns them newline-delimited inside `name_value`, so the lines are split
and kept as-is — dedupe and normalisation belong to the caller, and `*.` is information
about the certificate, not a name to tidy away.

`certspotter` is the second CT reader, not a duplicate of the first. crt.sh failed
repeatedly during the Go measurements (502, 429 and 404 in one session); two independent
readers mean an outage costs coverage rather than correctness.

`github-code` is selectable, never recommended. Without `JSSCAN_GITHUB_TOKEN` it returns
nothing and makes **no request**, because a missing credential is not a failure. One query
respects the ten-requests-a-minute budget, and only hostnames under the scan domain leave the
module — the snippet text never enters the pipeline.

A probe-path correction fell out of the tests: a helper path that does not exist now reports
`ERR_HELPER_MISSING`, the same as no helper at all. "Did not start" reads as a broken tool
and sends the operator to debug an installation that is simply absent.

## Wave 31 — evidence collection (2026-10-29)

`POST /api/scans/{id}/evidence/collect` runs the independent sources from Rust: OpenAPI
against the scan's responding in-scope hosts, and the passive sources (wayback, Common
Crawl, Cert Spotter, RapidDNS, urlscan, archived bundles) against the domain. The call is
synchronous and the rows are persisted before it answers, because the dashboard's spinner
is the only progress it shows.

The target's credentials go only to the target. Public sources keep a clean client, so a
scan's bearer token never leaves for a third party, and the archive pass runs only when the
source was asked for or the scan was created with `archived_bundles`.

Host selection is ported as it was: alive, responding, in-scope, not excluded; API-looking
names first (`api`, `swagger`, `graphql`, `docs`, …), then the rest, each sorted, capped at
25 for OpenAPI and 12 for public sources. Wayback queries run host by host with the archive's
own backoff — 429/503/504 and transport failures retry three times at 10s, 20s — because the
CDX API rate-limits wildcard queries.

The run is recorded even when nothing was found, so the tab can say "collected, nothing
found" rather than "never collected".

Mutation gate: fifteen requests, identical.

## Wave 30 — starting a LAN run (2026-10-29)

`POST /api/m/netvapt/runs` validates everything the helper would refuse — so a bad request is
a 400 here rather than a helper that exits after the operator has waited for a spawn — claims
one in-flight slot per network, stores a queued row, and runs the probe in a worker thread.

The budget is derived, not fixed: passive window + hosts × ports ÷ rate × 1.3 + 45 seconds,
capped at 25 minutes. A probe that outlives it is killed; a killed probe writes no `done`
event, so the run ends `cancelled` rather than empty. The watchdog checks a finished flag
before killing, because a pid that has already been reaped may belong to another process.

Still stated rather than faked: reverse DNS. The helper reports no hostnames and std exposes
no resolver API, so the field stays empty and the option is off. The alternative — a fake
reverse lookup — would put invented names in the device inventory.

Mutation gate: fourteen requests, identical, including the `iface is required` refusal.

## Wave 29 — the LAN module's read surface (2026-10-29)

The netvapt prefix answers from Rust: `/interfaces`, `/runs`, `/runs/{id}` and
`DELETE /runs/{id}`. A net run is not a scan — its tables are keyed by `run_id` and the scan
delete cascade cannot reach them — so the module owns its own read and its own cascade.

Interfaces are measured, not guessed. The server cannot call `getifaddrs` without libc, and
the port forbids `unsafe`, so the raw-socket helper answers `--interfaces` with one
`name<TAB>ip<TAB>prefixlen` line per address; the scoping rules stay in `jsscan-netvapt`,
which already owned them. Only private IPv4 becomes a target, a prefix wider than /22 is
offered as its /24, and a loopback or public address contributes nothing.

The stored timestamp keeps nanoseconds; the view reports whole seconds, as `time.RFC3339`.
A host with no answering ports carries `null`, matching the Go view's nil slice.

Route gate on the estate: **32/34 identical, 1 deferred, 0 differing**. The two "missing"
lines are the export and report routes, which time out identically on both sides for the
estate's largest scan.

## Wave 28 — the tools report (2026-10-29)

`/api/tools` now answers from the Rust server: the registry of external enumerators, the Kali
apt tools that have no `ToolSpec`, nuclei's availability and parsed version, the passive and
recommended lists, and per-source reliability read from the scans that recorded it.

Availability is measured. `subfinder-json` is the same executable in JSON mode, so the lookup
uses the binary and the label stays the provenance. A binary that is installed but not on PATH
is reported as `found_elsewhere` rather than missing — a Go install lands in `$GOPATH/bin`,
which a default shell does not have on PATH, and "missing" there reads as a broken install.
A platform with no known install command says so instead of inventing a package name.

Reliability is `verified`-style honest: a source that returned zero names still ran, and a
source that errored is counted as both run and failed, so the dashboard can stop pre-checking
it. Unreadable `enum_json` rows contribute nothing rather than a false failure.

The route gate compares the whole body against the Go server on the same machine and the same
estate copy: **30/31 identical, 4 deferred, 0 differing**. The one "missing" line is the
export route, which times out identically on both sides for the estate's largest scan.

## Wave 24 — the scan lifecycle (2026-10-29)

`POST /cancel` and `/stop` flip a per-scan token the worker owns; the pipeline ends as
`stopped` with its partial data rather than failing, and a row that claims to be running with
no token behind it — a restart, or a queued row — is force-stopped, because a stop for work
that is not happening must not be reported as one. `/resume`, `/rescan` and `/crawl` queue a
fresh run from the stored scan, seeded from alive hosts with the apex as the fallback.

The pipeline takes its cancellation token instead of building a throwaway one, and the queue
keeps one token per running scan. The stop is checked at a stage boundary, so the partial
data is persisted before the status changes. The mutation gate is twelve requests, identical,
including the 409 text for a scan that is not running.

## Wave 23 — the liveness stage (2026-10-29)

The runner probes the discovered names before it crawls and writes the host rows — the table
nothing wrote before, so a Rust scan had URLs, secrets and parameters but an empty Hosts tab.
The decisions are the Go stage's: resolves and answers either scheme is `alive`; resolves but
never answers is `no_http` with the transport reason rather than `dead`; does not resolve is
`dead`. A catch-all vhost is detected with one random subdomain probe before the estate, and a
matching response is `wildcard_clone` — without that rule every name looks live and the crawl
fetches hundreds of copies of one page.

The probes are charged against the scan's request cap, and the crawl is seeded from the alive
names, falling back to the given seeds when nothing resolves so a split-horizon target is not
silently skipped. The resolver is a parameter: a test cannot use the machine's DNS for a
`.test` name, and the first run of the suite proving that was the one that found it.

Not ported, and omitted rather than guessed: TTL, CNAME chains, the port sweep, TLS validity
and the tech-hint extractor. Those need a DNS client that reports record data and a
certificate verifier; an absent field is honest, a wrong one is not.

## Wave 22 — the diff (2026-10-29)

`GET /api/scans/{id}/diff?other=…` compares summaries the way Go does. That sentence
matters: the summary read does not load the URL, parameter or secret tables, so those arrays
are empty on this route by construction and Go marshals them as `null` — the port returns
`null` rather than an invented list. Hosts (with exclusions applied), tech hints and nuclei
rows are what the summary does carry.

Host changes report the TLS state as `valid`/`invalid`/`unknown`, because a nil pointer and a
false one are different facts. A host whose tech hints differ gets the added and removed
sets, not just the two lists. The route gate is 30/30 with 5 deferred — tools, the netvapt
module routes and the Go-only goroutine dump.

## Wave 20 — report and scope import (2026-10-29)

`GET /api/scans/{id}/report` renders the findings as markdown: estate-wide patterns first,
then one numbered section per finding with its verbatim evidence and the exact GET that
produced it, then delta rows as a closing changes list. Backticks in evidence are replaced so
a fence cannot be broken by the text inside it.

`POST /api/scans/{id}/scope` folds a published scope file onto the exclusions. `!` and
`out of scope:` lines are exclusions, `#` and blank lines are dropped, everything else is
counted as in-scope context. The import merges rather than replaces: the setters replace, and
exclusions typed by hand are user data a one-line import must not erase. The route gate is
27/27 with 8 deferred and the mutation gate has eight identical requests.

## Wave 19 — export (2026-10-29)

`GET /api/scans/{id}/export` answers every format Go does — full-scan JSON, eighteen text
views, the evidence bundle, OpenAPI 3.0.3 and Postman v2.1 from verified routes and parameter
rows — off a new full-scan composite: the shell header plus the row arrays and scope stats,
with empty arrays omitted where Go's `omitempty` drops them.

Value comparison on a real scan found two drifts the key gate could not: the export path must
normalise hosts' TLS records exactly as the tab routes do, and the nuclei row's field is
`template`, not `template_name`. Both fixed; JSON, names and OpenAPI exports of a real scan
match Go exactly.

## Wave 18 — the policy pen (2026-10-29)

`GET /api/policy/proposal` drafts from the stored authorisation record through
`jsscan-harnesspolicy`, with the estate scan count as context, and reports the policy path,
whether a record exists and whether a file is already there. The domain is normalised
through `jsscan-vdp`, so the spelling the operator typed matches the key the record was
stored under.

`POST /api/policy/approve` validates the (possibly edited) draft, refuses a domain that does
not match the request, writes atomically with one `.prev` generation, and answers the byte
count and the full sha256. A failed validation never clobbers the file. The policy path
defaults to Go's and is settable, which is what keeps a test from writing into the
repository. The route gate is 25/25 with 10 deferred.

## Wave 17 — delete and bulk delete (2026-10-29)

`DELETE /api/scans/{id}` removes the row through the existing fourteen-table cascade, and a
running scan answers 409 rather than deleting: the worker still owns rows the cascade would
pull out from under it. The queue now tracks the scans it is running for exactly that check,
which is also what the cancel and resume routes will need. `POST /api/scans/delete` reports
a per-id outcome — deleted ids in order, a skipped map carrying each reason — so one running
or missing scan cannot fail the batch.

The mutation gate grows to seven requests and stays identical; the GET gate is unchanged at
24/24 with 11 deferred.

## Wave 16 — the scope and schedule mutations (2026-10-29)

The first mutating routes answer: `POST`/`DELETE` on `/exclude` and `/exclude-urls`, and
`PATCH /schedule`, each returning the redacted shell. The paste parsers accept numbered
lists, bullets, bare hosts and full URLs; a lone integer or a dotless word is dropped rather
than guessed at, and URL patterns keep their path and lose their query. The writers replace
the list in one transaction, because the endpoint is "set" and merging belongs to the
scope-import route.

Two shape corrections came out of the new gate rather than from reading: an empty
`sources`/`tools` must serialise as `null` (Go has no `omitempty` on those fields), and the
shell must decode stored options through the model before re-encoding — a row written as
`{}` reads back as Go's full default shape. `host_summary.by_status` is now always present
for the same reason.

`scripts/parity-mutations.sh` is the new instrument: both servers on identical fresh stores,
the same requests in order, bodies compared by value. All five mutations are identical and
the GET gate stays 24/24. It is the first gate that can catch a mutation answering with the
wrong shell rather than merely the wrong status.

## Wave 15 — the streaming routes (2026-10-29)

The listener writes streams now: a chunked head, each frame chunk-encoded as it is
produced, and the terminating chunk even when the body errored — a client that never sees it
cannot tell a truncated stream from a finished one. `/events` subscribes before reading the
snapshot, because the reverse order loses the frame that lands between the two and a lost
terminal frame looks like a hung scan; it replays the persisted progress or a synthetic
terminal frame and closes on `done`. `/stream` replays the start, the stored names and the
alive hosts, then follows the hub and stays open after the terminal frame, matching Go.

Three socket-level tests pin the behaviour: terminal SSE with its terminating chunk, a 404
for an unknown scan instead of an opened stream, and the JSONL replay. The route-parity gate
still excludes these two, because it compares complete bodies and a stream does not have
one.

What remains is the mutating routes — twenty-three of them, from create/cancel/stop/resume
through exclude, crawl, render, replay, evidence, policy approve and the netvapt five — each
with Go's body shape and status codes. Then the cutover.

## Wave 14 — the progress hub (2026-10-29)

`jsscan-runner::hub` ports the platform hub: per-scan SSE and JSONL subscriber lists behind
one lock, subscriptions that unsubscribe on drop, and publish that prunes dead receivers.
Its `Publisher` writes a non-terminal frame at most once a second — the store has one writer,
and a progress UPDATE competes with the crawl's batch writer — while a terminal frame always
writes and clears the throttle. The pipeline emits an opening frame before the crawl and a
summary frame before the terminal one, and the queue publishes the terminal frame on failure
because it is the layer that knows the run was a job.

Two differences are deliberate. Go bounds each subscriber's channel and evicts the oldest
frame; the Rust channel is unbounded, because losing the newest progress frame is the worse
failure for a dashboard and a closed socket prunes its subscription on the next publish. And
only one layer publishes the terminal frame: the pipeline's failure paths do not, so a
subscriber is not closed twice.

The server owns the hub the queue publishes into, so a scan started through the API is the
same scan a reader is watching. The SSE and JSONL routes still need a streaming response —
the current listener writes a complete body with a length — and that listener change is the
next unit.

## Wave 13 — live, the decision layer (2026-10-29)

`jsscan-live` carries the liveness vocabulary and the takeover check: the eight statuses, the
host and result shapes, host normalisation that refuses a wildcard pattern or a bracketed
IPv6 address, the wildcard-clone rules (every address inside the profile; a response
matching on hash or within two percent of the profile's length at the same status), typed
failure classes with the exact reason strings, and the takeover set.

The 32 provider signatures are generated from the Go literal by a script rather than
retyped — `defaults.rs` says so at the top and carries a "regenerate, do not edit" note.
Claimability is derived from the non-claimable list, never read from a fingerprint file, and
a reload replaces the set atomically with a sha256 revision when the file names none. A
failed reload leaves the previous set armed.

`check_takeover` takes the target's state from the caller instead of resolving: the DNS
opinion, including the quorum, belongs to the caller, and the Go suite's central case — a
transient failure is not NXDOMAIN — becomes a property of the caller's answer. The global
set is locked in the tests as well as the code, because the first run showed a reload test
replacing signatures under a check running beside it.

`Check` and the probe pipeline are not ported: they need a client whose caps and dialer the
runner owns. The ledger now reports **zero missing packages**; what remains is integration —
the runner lifecycle, the mutating routes and streams, and the cutover.

## Wave 12 — netvapt, scope and decoding (2026-10-29)

`jsscan-netvapt` carries the LAN tool's two boundaries and its protocol. Scope is narrower
than netguard's and in the opposite direction: RFC1918 only, /22../32, masked, with /31 and
/32 allowed because "check this one device" is a legitimate question. A coarse interface
prefix narrows to the /24 containing the address, so a container network's /16 still offers
a usable target. Decoding folds the helper's JSONL into one record per device, merging by
IP, sorting ports and hosts numerically; unknown event types are skipped, a truncated final
line is a cancelled run's tail, and a permission refusal becomes a typed error the route can
turn into a setup instruction.

Every pure Go test is transcribed: the merge/order fixture, the truncated tail, the
wrong-version refusal, the permission mapping, the CIDR table, the host-count edges and the
scannable-prefix table with its public and loopback refusals.

`Probe` (process spawn and group kill), interface enumeration and reverse DNS are not
ported: `std` cannot enumerate interfaces without `unsafe` or shelling out, and those three
are the run lifecycle the routes own. The ledger is down to one missing package: live.

## Wave 11 — auth, the stateful half (2026-10-29)

`jsscan-auth` carries the operator's session config and cookie state: the four config types
with Go's JSON names and omitempty behaviour (`interval` stays nanoseconds and defaults to
fifteen minutes, as `time.Duration` does), the cookie jar with upsert on (name, domain,
path), domain matching with the leading dot stripped, path-prefix matching and Secure only
over https, plus `header_pairs`, `cookie_header`, `extract_csrf` and `lookup_json_path`.

Go keeps a `cookiejar.Jar` and a flat list beside it; the port keeps one store and applies
the same matching rules to both, which is what the flat list existed for. The tests pin the
security-relevant rules — a configured cookie is only sent to a matching host, a Secure
cookie never travels over plain HTTP, and the jar is authoritative over a body regex when
both carry a CSRF token.

`ApplyToClient`, the 401 round-tripper, `Login`/`Perform` and the token refresher are not
ported: they need a client whose caps, redirect policy and dialer the runner owns. The
ledger is down to two missing packages: live and netvapt.

## Wave 10 — the policy draft (2026-10-29)

`jsscan-harnesspolicy` drafts the file the Pi gate loads. The draft is not authorisation —
`build` renders a reviewable text, and only the operator's approve action writes it. It uses
the same `derive_host_scope` the runner applies, keeps the scanned domain out of `scope.out`
(an out entry covering the target would make every tool refuse the scan the policy
describes), and names the provenance of every line: platform scope, derived scope, or the
estate default. The note list records every decision the reader cannot see — entries outside
the domain, entries that cover the target, a programme that only covers a parent, and the
cap.

`parse` defaults absent scope arrays to empty, `validate` mirrors the extension's field
checks, and `write` is atomic with one `.prev` generation; a failed validation never
clobbers the file. Twelve Go tests are transcribed, including the upstox probe-page case,
which exercises the vdp miner through the draft and expects exactly the seven out-of-scope
domains the live stage derived — the draft and the scan agreeing is the point.

The ledger is down to three missing packages: auth, live, netvapt.

## Wave 9 — vdp, the scope layer (2026-10-29)

`jsscan-vdp` carries the record model with Go's JSON shape and the machine-readable host
scope: operator link first, then structured platform assets, then host tokens mined from
scope-shaped lines of the stored policy documents. The safety property is the whole point —
every derived pattern can only remove hosts; an over-broad in-scope pattern merely fails to
exclude, and nothing a record says can widen traffic. `classify_hosts` keeps the scan target
itself and hosts outside the domain, and excludes by out-pattern, environment label, or
absence from a non-empty in-scope set. The miner takes tokens only from code spans and line
heads under a scope heading, and an out-of-scope environment category adds the standard
non-production labels.

The ported tests pin the properties that matter: the target is never excluded, out-of-scope
wins over in-scope, environment labels match whole tokens (`devops` is not `dev`), prose
outside a scope section is not scope, an operator link that derives nothing falls back to
nothing rather than to another document, and a served probe page is mined like a policy.

`htmlToText` uses the `html-escape` crate for entity decoding where Go uses its full table;
an obscure numeric entity could differ, and a value comparison on a live record is the check
that would show it. `Lookup`, the dump loaders, the probe and the fetchers are not ported:
they take a client whose caps and robots handling the caller owns, and they land with the
VDP route. The ledger is down to four missing packages: auth, harnesspolicy, live, netvapt.

## Wave 8 — render (2026-10-29)

`jsscan-render` ports the browser pass and the canary search. `find` honours
`JSSCAN_BROWSER` (checked as a readable file), then the usual binaries on PATH, then the
Windows install paths WSL2 can reach. `render` runs headless Chrome with `--dump-dom`, a
temporary profile, an 8 MiB output cap and a per-URL deadline, and returns partial DOM when
the deadline fires — a page that never answered and a page that had nothing in it are
different facts. Canary hits carry a ±100-byte snippet and a structural context
(`text node of <div>`, `attribute <img>`, `script body`, `template content`, `textarea`,
`style body`).

The Go kill signals the process group through `syscall.Kill`. Rust cannot do that without
`unsafe`, which the workspace forbids, so the group is signalled with the `kill` utility and
a negative pid. The timeout test proves the deadline preempts a hanging stub browser.

The ledger is down to five missing packages: auth, harnesspolicy, live, netvapt and vdp.

## Wave 7 — the agent's model choice (2026-10-29)

`jsscan-pimodel` reads and writes the Pi agent's three files: `settings.json` (provider and
model), `models.json` (provider entries) and `auth.json` (keys, mode 0600). It carries the
provider table with Go's notes — including the one that matters, that a remote provider
sends verbatim credentials off the machine — plus `current`, `key`, `apply`, `env_var_for`
and `dir`. Writes are a temporary sibling plus a rename, and the key never enters the
world-readable file.

All six Go tests are transcribed, including the one that asserts a local provider's existing
`models.json` entry survives an apply: Pi's built-in ollama points at localhost, which inside
WSL is WSL, so replacing it would silently break local models.

`ListModels` and the ollama discovery are not ported: they need an HTTP client and a live
endpoint, and their only consumer is the agent model route. The ledger is down to six
missing packages.

## Wave 6 — signals, passive half (2026-10-29)

`jsscan-signals` ports the analyzers that turn bytes the pipeline already holds into
findings: header, cookie, JWT, JavaScript (DOM sinks, jQuery/attribute/navigation sinks,
origin-unchecked message listeners, prototype-pollution shapes, with runtime/HMR
demotion), leak files, OpenAPI, GraphQL, WAF fingerprinting and blast-radius notes, plus
the scorer, the sort, the host-level dedupe and the canary generator. Every passive case
in `signals_test.go` is transcribed as a Rust test.

Two shapes needed a decision. Headers are `Vec<(String, String)>` rather than a typed
map: the crawler already produces pairs, Go hands the analyzers `http.Header`, and a
struct would bind the crate to one HTTP implementation. OpenAPI and GraphQL iterate in
`BTreeMap` order — Go iterates a map, so its 200/100 cap can truncate a different subset
between runs; deterministic order is an improvement, and the finding set is unchanged.

The active confirmers (`ConfirmReflection`, `ConfirmRedirect`, `ConfirmMiddlewareBypass`,
`ConfirmCORS`, `ConfirmCache`), the canary request helpers and the browser transport are
not ported. They need a client whose caps, redirect policy and dialer the caller owns, and
the caller is the runner, which does not exist yet — shipping network code with no
consumer and no way to pin its request shape would be the opposite of this port's method.
The ledger's missing-package count drops from eight to seven.

## Wave 5 — the aggregation reads (2026-10-29)

The Findings and Evidence tabs now answer as Go does, closing the last two store-only GET
routes. `collapse_findings` keeps one row per (kind, host, param, evidence) for `header`,
`cookie`, `jwt` and `waf`, annotating the URL count; `rollup_findings` produces one entry
per (kind, evidence) seen on at least three hosts, ordered by blast radius then score and
excluding `delta`. `load_findings_with_rollup` computes both from the same raw read, as Go
does — collapsing first would under-count a pattern that spans three hosts.

Evidence is the filtered, paged read with detail suppressed unless asked for, plus the
roll-up: source and kind maps, the verified split, unique path/operation/spec counts and
the collection history that separates "never collected" from "collected and found
nothing". `auth_configured` comes from the stored options, because a 401 means different
things with and without operator credentials.

The route gate is 24/24 with 11 deferred. A value comparison on the live estate matched Go
exactly for `/findings`, `/evidence` and `/evidence?detail=1&limit=5` — rollup, summary
maps and the omitted detail on the list read included.

## Wave 4 — the registry and the leaf crates (2026-10-29)

`jsscan-module` ports `internal/module`: the descriptor (wire field `home_href`), the
registry with Go's validation — URL-safe unique ids, a required category, at most one
default — and `base()` for the `/api/m/<id>` prefix. The server registers jsscan and
netvapt in Go's order and serves `/api/modules`; the response is value-identical to Go's,
not merely key-identical. The route gate is 22/22 with 13 deferred.

Three leaf crates landed with their behaviour pinned. `jsscan-astsink` classifies the five
sink buckets over a byte-offset window and keeps an object property's original case (the
Go code lowercases its context for matching but passes the original slice to the path
extractor; a first port that passed the lowercased text produced `apikey` where Go says
`apiKey`, which its own test caught). `jsscan-correlate` is the layer-1B join engine — the
funnel, bound endpoints, blast radius, unbound orphans and sink distribution — reading
through the store's read handle so it never sits on a summary path. `jsscan-brute` ports
the permutator, the wordlist combiner, hostname validity and the default list.

Three items did not move, and the reason is a dependency rather than an omission.
`harnesspolicy` takes `vdp.Record` and calls `DeriveHostScope`, `HasOperatorPolicy` and
`IsOperatorSource`, so it belongs with the vdp crate. `pimodel` is self-contained but only
consumed by the agent model route, so it moves with the agent wave. `brute`'s DNS
collector needs a resolver client, and `jsscan-net` carries the wire codec, not a
`Resolver` — the collector lands with enum, where the DNS client does. The ledger's
missing-package count drops from twelve to eight.

## Wave 3 — the shell and the read surface (2026-10-29)

The Rust server now serves the dashboard Go embeds, from the same three files
(`include_bytes!` on `cmd/serve/ui/*`), with `{{BUILD}}` replaced by the same SHA-256 build
stamp (path, NUL, data, NUL in walk order; first twelve hex characters) and
`Cache-Control: no-store`. `/scan/{id}` and `/history` serve the shell as well,
`/assets/*` serves the directory, and the bare prefix redirects. The route table is Go's
registered surface, one entry per path; a path the router does not know answers Go's
`ServeMux` text 404 instead of an invented JSON envelope.

Read routes ported: scan list (bare array, `?domain=`), the shell, URLs (host grouping by
default, `group=url`, filter and sort validation, paging), params, secrets, hosts, names
(`q`/`limit`/`offset`, `total` versus `matched`), nuclei, authdiff, TLS, fingerprint,
module-exports, source-names, VDP list and the stored VDP get, and the agent event log.

The shell is built as JSON rather than through a struct: it carries four stored summaries
(`enum`, `live`, `crawl`, `nuclei`) that the Go reader decodes and re-encodes, and the port
passes them through, recomputing the crawl route count from the rows as Go does. On a real
44k-URL scan the shell's values match Go path for path.

**Measurement.** The route gate reports 21/21 identical with 14 deferred routes, on a
fixture and on a copy of the live estate. Three lessons came from the instruments, not the
port: the gate was pointing Go at `-data $work` while the copy was `$work/go.db` (every
scan route looked wrong); `cargo run` rebuilt inside the readiness window (every Rust
route looked missing); and comparing top-level keys hid row-level drift. A separate value
comparison found three real differences the key gate could not see — Go normalises null TLS
arrays to `[]` and folds `ja3`/`ja3s` (now `jsscan_core::tlsinfo`), a nil nuclei slice is
`null`, and `/params` sends a lean nine-field row with a rendered skeleton rather than the
stored row. All three are fixed and the value comparison is clean.

Deferred, each with an owner: findings and evidence (rollups, wave 8), export and report
(wave 9), diff (wave 10), tools (6), modules (4), netvapt (12), policy proposal (10), agent
state/model (11), debug/goroutines (no Rust equivalent). The deferred list is a file the
gate reads; a route is never silently tolerated.

## Wave 2 — store completion (2026-10-29)

Four modules on the existing `Store` close the tables the platform already writes:
`agent` (insert with the 5,000-row prune, the newest window returned oldest-first, clear
one session), `vdp` (byte-identical record round-trip, upsert by domain, list without
bodies), `netvapt` (runs/hosts/ports with their own cascade, terminal stamping, the routed
flag) and `schedule` (`scheduled_at`, the options-preserving monitor rewrite, the
50k-capped crawl frontier). `FrontierItem` gained serde derives so the captured queue
round-trips in the Go wire shape; `jsscan-store` now depends on `jsscan-crawl` for that
type, mirroring `internal/platform` importing `internal/crawl`.

Two pins the wave owns already existed and were checked rather than re-added: the
schema-derived cascade test (`every_table_with_a_scan_id_is_in_the_cascade`, 14 tables)
and the delete-covers-every-table test. One was missing and is new: reopening a store from
a main file plus a leftover `-wal`/`-shm` must find the newest commit — the SIGTERM state,
because the documented graceful path only listens for SIGINT.

Migration parity was measured on the live estate (858 MB, 21 tables): the Go server and the
Rust store each opened a copy of the same backup and `store-diff` reported no differences.
The first comparison — live copy versus Rust-migrated copy — did differ, and the difference
is real: the live file is one migration behind (no `net_runs.duration_ms`), so both
binaries add the column on open. Comparing the two migrations, not the live file against
one of them, is the check that means something.

The suite is 541 tests, fmt/clippy/tests green. Deferred: `cmd/triage/dossier.go` is an
operator CLI report, not a store primitive; it lands with the CLIs at cutover.

## Deviations from the plan (running list)

| # | Plan said | Reality | Action |
|---|---|---|---|
| 1 | Build on Windows and Linux in Phase 0 | no Rust on Windows | Linux-only gate; D8 note above |
| 2 | `rust-toolchain.toml` | no rustup | version pinned in this file |
| 3 | CI job builds both targets | no CI in repo | local gates only |
| 4 | `bins/*` workspace member | no bins yet | added in Phase 7 |

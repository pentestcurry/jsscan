# JS Scanner — project changelog and open gaps

Point-in-time record of what the tool does, what has been changed and why, and what is still
missing. Written so a fresh session can pick the work up without re-deriving it.

Read `AGENTS.md` first for the standing rules. This file is the long form.

---

## 1. What the tool is

Four-stage reconnaissance pipeline for authorised testing, plus a local dashboard.

1. **Enumerate** — passive sources (crt.sh/`ct`, certspotter, wayback, hackertarget, anubis,
   urlscan), external binaries (subfinder, subfinder-json, assetfinder, amass, findomain,
   plus Kali tools), optional DNS bruteforce/permutation, wildcard fingerprinting.
2. **Live probe** — concurrent HTTP/HTTPS check per name, tech hints, CNAME chain, takeover
   detection, TLS/JA3. Produces the `hosts` table and the alive/in-scope seed set.
3. **Crawl** — same-host spider with robots/sitemap entry, static-asset filtering, JS
   extraction (routes, params, secrets), source maps, webpack/Vite chunk resolution, GraphQL
   detection, active route verification. **Ends by running the nuclei pass.**
4. **Nuclei** — external `nuclei` binary, smart target selection and priority scoring.

Outputs per scan: names, hosts, URLs (by kind), parameters, secrets, nuclei findings, TLS.
The dashboard reads all of it over REST; SSE/JSONL stream the same data live.

## 2. Architecture notes worth knowing

- **Two DNS resolver abstractions** exist: `internal/dns.Resolver` and a duplicate
  `live.Resolver` (`live.go`). Both are `LookupHost` + `LookupCNAME` only; `internal/live`
  adds an optional `recordResolver` (MX/TXT/NS) used for the `dns_only` status.
- **jsluice needs cgo.** `crawl/jsroutes.go` is `//go:build cgo`; without cgo
  `jsroutes_nocgo.go` degrades route extraction to a string-literal regex. A plain build
  silently loses AST-quality routes.
- **SQLite is pure-Go** (`modernc.org/sqlite`) with DrvFS-aware pragmas: WAL is skipped on
  `/mnt/d` paths and it falls back to TRUNCATE journal (MEMORY only if the mount rejects
  TRUNCATE) + EXCLUSIVE locking. Note the skip keys on the literal open path — the standard
  `--data ./data` invocation is relative, so it bypasses the check and runs WAL straight on
  DrvFS (works in practice; left as-is, §3.36).
- **`Options` is the API-facing scan record** (`internal/platform/types.go`) persisted as
  `options_json`; the runner re-reads it from the store rather than from the request.
- The crawl's request/duration caps live in `internal/crawl/crawl.go`; mode depth/per-host
  caps in `internal/crawl/mode.go`; verification caps in `internal/crawl/verify_routes.go`.

---

## 3. Changes made (newest themes first)

### 3.0 Rust-only cutover (2026-12-05)

The Go tree is deleted. Rust is the only implementation: 26 crates, ~95k lines, both CLIs
(`jsscan-enum`, `jsscan-triage` in `crates/jsscan-cli`), the dashboard (UI now embedded from
`crates/jsscan-server/ui/`), and the store. What had to happen first:

- **Uncoupling.** UI copied from `cmd/serve/ui/` to `crates/jsscan-server/ui/` (sha256-verified
  identical) and the three `include_bytes!` paths repointed; the secrets bench corpus copied to
  `crates/jsscan-secrets/testdata/bench_self.csv` and all three references updated; the launcher's
  Go fallback (`USE_GO`/`go build ./cmd/serve`) removed — a missing Rust binary is now a hard error.
- **D1 (`live=false`) closed.** `ScanOptions.live` (manual `Default` keeps `true`, matching the
  wire default) plumbed from `Options.live` at both server construction sites; the pipeline ends
  after enumeration with Go's warning + done frame, no probe, no crawl.
- **D4 (auth-diff methods) closed.** The replay requester routes non-GET through the pipeline's
  existing POST transport (content-type merged once), so write-route replays are requests actually
  sent — the GET-only `None` guard is gone.
- **D14 (DNS bruteforce) closed.** `jsscan-brute::collect` ports Go's `DNSBruteforceSource.Collect`
  (wordlist combine or permutator, shuffle-cap 50k, 200-concurrent paced lookups, resolving names
  only) with the resolver injected; the pipeline runs it when the scan's sources name
  `dns-bruteforce`/`dns-bruteforce-perm`, through the guarded resolver.
- **Optimization.** Enum resolve + fabrication passes now resolve 8-concurrent in fixed chunks
  (was serial; Go's count) with identical counts/attribution; `Resolver` is now `Sync`.
- **Deletion.** `internal/`, `cmd/`, `go.mod`, `go.sum`, the stress seeder, and the research labeler
  removed (394 Go files, ~75.9k lines). The Go-oracle `scripts/parity-*.sh` family retired;
  `scripts/smoke.sh` boots the Rust server on a store copy and asserts the read surface.
  `scripts/parity.sh` (Rust tool runner) kept, paths updated.
- **Deliberately not adopted:** `/api/debug/goroutines` (a Go runtime dump; no Rust equivalent —
  still the one deferred route). D11 (sitemap `<LOC>` case) and D12 (DoH-first resolution) remain
  recorded Rust-better divergences from the Go oracle.
- **Verification:** full workspace tests green; release build green; smoke gate 7/7; dashboard
  healthy live (Secrets/Parameters tabs render, no loading flash). One pre-existing in-flight edit
  found along the way — the STS verifier's POST→GET conversion — got its stale test updated to the
  new contract rather than reverted.

### 3.1 Live probing and DNS verdicts (`internal/live`)

- **`dangling` status.** A name with no address but a CNAME whose target does not resolve is
  now `dangling` instead of `dead`, and the CNAME is retained. Previously `probeOne` returned
  `StatusDead` before the takeover check at `live.go:433` was reachable, so the one host class
  takeover detection exists for was thrown away.
- **`dns_only` status.** No address, but MX/TXT/NS records exist → live DNS entity, not dead.
- **DNS retried before a verdict.** Transient failures are retried; only a confirmed
  `IsNotFound` counts as nonexistent. Extra resolvers can be cross-checked via
  `Options.Resolvers` (stdlib `net.Resolver` with a custom dial — no new dependency).
- **Transport failures classified.** `httpProbe` now reports `refused` / `timeout` /
  `tls-error` / `reset` / `unreachable` instead of one generic string, and the `no_http`
  reason carries them per scheme. A browser-like User-Agent retry fires on timeout/reset.
- **Port sweep.** Hosts that resolve but answer neither 80 nor 443 get a bounded TCP sweep of
  common alternative ports; open ports are stored and a TLS handshake is attempted on TLS-ish
  ones. `Options.Deep` widens the set; the sweep is budgeted so a packet-dropping host cannot
  stall the stage.
- **Claimability.** `TakeoverSignature` gained `Claimable`, and **a record is only reported as
  a takeover when the target no longer resolves *and* the provider hostname is registrable by
  a third party.** CloudFront and friends are recorded as informational
  (`dangling`, provider set, `takeover_claimable: false`, no warning). The old CloudFront
  signature matched on status code alone, which flagged a live edge returning 403.

### 3.2 Persistence (`internal/platform`)

- **Fixed a silent data drop.** `runner.go` built `HostRow` from `live.Host` without copying
  `CNAME`, `TechHints`, `TakeoverProvider` or `TakeoverVulnerable`, so the store columns
  existed and were always written empty — no CNAME or tech hints in any export, and nuclei's
  tech-matched template selection always received an empty hint list.
- New persisted fields: `DNSRecords`, `OpenPorts`, `TakeoverClaimable`. Added with the
  idempotent `ALTER TABLE` pattern in `store_migrate.go` and wired through
  `store_hosts.go` (INSERT + SELECT) and `HostRow`.
- `TestStoreRoundTrip` extended to assert every one of those survives save → load.

### 3.3 Crawl budget accounting (`internal/crawl/crawl.go`) — important

**Already-crawled URLs were being charged against the current run's budgets**, three separate
ways, so every re-crawl started with less room than the last and eventually fetched nothing
while still reporting success:

1. `scheduled.Add(1)` per skip-list entry (the global request cap).
2. `hostState.scheduled` seeded from history (the per-host cap).
3. `len(recorded)` — which contains the skip list — compared against `MaxRequests`.

All three now count only what the current run does. `TestSkipListDoesNotConsumeRequestBudget`
seeds 60 history URLs against a 5-request budget and asserts the seed's JS is still fetched.

### 3.4 Scan options (`internal/platform`, `cmd/serve`)

- **`auto_crawl`** (`Options.AutoCrawl`). A seeded subdomain target, and any rescan, used to
  start the crawl automatically. `false` ends the scan after live probing instead. It
  persists on the scan record; the Advanced Options checkbox defaults to on.
- **`unlimited`** (`Options.Unlimited`). Lifts every ceiling that bounds **coverage**: the
  5,000-request cap, the 10-minute crawl duration, the aggregate 256 MiB response budget, the
  300 data-file fetch cap, the mode's depth and per-host limits, the route-verification caps
  (500/host, 5,000 total in Max), the 500-target nuclei cap, and the 15-minute nuclei stage
  timeout. It is authoritative — it overrides caps passed in rather than merely raising
  defaults. Two guards stay on purpose, because they bound memory not coverage: 1 MiB per
  response and the 20,000 route-candidate limit. Reachable three ways: the Advanced Options
  checkbox at scan creation, the **Unlimited** toggle on the URI crawl page (persists to the
  scan via `POST /api/scans/{id}/crawl`), or `unlimited: true` on the API.
- **Bulk delete**: `POST /api/scans/delete` with `{ids[]}` → `{deleted[], skipped{id:reason}}`.
  Running scans are skipped rather than failing the batch.

### 3.5 Nuclei targeting (`internal/platform/runner.go`)

- Nuclei used to receive only the URLs from *this* crawl. A re-crawl skips everything it has
  already crawled, so `res.URLs` came back empty and nuclei burned its full timeout on zero
  targets. It now targets the scan's whole in-scope URL set from the store, and the progress
  line reports the count (`starting nuclei scan over N target URL(s)`).
- Nuclei remains the **only** source of vulnerability findings. It runs at the tail of the
  crawl (`runner.go:455`) and is gated on `nuclei.IsAvailable()`; if the binary is missing,
  a scan completes with zero findings and looks successful.

### 3.6 Secrets (`internal/secrets`, `cmd/serve`)

- **Unmasked.** Values were masked at extraction (`maskSecret`) *before* storage, so the real
  value was unrecoverable from the store, the API, the stream and every export. Now stored
  verbatim. `TestExtractSecretsKeepsFullValue` fails if a `*` ever reappears in a value.
- **Row-pruning on re-fetch.** Masked rows written by the older release are dropped after a
  crawl re-fetches their URL, so the verbatim value replaces the placeholder. Deliberately
  scoped to re-fetched URLs — pruning wider would delete findings the crawl skips.
- **Secrets tab** on the scan page (count badge, severity filter, full value, entropy,
  confidence, source + line). There was previously no dashboard surface for secrets at all.
- **Plain-text exports**: `secrets` (all severities) added alongside `secrets-high`.

### 3.7 URI crawl page (`cmd/serve/ui/app.js`)

- **Paged in subdomains.** The listing used to page 100 *URL rows* while grouping by host
  client-side, so page 1 showed two subdomains out of hundreds. `GetURLPageByHostByID` pages
  in host units and returns every URL of the selected hosts. Sizes: 10/20/50/100/200/500/1000,
  default 10. Store clamp raised 200 → 2000.
- **Sort toggle**: `Subdomain ↑/↓`, `URI ↑/↓`, `Most URIs`, `Fewest URIs`. Applied **in SQL**
  so it orders the whole result set; the host direction always leads so groups stay
  contiguous (a URI sort therefore also reverses the group order).
- **The client used to re-sort groups alphabetically**, which silently undid `Subdomain ↓` and
  made the chips look dead. It now renders in the order the server returns.
- Unstyled markup fixed: `.danger`, `.hide-sm`, `.meta`, `.badge.takeover`, `.pi-*` palette
  internals, `.url-col`, `.theme-icon/.theme-text`.

### 3.8 Dashboard behaviour

- History: multi-select checkboxes, select-all, `Delete selected (N)`, per-row delete kept;
  fixes for re-rendering after a *failed* delete and for the missing busy state.
- Scan tab strip shows counts and disables Parameters/Secrets when nothing has been crawled.
- Exclusions: the URI page lists the complete host-exclusion set (was truncated to 8) with a
  scope summary (`total / in scope / hidden by scope`).
- Bulk-delete and export dropdowns list the new formats.
- `/assets/` now sends `Cache-Control: no-store`, so a rebuild can never be masked by a
  browser-cached `app.js` pairing new markup with old logic.
- Header brand mark aligned (the `JS` badge was offset by `vertical-align:-7px` inside a
  1.5 line-height inline anchor); button metric unified to 34px standard / 28px chips and peer
  groups made consistent (crawl modes all secondary, Delete destructive everywhere).

### 3.9 Crash fix (`internal/crawl/extract_params.go`)

`regexp.MustCompile` was called inside the request path with a `\1` backreference, which RE2
does not support — it panicked on the first fetch/axios body parsed, killing the process. Now
an alternation with one capture group per quoting style, compiled once. A `MustCompile` inside
a request path turns a typo into a remote crash; `extract_params_test.go` now exercises every
branch of that function.

### 3.10 Earlier phase (before this changelog)

Data/config file fetching (`.json`, `.xml`, `.yml`, `.log`, `.bak`, …) with a fetch cap;
inline `<script>` extraction; extra high-value secret detectors with the false-positive filter
scoped to the candidate value rather than the whole line; cookie-jar fix (`auth` sends
configured and captured cookies); `nuclei.MaxTargets` moved into `Options` so it round-trips
from the UI (was hardcoded and truncated to 100); auth headers passed to nuclei;
`alive_restricted` hosts retained as crawl seeds; soft-404 baselining in route verification.

### 3.11 Secret detection — Stage 1 of the approved plan (detector and bodies)

Analysis and the staged plan: `~/.commandcode/plans/hardcoded-secret-detection-staged.md`. Root
cause of "we are not finding hardcoded things" was three layers, not one; Stage 1 fixes the
detector and body-coverage layers.

- **Generic entropy detector** (`internal/secrets/secrets.go`) — the fix that matters most. Every
  generic pattern was keyword-anchored (`api_key\s*[:=]`, `secret_key\s*[:=]`, …), and only
  provider-prefixed patterns fired without a keyword, so a key whose identifier minification
  destroyed (`var n="…"`) matched nothing. Entropy was computed but only used to *label*
  confidence, never to *find*. Now a last-in-table generic entry matches any long quoted string
  and `validateHighEntropy` keeps it only if it is ≥20 chars, ≥4.0 Shannon entropy, has ≥2 of
  lowercase/uppercase/digits, and is not a path, URL, digit run, repeated character, or short hex.
  Capped at 200 per body, highest entropy first. Reported as `high_entropy_string`, severity
  `low`, so it lands in `secrets` but never in `secrets-high` (which filters high/critical —
  `handlers_data.go:199`). A value a specific pattern already named is not double-reported.
- **UUID rule made contextual.** It was a flat false-positive filter, which dropped real keys —
  Segment, PostHog and Algolia keys are UUID-shaped. Now kept when a keyword pattern captured it,
  dropped when bare (generic detector).
- **Entropy and confidence are persisted.** Both builders (`runner.go:352`, `toSecretRows`) left
  them unset, so the columns were always `0`/`''` and the Secrets tab showed blanks. The struct
  fields and both INSERTs already existed; only the builders needed fixing.
- **Whole HTML pages are scanned as text** (`crawl.go` page branch). Previously only inline
  `<script>` bodies were, so a key in `data-*`, a `<meta>` tag or a comment was invisible.
  Deliberately not routed through `scanJS`, since route/param extraction over markup is noise.
- **JS and HTML bodies get 8 MiB instead of 1 MiB** (`maxBodyBytesJS`, second read window in
  `fetch`). The old cap truncated bundles before extraction, so anything past the first megabyte
  was never scanned — and a token split by the cut failed to match silently.
- **Text judged by body, not only by content type** (`looksLikeText`, `normalize.go`). A config
  file served as `application/octet-stream` was fetched and then skipped without being read.
- Tests: `secrets_corpus_test.go` (planted corpus: unlabelled keys found; lowercase words, class
  lists, paths, URLs, digit runs and short hex rejected; provider patterns still fire; cap holds
  at exactly 200 and is entropy-ordered), `secret_markup_test.go` (key in a `data-api-key`
  attribute reaches `OnSecrets`), `secrets_persist_test.go` (entropy/confidence survive the
  store). One test failure was itself a finding: a `ghp_` token with 34 chars after the prefix
  missed the 36-char pattern and was caught by the generic detector instead — the exact gap this
  stage exists to close.

Stages 3–4 (cross-host scripts, base64 pass, and the re-traverse fix) are planned but not started.

### 3.12 Secret detection — Stage 2 of the approved plan (coverage)

- **robots.txt became optional** (`ignore_robots`, off by default). Deliberately separate from
  `unlimited`: lifting your own ceilings and ignoring the target's stated crawl policy are
  different decisions, and bundling them would have made the second one a side effect of the
  first. Implemented by skipping the rule *parse* (`crawl.go`, robots branch) so the rule set
  stays empty and `allowedByRobots` allows everything by construction — no bypass needed at its
  eleven call sites. Sitemap locations from robots.txt are still read. Plumbed end to end:
  `crawl.Options.IgnoreRobots`, `platform.Options.IgnoreRobots` (`ignore_robots`), a store setter,
  an optional field on the crawl POST, an Advanced Options checkbox and an **Ignore robots**
  toggle on the URI page. `SetUnlimited` was refactored onto a shared `setBoolOption`, which the
  two existing setters and Stage 3's third one now share.
- **Config-path probe** (`config_probe.go`): ~40 undocumented config/secret paths requested once
  per seeded host, because nothing links to them — no link, no sitemap entry, no script
  reference. Only 2xx responses are recorded; a miss costs one request and leaves no row. Rows
  carry source `config-probe`; `Counts["config_probe"]`/`["config_hit"]` and a warning line make
  the work visible.
- **Intermediate raised to depth 4 / 800 URLs per host** (was 3 / 300) — deep enough for JS
  bundled several directories down. Mild stays light by design; Max unchanged.

**Two design errors, both caught by an existing test rather than by review** — worth recording
because the failure mode was silent:

1. Probes enqueued at seed time were charged to the discovery request cap. On a cap of five, the
   probes filled it before the page's own script could be enqueued, so the script was refused and
   the crawl fetched *nothing but probes* while reporting success. `TestSkipListDoesNotConsume-
   RequestBudget` failed on exactly this — the same silent-success shape as the original skip-list
   bug it was written for.
2. Probes were still spending the per-host counters (`scheduled`, `st.fetched`) and the
   recorded-row cap. At 39 guesses per host that would have consumed most of a Mild host's 50-fetch
   allowance and pushed the recorded-row count to its cap, making the crawler refuse to record the
   pages it went out to find.

Fixed by making probes bypass all four discovery ceilings (request cap, per-host enqueue cap,
per-host fetch cap, recorded-row cap) while being bounded by their own two (`maxConfigProbesPerHost`
40, `maxConfigProbesPerRun` 600), and by giving them priority 99 so discovered content is always
fetched first. This is a deliberate deviation from the plan, which had probes respecting the global
request cap; the README documents the trade (a scan may issue up to 600 requests beyond its crawl
cap). The general lesson: a new source of requests has to be excluded from *every* existing budget
counter, not just the obvious one.

- Tests: `TestRobotsDisallowIsHonouredByDefault` (a disallowed script is not fetched at all),
  `TestIgnoreRobotsFetchesDisallowedScript` (the same crawl reaches it, and the key inside is
  reported), `TestConfigProbeRecordsOnlyServedDocuments` (one request per path, only the served
  path leaves a row, counts match).

### 3.13 Secret detection — Stage 3, and the aggregate-body-budget bug

**The budget bug first, because it mattered more than the stage's own features.** `fetch`
refunded the unread part of its byte claim with the wrong sign — `used.Add(claim - len(body))`
instead of `used.Add(len(body) - claim)` — so every fetch charged roughly a megabyte no matter
how small the body was. `reserve` had already added the claim, and the "refund" added it a
second time. Consequences: the 256 MiB aggregate ceiling was reached after **~256 fetches**
rather than 256 MiB of bodies; from then on `budget.reserve` returned 0, `fetch` returned false,
and every remaining URL was dropped **in silence** — no warning, no error, and the crawl still
finished and reported success with whatever it had managed to record first. That is the answer
to gap 6 (5,000 requests, 137 rows): the requests were made and the results discarded.

Fixed at both sites (the first window and the second window Stage 1 added). Pinned by
`TestByteBudgetChargesBytesReadNotRequestsMade`: 100 bodies of 1 KiB against a 4 MiB budget,
which fails at the *fifth* fetch under the old arithmetic. The bug was pre-existing, not
introduced by Stages 1–2 — it surfaced only because Stage 3's cap test tried to fetch 200
scripts and got 87. Worth remembering as a failure shape: silent truncation that looks like a
clean, complete scan.

- **Cross-host scripts, opt-in** (`fetch_external_scripts`, off by default). Discovery records
  cross-host `<script src>` URLs as candidates but never fetches them, deliberately: a
  page-controlled URL must not be able to send the crawler to a host of the page's choosing.
  With the flag on, a bounded follow-up pass runs *after* the crawl drains — the second lesson
  from the config-path probe: post-crawl work can be charged to the request cap safely, because
  discovery is already complete and can no longer be starved. Bounded by `maxExternalScripts`
  (200), paced per host via `waitHost`, robots respected when rules exist for that host, and the
  bodies go through the same `scanJS` as any other script — which meant hoisting `scanJS` out of
  `process` so both paths share one implementation. Third-party hosts land out of scope in the
  listing automatically, since scope is derived from the hosts table.
- **Base64 unwrapping.** `ExtractSecrets` was restructured around a `scanChunk` closure so the
  pattern table can run over decoded text as well as the raw chunk. A base64 run of 32+ chars is
  decoded and scanned **one level deep** if the result is at least 80% printable — which is what
  keeps a base64 image out, since binary fails the check. Decoded findings are labelled
  `(base64-decoded)` and capped at `medium`, because unwrapping obfuscation is not the same as
  finding a key in the clear and the two should not sort together in a triage list. This is the
  runtime-config case: `atob("<blob>")` leaves every pattern blind, because the key text does not
  exist in the file.
- **JSON-quoted keys were invisible to every keyword pattern** — found by Stage 3's own base64
  test, which planted `{"apiKey":"…"}`. The anchors were `(?:api[_-]?key|apikey)\s*[:=]`, which
  does not allow the quote JSON puts between key and colon; only the *unquoted* `apiKey: "…"`
  shape matched. This is the single most common shape for a leaked config file. Fixed across all
  35 keyword anchors by allowing `["']?` before the separator, with `TestJSONQuotedKeywordsAreFound`
  covering four of them.
- Tests: `TestExternalScriptsAreNotFetchedByDefault`, `TestExternalScriptsAreFetchedWhenEnabled`
  (the off-host key is reported only when enabled), `TestExternalScriptPassIsBounded` (210
  candidates → exactly 200 fetched). The cross-host tests needed a routing transport: `sameHost`
  compares hostnames only, so two httptest servers on 127.0.0.1 with different ports are the
  *same host*, and the off-host path was never exercised — the first version of the test passed
  for the wrong reason.
- Stage 4 (re-traverse) is the one left.

### 3.15 Detector quality: the grep test the user ran told us the truth

The natural follow-up to 3.13–3.14 was to verify findings against the bodies they claim to come
from, and the user's own `grep -c` against one reported URL came back empty. That negative led
somewhere valuable. Reading the stored 200-character context for the "critical" rows settled the
provenance of each finding before touching anything:

- **Both `aws_access_key_id` critical findings were false positives**, and the values *are*
  present in the files — as random characters inside base64 blobs (`…QCdAKIAqgCyALoAYABoAGAA…`).
  The pattern was case-insensitive, so any blob containing those letters manufactured a live key.
  Fixed by making the AKIA shape case-sensitive, which it should always have been: real AWS access
  key IDs are uppercase. Pinned by `TestAWSKeyShapeInsideBase64BlobIsNotAKey` (the exact live body
  as a test case) and `TestAWSKeyShapeStillReports`.
- **The Google key is real** — verbatim in the tv bundle, 114 KB fetched and re-grepped; its value
  contains `-`, which standard base64 cannot contain, so it is not blob noise. It was however
  stored twice under `api_key` and `google_api_key`, because the bare keyword matches inside the
  provider name. A provider-specific claim now outranks the bare keyword when the same value is
  claimed twice from a body (`isFallbackType`, also covering `secret_key`/*client_secret*), so one
  key is one finding. `TestProviderTypeWinsOverBareFallback`.
- **Both `password` findings were UI copy** stored under field names — a ternary
  (`"Hide password" : "Show password"`, reachable because 3.13's JSON-quoted-key change made the
  quote before the colon optional, which a ternary does all day) and an error-message map
  (`password:"Something went wrong. Please try again."`). The password family now validates its
  values: a credential seldom names itself or reads as prose. `TestPasswordPatternRejectsMessageCopy`.

Two honest notes. First, the user's single `curl` of `partner.upstox.com/index.68f42a73.js`
returned body without the string while a later fetch returns 200 with it present — cached or
rotated variant; the stored context proves what the crawler actually read, and the FP fix makes
the whole question moot for triage. Second, findings already in the store are not retroactively
re-evaluated: the upsert keeps old rows, so the two FP rows will sit in that scan until a fresh
scan or a new crawl under a corrected binary replaces them — worth remembering that detector
fixes apply forward, not backwards.

### 3.14 Secret detection — Stage 4: re-traverse, don't re-scan

Closes gap 1. A re-crawl of a scan used to fetch **nothing**: the runner handed the crawl its
existing URL set as a skip list, the skip list's first entry was always `robots.txt`, `enqueue`
refused it, `queued.Load() == 0` tripped the early return, and the crawl reported `urls: 0` with
whatever it found last time still sitting in the database. Newly deployed JS could not be
discovered by the one workflow a user actually repeats.

The two histories are now distinct, which is the core of it:

- **A re-crawl re-traverses.** The runner passes URL→body-hash pairs instead of a refusal list, so
  nothing is refused and the front door is open. Each fetched body is hashed and compared against
  the stored hash for that URL: equal ⇒ the body is **traversed but not analysed** — row refreshed,
  links and scripts still followed, the bodies behind them compared in turn; different, or not in
  the map at all ⇒ analysed in full. Identical bytes cannot yield new routes, params or secrets, so
  skipping the analysis loses nothing, while skipping the *fetch* is what made the old re-crawl
  blind. Deciding by URL alone cannot see a body that changed behind a stable URL, and that case is
  covered deliberately.
- **A resume still refuses.** Those URLs were fetched moments ago in the same run; re-fetching them
  is waste, and the resume path is what the old behaviour was always right for. Pinned by
  `TestResumeSemanticsStillRefuseKnownURLs`, which asserts the old shape (`urls: 0`) so it cannot
  come back as an unnoticed regression in the other direction.

Four pieces, one of which was the silent one:

- `fetch` now sets `BodyHash` for every body it returns (`crawl.go`), reusing the SHA-256 the
  soft-404 baseline already computes.
- **The runner dropped it.** The crawl's `URLRecord` → `platform.URLRow` conversion in the crawl's
  `OnURL` path never copied `BodyHash`, so a hash recorded by the crawler could not reach the
  column, and every re-crawl would have re-analysed everything forever while still *working*.
  A one-line omission with no visible symptom — the kind that only shows up as a cost.
- `Store.GetCrawlURLHashes` reads them back (rows with an empty hash are omitted, so a URL whose
  only history is hash-less counts as new and is analysed in full).
- `crawl.Options.SeenHashes`, plus the gate in `process`. Discovery is deliberately *outside* the
  gate: link and script extraction, chunk and source-map enqueues all still run for an unchanged
  body, because following references is exactly how the newly deployed bundle gets found.

Consequences worth noting:

- The config-path probes re-run on a re-crawl for the same reason the entry points do — they were
  always refused after the first run, so a `.env` deployed later was unreachable. They cost
  ≤40 requests per host, already bounded by their own counters.
- **The compare view's JS-change detection can now fire.** `diff.go` compares `body_hash` between
  two scans, but only ever saw empty hashes, so `JSContentChanged` could not be populated. It now
  gets real ones. (Its `calculateSimilarity`/`classifyJSChange` still run over hash *strings*,
  which is meaningless — noted, not fixed, since it is a separate concern.)
- The crawl summary reports `re_traversed` and `rescanned`, so "the scan found nothing new" is
  distinguishable from "the scan never looked".

- Tests: `TestReCrawlDiscoversNewlyDeployedScript` (the bug itself — a deploy adds a second bundle
  and the re-crawl finds the key inside it, while the unchanged bundle is re-fetched and not
  re-analysed), `TestReTraverseReAnalysesChangedBodyAtUnchangedURL` (same URL, new bytes),
  `TestReTraverseDoesNotReAnalyseUnchangedBodies`, `TestResumeSemanticsStillRefuseKnownURLs`, and
  `TestCrawlURLHashesRoundTrip` in `internal/platform` for the store path. The crawl tests use a
  `deployableTarget` whose files can be replaced between runs — the only way to test this, since
  the whole question is whether a second run notices a deploy.

---

### 3.16 Secrets detection — research-backed tier (context, word filter, config floor, public-by-design)

Three research documents (an academic-lit comparison CSV with SecretBench/PassFinder/
SecretHunter/SEAGULL/SecretScout summaries, a codex bug-bounty research file, and a
notebook LLM research report) were compared against the detector. Four portable methods were
missing; all of them are now in `internal/secrets` with zero new network requests, no new
dependencies, and no `crawl.go` changes (the filename hint is derived from `sourceURL`
inside `ExtractSecrets`, so both the JS and page/body call sites benefit automatically).

- **Common-word rejection (SecretBench `has_words`).** `containsCommonWord` checks a
  curated ~90-word list (substring match on the lowercased value — sample strings
  name themselves, `sAmPLEvaluE`) against generic entropy candidates and the new
  context detector. Escape hatch: entropy ≥ 5.0 keeps the value, since long random
  blobs get high entropy and should not be dropped for one word-shaped run.
  Placeholder list grew accordingly (`sample_key`, `notarealkey`, `replace_with`, …).
- **Context tier (PassFinder/SEAGULL lite + the codex AST cases).** Four new
  `claimless` detectors — they only report values no pattern above them claimed, so
  one value keeps exactly one type: `env_fallback_secret`
  (`process.env.X || "static"`), `sensitive_call_arg` (`jwt.sign(payload, "…")`,
  `createHmac(…, "…")`, `setSecret/setPassword/hashPassword`), `bearer_token`
  (inlined `Authorization: "Bearer …"`, the space defeats the old assignment
  pattern), and `credential_context_string` (keyword directly attached to an
  otherwise unnamed quoted literal, gated by `validContextValue` so placeholder/
  word-junk stays out). Plus `credential_in_url` for unquoted `?token=…` style URLs.
- **Public-by-design cap (notebook research).** Google/Maps/Firebase/YouTube keys and
  Sentry DSNs (`sentry_dsn` is a new pattern) are issued to browsers on purpose.
  They stay in the findings but cap at severity `low` (confidence `high`→`medium`)
  with a "(public-by-design: verify the provider's access restriction)" description,
  so the biggest known FP class stops dominating triage without deleting evidence.
- **Config-like filename floor (SecretHunter tier, crawl.go untouched).** A source
  URL whose last path segment contains `config|env|settings|cred|token|secret|
  private|backup` lowers the generic entropy floor from 4.0 to 3.5 and labels all
  its findings "(from config-like file)". Weak-but-real material in `.env`-style
  responses now surfaces; app.js remains unaffected.
- **In-URL note.** A literal appearing inside a URL on its own line gets
  "(value appears in a URL)" appended — triage-relevant for report writing.
- Tests: `internal/secrets/secrets_features_test.go` (junk rejected, real random
  kept, escape hatch, placeholder additions, env fallback, sign call, bearer,
  keyword-adjacent, claim-stealing regression, Google cap, Sentry DSN, config floor
  on/off pair, in-URL). Full suite green with `CGO_ENABLED=0`.
- Not adopted on purpose: live validation of found keys (never use findings against
  the target — recon-only stance), git-history scanning (no repo access in a web
  crawl), and PassFinder's neural model (the keyword/context tier covers the recall
  at a fraction of the cost).

---

### 3.17 Unlimited lifts the last guards, external-host allow-list, UI inputs, WSL note

- **Runtime pinned: Kali WSL only.** `CGO_ENABLED=0 go test ./...` (Windows) is a
  compile-only convenience; the real gate is `go test -race ./...` on WSL, with
  `-tags integration` where the data exists. Anything that writes state should live on the
  WSL filesystem, not DrvFS mounts (`D:\`-style paths): SQLite there has no WAL rollback and
  corrupts when the process is killed mid-write (see the recovery note below).
- **`unlimited` now lifts the two remaining guards plus the pass cap.** The per-file
  route-candidate guard (2,000, `jsroutes.go`/`jsroutes_nocgo.go`) and the run-level
  route guard (20,000, `crawl.go record()`) are skipped when `crawl.Options.Unlimited`
  is set — `extractJSRoutes` gained an `unlimited` parameter through both build variants,
  `crawl` passes its flag through `scanJS` and `record`. The per-source enumeration
  timeout (3 min, `enum.go`) is lifted via a new `enum.DiscoverOptions{Unlimited}`
  struct and `DiscoverWithProgressOpts`; `DiscoverWithProgress` stays as a wrapper, and
  the runner passes `Options.Unlimited` at both discovery call sites. The
  third-party pass cap (`maxExternalScripts = 200`) lifts the same way. Doc comments
  on `platform/types.go` and `crawl.Options.Unlimited` now state the lifted list;
  they previously documented the route guards as never lifted.
- **External-host allow-list.** New option `allowed_external_hosts` (scan-level JSON,
  `platform.Options.AllowedExternalHosts` → `crawl.Options.AllowedExternalHosts`):
  when the third-party pass is on and the list is non-empty, only cross-host scripts
  served from those hostnames are fetched — implemented as a filter at the head of
  `runExternalScriptPass`, so per-host pacing and counting are untouched. Empty list
  keeps the pass's original reach, so the flag's existing meaning does not change.
- **Dashboard inputs for the three API-only options** (`dns_resolvers`,
  `probe_ports`, `deep`) plus the new allow-list, in a "Live Probe Tuning" section of
  Advanced Options; `onStart` builds the same JSON field names the REST layer already
  decoded. Shared the previously-nuclei-local `splitCSV` helper; no server changes were
  needed because the whole request body already decoded into `platform.Options`.

- **SecretBench benchmark harness.** `scripts/fetch_secretbench.sh` clones the labelled
  dataset (arXiv:2303.06729) into gitignored `testdata/secretbench/`;
  `internal/secrets/secrets_bench_test.go` measures precision/recall of
  `ExtractSecrets` against the ground-truth labels and prints TP/FP/FN/TN plus the
  dataset categories behind every miss. Values are re-inserted into one fixed
  synthetic lexical context, so the measurement covers value-shape machinery — the
  harness documents that limitation itself. Skipped cleanly when the dataset is not
  downloaded; two hard-fail guards exist only for broken wiring (pipeline reports
  nothing / zero rows evaluated), never for bad scores. Meets the standing rule: the
  values are only read, never used against a provider.
- **Self-bench corpus (interim, no external data).** Because the labelled SecretBench
  table is gated behind contacting the authors, a maintained self-labelled corpus
  (`internal/secrets/testdata/bench_self.csv`, 51 rows) ships with the repo: every true
  row carries the exact JS shape of the detector class it represents (PEM headers,
  provider tokens, DB-URL passwords, JWT, env-fallback defaults, signing-call keys,
  in-URL credentials, service bodies), and 14 hard-noise rows are shapes the detector
  must reject (URLs, paths, source-map runs, class lists, digit/value runs, word and
  sample-key noise, short hex). `internal/secrets/secrets_selfbench_test.go` turns the
  corpus into a regression floor: precision ≥ 0.85, recall ≥ 0.90, with FP/FN rows
  printed per category on failure. First run measured precision 1.0 / recall 0.973,
  which caught a real gap: a bare `SG.<20>.<20+` SendGrid key is invisible to both the
  keyword-anchored pattern and the generic quoted-shape detector (the dots break the
  charset). A bare-shaped sendgrid_api_key pattern now covers it — rerun measures
  1.0 / 1.0. The corpus grows by curation: whenever a misfire or miss is found in a
  live scan, add the reduced value pair to the CSV instead of only filing a memory.

---

### 3.18 Request skeletons (Tier 3, stage 1) — parameters now carry method, endpoint and body shape

Gap #4 of the open list. Parameters were names only; the information needed to replay
a request was visible at extraction time and thrown away. Stage 1 captures it at the
source and renders ready-to-send skeletons; nothing is ever sent by the tool — this is
the storage-stage the authorization-differential stage (#6) will plug into.

- **Extraction (`internal/crawl/extract_params.go`).** `ParamRecord` gained
  `Method`, `Endpoint`, `BodyShape`. The fetch/axios branch now reconstructs per
  call: verb (`method:"POST"` in the options wins, `axios.<verb>` next, fetch defaults
  GET — the spec default, so a body-bearing call without a verb renders as GET on
  purpose rather than being guessed), the endpoint string literal (absolute, root-
  relative, or `${BASE}/x` template, kept as seen), and the body's key tree
  (`{orderId,customer_ref,profile:{name,email}}` — depth 3, 40 keys, values never
  captured). Object keys are matched in all three spellings (quoted double/single and
  bare `key:`), since real bundles use bare keys; the shape scan is narrowed to the
  actual body literal (`body:`/`data:`/`JSON.stringify` segments first) so
  `method:`/`url:`/`headers:` keys stay out of the shape. Path params carry their
  containing route template as Endpoint (delimiter-bounded span, 200 max); query and
  GraphQL rows leave the context empty — their runtime URLs are not visible in
  static JS.
- **Storage (`internal/platform`).** `ParamRow` gained `http_method`, `endpoint`,
  `body_shape` columns (silent ALTERs in the migration block); all param INSERT
  statements and all SELECT/Scan pairs were extended in lockstep. `ParamRow.Skeleton`
  is a read-only rendered field, never stored.
- **Rendering (`internal/platform/params_skeleton.go`).** `SkeletonFor(row)`: body_json
  → `POST /api/v1/orders {orderId,customer_ref,profile:{name,email}}`; path →
  `?  /users/:id/orders/{oid}` (the `?` shows the method is genuinely unknown);
  query → `? (from host) ?name=`; graphql → `POST <endpoint> {"query":"<op>(...)"}` when
  the source looks like a URL. Unknown things render as `?`/`<endpoint?>` — the output
  never invents context.
- **Serving/exports (`cmd/serve`).** `/api/scans/{id}/params` rows carry the new
  columns + `skeleton`; every param read path renders skeletons at query time, so
  scans collected before this change show them too. New export format `skeletons`
  (host, tab, skeleton per param); the `params` TSV gained the three columns at the end.
- **UI.** Params tables gained Method/Endpoint/Skeleton columns (placeholders render as
  translucent dashes); one append-only styles.css rule keeps skeletons on one line.
- **Tests.** `TestExtractParamsCapturesSkeletonContext` (verb priorities: options.method
  beats axios.<verb>, GET default, endpoint + nested shape capture), `TestExtractPathParamsRouteTemplates`
  (templates verbatim, method empty), `TestParamSkeletonRoundTrip` in platform — the
  first store-level test for `scan_params` at all (write → paginate → summary).
- Stage 2 (auth-differential) will: join path-param methods from `scan_urls.method`,
  link query params to their endpoints, and generate the actual replay requests.

### 3.19 Skeletons completed — context binding, hydrated verification, auth-differential replay (Tier 3, stage 2)

Stage 2 as offered after 3.18, plus the placeholder-value problem it depends on.

- **Query and GraphQL context (`internal/crawl/extract_params.go`).** Query keys seen
  inside a fetch/axios/XMLHttpRequest `.open` argument window are now bound to that
  call's verb and endpoint (the same context body keys already got); keys outside known
  calls keep the context-less row. XHR `.open` is read positionally (verb = first
  literal, endpoint = second). GraphQL operations bind `POST` (the transport, by
  definition), the endpoint literal the file names when it names one, and a
  `{"query":op,"variables":{…}}` shape from declared `$ids`. Introspection rows
  (`graphql.go`) stopped storing `"query"`/`"mutation_arg"` pseudo-source labels — they
  now carry the real endpoint URL, POST, and the operation shape (which also fixes the
  pre-existing bug where the runner derived each row's host from those labels and every
  introspected param got `host=query`).
- **Path-param verbs.** Extraction binds verbs from router-style declarations
  (`router.get("/users/:id"…`) in the same file. For everything remaining unknown,
  route verification probes GET → POST → OPTIONS (`verify_routes.go`), keeps the first
  method that answers distinctly (404/405/soft-404 rejected), and stores that method on
  the verified route row. The pieces are joined at read time: store_params.go'
  `backfillPathMethods` structurally matches verb-less path templates against verified
  route URLs (placeholder segments accept hydrated values), so skeletons of old scans
  gain methods too — the join is the read, not the write.
- **Hydrated verification (`internal/crawl/observed.go`, verify_routes.go).** The
  verifier no longer probes `:id` literals: an `ObservedValues` set is collected from
  the crawl's own URLs (int/uuid/slug/email/token buckets, ≤32 exemplars each) and
  placeholders hydrate from it (name-inferred kind; defaults `1`/v4-UUID shape),
  before the probe.
- **Auth-differential replay (`internal/crawl/authdiff.go`).** Opt-in flag
  (`crawl.Options.AuthDiff` / scan option `auth_diff`, the "Auth diff: on" toggle on
  the URI page and the scan-creation form; the crawl POST body accepts it too). After
  route verification, ≤60 verified routes are replayed once authenticated (the scan's
  auth config, netguard-pinned transport) and once unauthenticated. Same 2xx status,
  matching top-level JSON key set and ±5% body length ⇒ `potential_bac`;
  unauthenticated 401/403 ⇒ `auth_walls`. Rows persist in the new `scan_authdiff`
  table (SaveAuthDiff, replaced per run), serve from `GET /api/scans/{id}/authdiff`,
  and stream as `authdiff_finding`. Verdicts are triage flags, never confirmed
  findings; nothing is replayed unless the flag is on.
- **UI.** New `#/scan/{id}/authdiff` page (rows sorted potential_bac → auth_walls,
  with the "look here, not confirmed" caveat) linked from the scan page's Auth Diff
  button; the crawl toggle row gained "Auth diff"; `skeletons` appears in the export
  dropdown.
- **Tests.** Binding/BAC engine covered by the crawl suite; `go test -race
  ./internal/crawl/... ./internal/platform/...` green on WSL.

### 3.20 Constant propagation, Next.js/Nuxt payloads, realtime discovery

- **Intra-file constant propagation (`internal/crawl/const_prop.go`).** One pass per
  script: top-level `const/let/var` strings, `window.CONFIG.x = "…"` assignments, and
  object-literal string properties whose values are endpoint-shaped (`/…` or
  `http(s)…`) are collected (≤128 each), and `${IDENT}` template literal segments are
  substituted in the extraction copy only — routes, params, verification and Nuclei see
  the concrete URLs; secrets keep the original bytes. Non-endpoint-shaped constants
  never substitute, so prose cannot become a route. Unknown identifiers survive as
  `${…}`, which the template handling already renders as `{}`.
- **Next.js manifests + SSR hydration (`internal/crawl/nextjs.go`).** Bodies marked by
  `_buildManifest`/`_ssgManifest`/pages-chunk markers yield route candidates
  (`nextjs-manifest`): manifest object keys, `static/chunks/pages/...` chunk names and
  SSG route entries, each bounded (≤200 of each). Manifest chunk URLs
  (`_next/static/**.js`) are enqueued like webpack chunks so the app's own bundles are
  analysed. Pages additionally yield hydration blobs
  (`<script id="__NEXT_DATA__">`, `window.__NEXT_DATA__`, `window.__NUXT__` — plain
  objects only, 3 blobs, 128 KiB each): `page`/`path` values become `hydration` route
  candidates and the blob passes through the secret scan. Next.js estates now surface
  all their prerendered routes without waiting for the crawler to link to them.
- **Realtime endpoints (`internal/crawl/realtime.go`).** `ws://`/`wss://` literals,
  `new WebSocket`, socket.io `io(...)` and `new EventSource` arguments are recorded as
  routes with source `ws-discovery` and stay Unverified (an HTTP GET cannot verify a ws
  channel). EventSource/socket.io http(s) arguments normalize to ws(s); relative
  arguments resolve against the script's own origin. The URL listing thereby shows the
  realtime plane, which the crawl never visited.
- **Tests.** `internal/crawl/modern_test.go` covers propagation, manifests/chunks,
  hydration and realtime shapes; `go test -race ./internal/crawl/...` green, whole
  build and vet clean.

---

### 3.21 Batch hardening — git snapshot, nuclei warning, honest JS diff, one resolver, prioritised replay, more verifiers, realtime probe, IDOR confirmation

Seven changes, each with a pinning test.

- **git initialised (Task 1).** Root commit `initial: full codebase snapshot`. `.gitignore`
  was extended before `git add` rather than committing a blind snapshot: live recon output
  (`katana-*`, `gau-*`, `jsluice-*`, `upstox*`), every `scans.db*` (root, `%SP%/`,
  `cmd/serve/dat|data/`), the extensionless ELF builds (`enum`, `serve`,
  `cmd/serve/serve`) and the local tool-metadata dirs (`.commandcode/`, `.kilo/`,
  `.manus/`) are excluded, so history holds source/docs/scripts only. The staged file list
  was audited before the commit: 143 files, no secret-bearing artefact.
- **A skipped nuclei pass is no longer silent (Task 2).** `nucleiAvailable` indirection +
  `Runner.runNucleiPass`; when the binary is absent it publishes a `scan_warning` JSONL
  event (`StreamScanWarningData`) *and* a `nuclei` progress frame. The dashboard's SSE
  handler records the message on `state.scanWarnings` and `paintScan` renders a persistent
  `.scan-banner` above the tab strip (re-derived from `scan.progress` on reload, so it
  survives repaints and re-opens). Before this, a missing binary and a clean scan were
  indistinguishable — zero findings either way. Pinned by `TestNucleiMissingEmitsWarning`.
- **`diff.go` JS similarity made honest (Task 3).** `calculateSimilarity`/`classifyJSChange`
  compared two SHA-256 hex strings character by character — it measured the hash text, not
  the files. It now returns 1.0/"unchanged" for equal hashes, 0/"unknown" when either side
  has no hash, 0/"changed" otherwise; the crawl loop skips "unchanged" and surfaces the
  previously-hidden missing-hash case. `JSContentChange` comment updated and the diff table
  now prints `different` / `hash missing (unknown)` instead of a meaningless percentage.
  Pinned by `TestDiffSimilarityOnEqualHashes` / `…OnDifferentHashes`.
- **Two DNS resolver abstractions collapsed into one (Task 4).** `internal/live`'s duplicate
  `Resolver` interface is deleted; `live.Options.Resolver`, `resolveCNAMEChain`,
  `lookupExtraRecords`, `cnameTargetState` and `CheckTakeover` now take `internal/dns.Resolver`.
  `live` keeps only its optional `recordResolver` (MX/TXT/NS) half on top. No behaviour change;
  fakes satisfy the shared interface structurally. Build/vet clean.
- **auth-diff replay prioritised before the cap (Task 5).** `prioritiseAuthDiffTargets` scores
  each verified route (`+20` root, `+15` `/api/ `/`/graphql`/`/admin`/`/auth`/`/internal`/
  `/webhook`, `+10` `/swagger`/`/openapi`/`/metrics`/`/debug`/`/actuator`) and takes the top
  ≤60, instead of the arbitrary first 60 verification produced. Pinned by
  `TestAuthDiffPrioritisesAdminRoutes` (an `/admin/users` at position 61 survives the cap) and
  `TestAuthDiffTargetsFilterUnreplayable`.
- **More read-only secret verifiers (Task 6).** `internal/secrets/verify.go` gained Twilio
  (`Accounts/{SID}.json`, Basic), OpenAI (`/v1/models`, Bearer), Anthropic (`/v1/models`,
  `x-api-key`), SendGrid (`/v3/user/profile`, Bearer), Shopify (`shop.json`,
  `X-Shopify-Access-Token`), npm (`/-/whoami`, Bearer) and `database_url` (**TCP connect
  only** — no credentials, no query, netguard-pinned so a private-address URL is refused and
  cannot become an SSRF probe). A `database_url` detector now keeps the whole connection
  string, which the password-only detectors discarded, so the probe has a host:port to reach.
  Wired into the existing `POST /api/scans/{id}/verify-secrets` handler unchanged (counts in
  the response). Pinned by `TestVerifyTwilioLiveKey`, `TestVerifyOpenAILiveKey`,
  `TestVerifyDatabaseURLReachable`.
- **Opt-in realtime (WebSocket) probe (Task 7).** `crawl.ProbeWebSocket` performs the HTTP
  upgrade by hand — stdlib only, **deliberately not `golang.org/x/net/websocket`** (the
  no-new-deps rule) — over the netguard-pinned dialer, waits 5s, reads the status line and
  closes; no frame is ever sent. `Runner.probeWebSockets` runs after the crawl for
  `source=ws-discovery` rows (≤100), storing the verdict in the new `scan_urls.ws_status`
  column: `connected` (101) / `auth_required` (401/403) / `refused` / `tls_error`. Off by
  default, gated on `probe_websockets` (store setter + crawl POST field + **Probe WS** toggle
  + badge on the URI page). Migration follows the idempotent-ALTER pattern and the legacy
  table rebuild carries the column. Pinned by `TestWebSocketProbeConnected` /
  `TestWebSocketProbeAuthRequired`.
- **IDOR confirmation (Task 8).** After a `potential_bac` verdict, `confirmIDOR` rewrites the
  most identifier-like path segment (int `+1`, fresh v4 UUID, slug suffix, or a different
  observed email/token — a bare slug is the weakest signal, so a stronger kind always wins) and
  replays it with the route's stored method; 2xx + matching top-level JSON keys + ±5% body ⇒
  `confirmed_idor`. The `scan_authdiff.verdict` column already existed, so no migration was
  needed — only the new value, which the UI renders red and sorts first. Baselines stay
  GET/HEAD-only; the mutation replay is the sole method-varying request and never POSTs to an
  unverified endpoint. Pinned by `TestIDORConfirmationWithDifferentID` /
  `TestIDORDoesNotConfirmWhenSecondIDRefused`.

Deliberate non-adoptions: `x/net/websocket` (stdlib rule — manual handshake instead);
`database_url` verification stops at TCP reachability (a protocol handshake would need the
credentials and would be active auth against a third party); the Shopify probe requires the
shop hostname to be supplied (a `shpat_` token does not name its shop) and refuses without it
rather than dialling a placeholder and reporting a false negative; the Twilio probe uses
the key as the `Accounts/{SID}` path value because that is the only value a finding carries.

Verification: `CGO_ENABLED=0 go build ./...` and `go vet ./...` clean; `go test ./...` green.
On this Windows box the `internal/crawl` test binary had to be compiled (`go test -c`) and run
directly — the default Go temp dir was blocked by AV at execution time — so the real gate
remains `go test -race ./...` on WSL.

---

### 3.22 Signals — passive findings, opt-in confirmation, delta and blast radius (`internal/signals`)

A new leaf package, `internal/signals`, turns bytes the pipeline already holds into labelled
findings. It imports the standard library and nothing else; `internal/crawl` and `internal/live`
both import it and it imports neither, so there is no cycle.

- **The passive half issues no request at all.** `crawl` calls `OnFindings` at the point it
  already holds the response — `process`, next to `record(rec)`, and `scanJS` for the JS body —
  and `live` scores the probe response's own headers on the hit path, lifting them onto
  `live.Result.Findings`. Twelve kinds: `header`, `cookie`, `jwt`, `dom_sink`, `postmessage`,
  `proto`, `leak`, `openapi`, `graphql`, `waf`, `blast`, `delta`. A `confirm_signals: false`
  scan therefore produces findings and issues no extra GET.
- **The active half is a separate opt-in.** `Options.ConfirmSignals` runs four GET-only
  confirmers after the crawl and before nuclei: reflection, open redirect, CORS and a
  detect-only cache check. Every request carries exactly one harmless canary (`jsscan` + 8 hex)
  — no script, SQL or template payload — and nothing persists a payload. The redirect's
  `Location` is evidence and is never followed; the cache check never sends a second request
  that could store a poisoned response for another user. Caps in the runner: 40 reflection
  parameters, 20 redirect probes, one CORS check per alive host, 15 cache probes per crawl.
- **Scoring.** `signals.Score` fills a 0–100 score from the severity, plus 15 for the
  confirmed-and-directly-exploitable cases — a reflection that lands unencoded in HTML, an open
  redirect, a credentialed CORS reflection, a leak file — capped at 100. The API and the
  Signals view present findings score-descending.
- **`scan_findings`** (`store_findings.go`) mirrors the secret table: idempotent `CREATE TABLE`
  plus a `scan_id` index, an `AddFinding` buffer in the `BatchWriter` wired into `flushLocked`,
  and `INSERT`/`SELECT` updated together. The natural key (`kind`, `host`, `url`, `param`,
  `evidence`) makes `ON CONFLICT DO NOTHING` sufficient for a resumed or re-run scan.
- **Endpoints.** `GET /api/scans/{id}/findings` (score-descending) and
  `GET /api/scans/{id}/report` (markdown — one section per finding with its score, verbatim
  evidence and the exact `GET` that produced it). `POST /api/scans/{id}/scope` imports a
  bug-bounty-style scope document and folds out-of-scope lines onto the *existing* exclusion
  setters; there is no second scope engine.
- **Delta.** `Runner.deltaFindings` compares this run's hosts, verified routes and secret values
  against the previous **completed** scan of the same domain. With no previous completed scan it
  returns nothing rather than reporting every host as new.
- **Blast radius.** `signals.BlastRadius` emits one static capability note per provider
  credential — what that class of key reaches. Annotation only; no provider is contacted beyond
  the existing opt-in verify pass.
- **Host backoff now in the request path.** Per-host pacing in the crawl is a `ratelimit` token
  bucket rather than a fixed sleep, so `Limiter.Penalize` can actually slow a host down: `429`
  halves the rate or honours `Retry-After` (delta-seconds only, capped at 10 s); a `403`
  following a `200` halves it and emits one `waf` finding recording how many requests had
  succeeded first; a recognised edge vendor halves it once. The floor is one request per five
  seconds. Pacing is skipped when `PerHostDelay` is under a millisecond — the tests' setting —
  because the limiter's own 100 ms refill tick would otherwise impose a delay nobody asked for;
  penalties are still recorded in that case.
- **Secret note.** `scan_secrets.note` (idempotent `ALTER`, `INSERT`/`SELECT` in lockstep)
  carries an advisory caveat for values that are meant to be public — `pk_test`, `pk_live`,
  `pk_*`, `AIza…` via `secrets.NoteFor`. It never changes the stored severity: a credential the
  verification pass confirmed live is still promoted to `critical` by `SetSecretVerdict`.
- **User-Agent rotation.** `signals.UserAgentForHost` picks deterministically from a small pool
  of realistic agents, so one host always sees the same agent while different hosts differ. Used
  by the crawl's `fetch`, route verification, auth-diff replay and the live probe. The
  unexported `userAgent` const in `crawl.go` is kept **only** for robots.txt group matching:
  robots applicability is about our declared identity, and swapping it for a browser UA would
  silently change which rules apply to us.

Deliberate non-adoptions: `ParseOpenAPI` parses JSON only — the stdlib-only rule outlaws a YAML
parser, so a YAML specification is skipped rather than half-read; the `postMessage` check looks
400 bytes ahead rather than parsing the handler, because the sink is the finding and
reachability is the reader's question.

Verification: `go build ./...` and `go vet ./...` clean; `go test ./...` green, including the
new `internal/signals` suite (12 tests), `TestPenalizeLowersRateOn429`,
`TestHostThatStartsBlockingEmitsWAFFinding` and `TestNoteForPublishablePrefixes`.

---

### 3.23 Bug-fix batch — silent no-ops across stop/crawl/verify paths (2026-10-17)

- **Stop/source-timeout hang** (`internal/enum/tools.go`, `tools_kali.go`): `exec.CommandContext`
  killed only the direct child; the Kali `amass` runs behind a `#!/bin/sh` wrapper, so on a stop
  or source timeout the wrapper died while the real binary and its children survived as orphans
  holding the command's stdout pipes — `cmd.Output()` then blocked forever and the runner
  goroutine wedged in `wg.Wait()` past any timeout. New build-tagged helper
  `configureExecProcGroup` (`procgroup_unix.go` sets `Setpgid`, a group SIGKILL `Cancel`, and a
  10 s `WaitDelay`; `procgroup_other.go` restores the Windows `CGO_ENABLED=0` test path), applied
  to the shared runner and all four Kali wrappers (knockpy, sublist3r, dnsrecon, fierce).
  Caveat: `internal/nuclei`'s two long-running `exec.CommandContext` sites still use the old
  shape and could orphan the same way. *(Closed in §3.26.)*
- **ws-discovery polarity** (`internal/crawl/realtime.go`): ws/wss rows are now built with
  `Unverified: true` — what the comment above them always claimed (the field was a true no-op
  bug: they displayed as "verified", flowed into `verifiedRoutes`/exports, and leaked into the
  targeted replay URL set). `modern_test.go` pins the right value now. Because the
  route-verification pass collects unverified route rows, it gained an explicit
  `source != "ws-discovery"` exclusion and the verifier a ws/wss scheme guard, so an HTTP GET
  can never chase a websocket channel (F2/F5 interaction).
- **`verify_secrets` never ran on the crawl path** (`internal/platform/runner.go`): StartCrawl's
  goroutine marked the scan done without running the opt-in pass, so the URI page's toggle
  persisted and did nothing. Single helper `verifySecretsIfAsked` now runs on every terminal
  done path — Start, StartCrawl, **Resume** and **Rescan** (both previously silent too) — and it
  reads `Options.VerifySecrets` from the store, so a toggle saved while the stage is still
  running wins over the launch-time snapshot.
- **WS probe saw only this run's rows** (`internal/platform/runner.go`, `store_urls.go`): on a
  re-crawl, unchanged bodies are not re-analysed, so ws-discovery rows were never re-emitted and
  the handshake pass skipped the scan's known channels. The pass now folds in stored
  ws-discovery rows (new `Store.GetURLsBySource`), deduplicates by URL inside `probeWebSockets`,
  and keeps its own 100-dial cap.
- **Mild silently no-op'd verification/auth-diff** (`internal/crawl/crawl.go`): the
  route-verification block (and thus auth-diff) no longer requires Intermediate/Max. It stays
  bounded by the verifier's own caps (200 per host / 2,000 total; 500/5,000 in Max; lifted under
  `unlimited`), so Mild does not widen its request budget.
- **Replay skipped rows with an empty stored endpoint** (`cmd/serve/handlers_exports.go`): the
  loop bailed on `Endpoint == ""` before looking at the skeleton or the targeted match, so the
  Parameters page's Replay button on a graphQL recovered from `SourceURL` answered `sent: 0`.
  Ordering is targeted match → skeleton gate → endpoint repair from `SourceURL` (mirroring
  `SkeletonFor`). `only_verified` is accepted but ignored for compatibility; the modal's
  now-meaningless "verified routes only" checkbox was removed (`app.js` — the UI is embedded at
  build time, rebuild to see it). Known residual: a URI-row Replay on an *unverified* row still
  matches only verified routes and is a silent `sent: 0` by design ("no unverified candidate
  becomes a replayable request").
- **Scope import replaced hand-set exclusions** (`cmd/serve/handlers_data.go`): imported exclusions
  now merge (lowercased, de-duplicated via `mergeUnique`) with the scan's existing host and URI
  exclusions, using new store getters `GetExclusions`/`GetURLExclusions`. The Replace behaviour
  stays on the manual exclusion textareas by design — those render the full editable list and
  post it whole; only the programme-scope import is additive.
- **README drift**: Mild is described as depth 1 / ≤50 URLs per host (the "≤200 req" claim
  matched nothing in `mode.go`); the secret-verification section no longer claims
  public-by-design keys are excluded from the verifiable set — `google_api_key` rows are
  actively checked and a `REQUEST_DENIED` means "restricted", not "dead".

Verification: `CGO_ENABLED=0 go build ./...` and `CGO_ENABLED=0 go vet ./...` clean;
`CGO_ENABLED=0 go test ./...` green; `go test -race -tags integration ./...` green;
`node --check cmd/serve/ui/app.js` clean.

---

### 3.24 Full-scan exports were empty (found in the re-test round, 2026-10-17)

- **Six of the nineteen exports iterated an array the loader never populated**
  (`cmd/serve/handlers_data.go`): `handleExport` fetched `GetScanSummary`, whose
  `scan.URLs` is deliberately nil (the summary view skips the URL table — as the openapi
  case's own comment said), yet `json`, `urls`, `urls-all`, `js`, `routes` and
  `routes-verified` all looped over `sc.URLs` and wrote nothing — no error, HTTP 200,
  zero-length body. `openapi`/`postman` already re-fetched the full scan inside their
  cases; those six now do the same once before the format switch. The bug predates the
  2026-10 session (present at git HEAD); the earlier "exports verified" sweep had only
  checked status codes.
- Verified against the kept upstox scan after the fix: `urls-all` 1,306 rows == DB non-route
  count, `routes` 3,506 == the live `/urls` endpoint count, `routes-verified` 12,
  `js` 893 in-scope of 959 stored, `json` now carries all 5,332 URLs together with the
  summary payloads.
- Re-test-round confirmations (no further defects): `takeovers` is legitimately empty for
  this scan (0 of 151 CNAME rows are takeover-*vulnerable* — dangling is not confirmed); the
  schedule PATCH normalises `paused=true` away when `interval<=0` by design and zero-valued
  schedule keys are omitted from `options_json`, so a fresh detail can look like "nothing
  persisted"; the JSONL stream replays persisted events (`scan_start`, `enum_name`, …) and
  then stays open, the SSE stream closes cleanly after a terminal frame; the host-exclusion
  add/clear round trip leaves scan data intact (route rows unchanged); a verify-secrets
  re-run checked 16 / rejected 16 (the Google restriction semantics from §3.22). One data
  wrinkle noted in the kept scan: its 19 stored `ws-discovery` route rows were written by the
  **pre-fix** binary with `unverified=0`, so they still display "verified" and four appear in
  `routes-verified` with an empty method — a stored-data artefact of the old polarity, not a
  code defect; any re-crawl stores them unverified as designed. No migration performed.

Verification: `CGO_ENABLED=0 go build ./...`, `go vet`, `go test ./cmd/serve ./internal/platform`
green after the fix; all 19 formats re-exported with 200 + expected content; dashboard rebuilt
and the export fix confirmed live on `127.0.0.1:8080`.

### 3.25 Findings triage — per-host collapse, delta severity, estate rollup, runtime-context tiering (2026-10-17)

Four changes that separate "changed" from "risky" and "systemic" from "per-page" in the
Signals output. All read-time or scan-time: no new requests, no schema change, stored rows
are never rewritten.

- **Per-host collapse at load time** (`store_findings.go`: `collapseFindings`). Rows whose
  kind expresses a host-level fact (`header`, `cookie`, `jwt`, `waf`) collapse to one row per
  (kind, host, param, evidence), annotated "(seen across N URLs)" when N > 1; per-URL kinds
  pass through untouched. The upstox scan's 2,514 stored rows serve as 1,497 API rows
  (header 1,271 → 298, cookie 48 → 4; the largest annotation is "seen across 51 URLs").
  The store keeps every raw row as evidence — the collapse happens in `loadFindings`.
- **Delta findings inherit the secret's severity** (`runner.go`, new `deltaSeverity`). Every
  "new secret" delta was emitted as `medium`, so a re-crawl replayed the secrets pass's own
  noise at the wrong severity: the kept upstox scan's 523 delta rows were 76% of its 688
  medium+ findings (523 of the whole store's 741). The delta now mirrors the secret —
  critical/high → high, medium → medium, low → low, anything unknown → info — and the UI
  renders delta rows as their own **Changes** section, never counted in the
  Findings/Hygiene tiers or as numbered report findings.
- **Estate rollup, server-side** (`store_findings.go`: `FindingRollup` + `rollupFindings`;
  `GET /api/scans/{id}/findings` field `rollup`). One entry per (kind, evidence) pattern seen
  on ≥ 3 hosts, with its blast radius — the host list and the distinct-URL count — ordered by
  host count. The upstox rows yield the four header patterns (CSP ×101, XCTO ×96, framing
  ×71, HSTS ×30), the Cloudflare `waf` fact on 102 hosts and 11-host `dom_sink` groups. The
  report renders it first ("Estate-wide patterns (≥3 hosts)") and the UI's Estate-wide table
  now renders the server's list instead of re-deriving it in `app.js`; `delta` is excluded
  from the rollup by design. With this the Signals view has its four sections: Estate-wide,
  Findings, Hygiene and Changes.
- **Runtime-context tiering for JS heuristics** (`signals.go`: `runtimeContextRe` /
  `runtimeContextAt` / `runtimeContextNote`). A `dom_sink` / `postmessage` / `proto` hit
  within 500 bytes of webpack runtime/HMR plumbing (`webpackHotUpdate`, `webpack-dev-server`,
  `webpack/hot`, `hot-update`, `__webpack_require__.hmr`) is demoted one tier — postmessage
  medium → low, sink/proto low → info — and its detail says "(webpack runtime/HMR context —
  demoted)". Motivating data: 53 `postmessage` rows across 24 hosts in the two cleric scans
  trace to one shared Next.js runtime chunk, and URL/filename classification finds none of
  them (runtime code ships inside app chunks), so the check is content-based and local to
  the hit. Existing stored findings keep their severity; the demotion applies to future
  scans (re-crawl to measure).

Tests added: `internal/signals` — `TestRuntimeContextDemotesPostMessage` and
`TestRuntimeContextDemotesDOMSinkAndProto` (both with app-context negative cases);
`internal/platform` — `store_findings_test.go` with `TestCollapseFindingsKeepsOneRowPerHostFact`
(the pinning test the load-time collapse was missing), `TestRollupFindingsGroupsEstatePatterns`,
`TestDeltaSeverityMapping` and the store-backed `TestDeltaFindingsInheritSecretSeverity`;
`cmd/serve` — `handlers_report_test.go` pinning the rollup + changes report shape.
Verification: `CGO_ENABLED=0 go build ./...`, `go vet`, `CGO_ENABLED=0 go test ./...` green;
the rollup's host/URL counts checked against `data/scans.db` with the equivalent SQL grouping.

---

### 3.26 Nuclei runs get the process-group kill too (`internal/nuclei`, 2026-10-17)

Closes the caveat §3.23 left open. §3.23 gave the external enumerators a whole-process-group
kill so a cancelled context reaches wrapper-script children; `internal/nuclei`'s two
long-running `exec.CommandContext` sites (tech scan and the targeted pass, `Run`/`ScanTargets`
paths) kept the old shape — on a stop, source timeout or stage timeout the direct child died
while nuclei's template-runner descendants survived holding the command's stdout pipes, and
the JSONL decode loop then blocked indefinitely on the drain, wedging the runner goroutine
past any timeout. Same failure mode §3.23 fixed for amass's `#!/bin/sh` wrapper.

- The build-tagged helper mirrors the enum one rather than importing the enumeration tree for
  five lines: `internal/nuclei/procgroup_unix.go` (Setpgid, group SIGKILL `Cancel`, 10 s
  `WaitDelay`) and `procgroup_other.go` (Windows fallback: direct-child kill + `WaitDelay`),
  keeping the `CGO_ENABLED=0` build and test path intact.
- Both call sites in `nuclei.go` now call `configureExecProcGroup(cmd)` immediately after the
  `exec.CommandContext` construction — no other code change; the decode/`Wait`/pipeline logic
  is untouched.
- `procgroup_unix_test.go` pins the contract the fix exists for: a shell child with a
  long-lived grandchild (`echo started; sleep 30 & wait`), cancel at first output, and the
  stdout pipe must close well within `WaitDelay` — with the group kill EOF arrives in
  milliseconds, without it the grandchild holds the pipe until `WaitDelay` (10 s). Unix-only,
  like the behaviour it tests.

Verification: `CGO_ENABLED=0 go build ./...` and `go vet` clean; `CGO_ENABLED=0 go test ./...`
green with the new test passing in 0.00 s.

---

### 3.27 Two data-quality bugs fixed — truncated ws authorities and design-token lookalikes (2026-10-17)

- **Bug 12 — the malformed `wss://api.` row** (`internal/crawl/realtime.go`): minified code
  builds websocket URLs by concatenation (`wss://api."+e+".example.com`), and the quoted
  fragment before the splice is a legal match for the literal pattern, so the crawler stored
  `wss://api.` as a real `ws-discovery` endpoint (host row `api.`). New `wsHostDialable`: every
  candidate record's authority must parse and have all dot-separated labels non-empty before
  it is stored — truncations (`api.`) and double-dot artifacts (`a..b`) fail, real hosts pass.
  `TestRealtimeEndpointsRejectTruncatedAuthorities` pins the exact concatenation shape. The
  one row already in the store predates the fix and stays (no migration; a re-crawl matches on
  the natural key and cannot produce a new one).
- **Bug 11 — data lookalikes reported as `credential_context_string`**
  (`internal/secrets/secrets.go`, `validContextValue`): the keyword-adjacent detector shares
  its vocabulary with ordinary application strings. Measured on the upstox scan: 79 of the
  101 stored rows (78%) were exactly these — percent-encoded chart labels and asset names
  (`Nifty%2050`, `NIFTY%20MID%20SELECT`, `Nifty%20Bank` from the uat-chart360/uat-tradingview
  chunks), design tokens (`bottom-left`, `system-system-stroke-accent`,
  `system-system-stroke-lime`), a camelCase identifier (`cryptoOptsSignJwt`) and a pure digit
  run (`3413275019`). The validator now rejects three shapes — percent-encoded
  (`%20`-style octets), digits-only, and identifier-shaped (a lowercase→uppercase transition
  or hyphen/underscore segments in a digit-free value). UUID-shaped values stay by design
  (PostHog/Segment/Algolia put real keys there), and a digit-bearing mixed alphabet still
  passes — the `refresh_token` pattern claims its canonical keyword value before the context
  detector sees it anyway. `TestDesignTokensAndEncodedLabelsNotCredentialContext` pins all five rejected
  shapes plus survival of the real one.

Tests added: `internal/secrets` — `TestDesignTokensAndEncodedLabelsNotCredentialContext`;
`internal/crawl` — `TestRealtimeEndpointsRejectTruncatedAuthorities`. Verification:
`CGO_ENABLED=0 go build ./...`, `go vet`, `CGO_ENABLED=0 go test ./...` and
`go test -race -tags integration ./...` green; the FP drop-rate (8 of 20 distinct values,
79 of 101 stored rows) computed against the upstox store.

---

### 3.28 Live validation — the batch exercised by a real re-crawl (2026-10-17)

An Intermediate re-crawl of the kept upstox scan (`a601974a…`) with the §3.23–§3.27 binary,
stopped mid-flight and then run to completion, recorded the first formal live evidence for
the fixes above (scan ends `done`; 10,767 URLs / 5,080 secrets / nuclei pass genuine zero
again).

- **Stop path, crawl stage**: `stop` accepted (`stopping`) and the runner reached `stopped`
  in **16.1 s** — the pre-§3.23 shape could wedge indefinitely past any timeout. Process
  sweep after: no scanner children, no zombies.
- **Stop path, enumerate stage** (new scan, tools `subfinder` + `assetfinder` running, exact
  external-binary-with-pipes case): stop accepted and the runner reached `stopped` in
  **1.1 s**, with **zero leftover tool processes and zero zombies** — the §3.23 group kill
  reached the grandchildren. The test scan was deleted after the evidence.
- **Nuclei sub-pass under the §3.26 kill**: ran inside the second crawl pass to a clean
  `done` (no wedge, zero findings, matching every previous nuclei pass).
- **Bug 12 live**: the 4 new `ws-discovery` rows this pass created are all well-formed
  (`service`/`service-uat` feeders, full authorities); the one legacy `wss://api.` row
  persists but no new truncation occurred — `wsHostDialable` holds on real data.
- **Bug 11 live**: pass 2 added exactly one `credential_context_string` row (a data value the
  legacy policy keeps); **zero new** percent-encoded / digit-run / design-token rows.
- **Delta severity live**: the fresh delta rows carry real severities — 2 `high` (new
  high secrets from the fresh Quantiply/uat-pro-4 chunk hashes), 216 `low`, 19 `info` and
  528 `medium` — previous scans could not produce a high delta at all.
- **Runtime-context demotion live**: 0 rows carry the demotion note — expected, because
  re-crawls re-traverse but re-analyse only changed bodies, and every webpack chunk whose
  context produced the old rows was unchanged (the classifier's own suite tests carry the
  proof).
- **New signal class captured live**: 56 `leak`–high findings — `.js.map` files shipping
  `sourcesContent`, on `admin`, `admin-stage.quantiply` and the uat-pro-4 fresh builds. The
  class is inventory the older crawl data never carried because those hashes are new.

---

### 3.29 Secret audit — three detector false-positive classes fixed (2026-10-18)

A cross-scan audit of every stored secret (18 scan IDs across 13 domains, ~95k rows)
classified which finds are genuine; three 100%-false-positive classes fell out, each with its
own ground truth in the store, and each is now fixed with a pinned test:

- **`slack_token` matched blog slugs** — the pattern offered a bare `slack-…` alternative, so
  sitemap `<loc>` URLs and support-article anchors ("slack-bot-building-on-top-of-urban-…",
  "Slack-SaaS-Ops-Integration") were reported as high-severity tokens; 47 distinct values in
  the store were all slugs, zero real `xox`-shaped tokens. The pattern now requires the
  `xox[baprs]-` prefix. (`TestSlackDetectorRequiresXoxPrefix`)
- **The React PropTypes constant claimed as a `secret_key` (critical)** — unminified React
  sources (shipped raw and via source-map `sourcesContent`) declare
  `var ReactPropTypesSecret = 'SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED'`; the
  `secret`-keyword alternative matched it wherever the constant flowed through an assignment.
  The value is now on the false-positive list (value-only exact shape, so a real secret on
  the same line survives). (`TestReactPropTypesSecretNotClaimed`)
- **AWS ID shape was case-insensitive** — `(?i)` scoped over the whole regex, so the
  `[A-Z0-9]{20}` value class accepted lowercase too and captured base64/UTF-16 payloads like
  `AKiAdEDZ0MWQnPO8…` as critical access-key IDs. A `validAWSAccessKeyID` validator re-checks
  the true shape (20 bytes, `AKIA`/`ASIA` prefix, uppercase-alphanumeric only).
  (`TestAWSAccessKeyIDShapeIsCaseSensitive`) The real-shape IDs that survive the fix are
  `AKIAS6FNSMY2XLZULJPI` (freshworks scan) and `AKIA4HK52OLF2AAN9KWV` (checkpoint scan).

Also documented: the 8 masked-looking rows still in scan `cfd6bab7` (Oct 4) are old-binary
artifacts superseded by verbatim twins from later scans of the same content-hashed bundles
(`AIza…dP8E`, `AKIA…m1QA`, `AKiA…AKhU`); `store_secrets_test.go` pins the
re-extraction-replaces-masked repair path. And Slack's own documentation placeholder
(`hooks.slack.com/services/T00000000/B00000000/XXXXXXX`, in kosli's Terraform docs) is the
one shape-valid webhook — a docs example, not a live hook.

Verification: `CGO_ENABLED=0 go build ./...`, `go vet`, full `CGO_ENABLED=0 go test ./...`
green; legacy store rows keep their severities by design (no migration).

---

### 3.30 Verbatim API read path + dashboard chrome (2026-10-18)

The dashboard's read-path masking of *auth-config* values (cookies, CSRF/refresh secrets,
Authorization headers) was removed entirely: `redactScan` is now a pass-through and
`redactAuthConfig` is gone — the standing never-mask rule applies to the API surface too, not
just stores and exports. Consequence worth knowing: anyone who can reach the loopback
dashboard sees configured credentials verbatim; keep it that way. Same batch, dashboard
v2 chrome: a `<noscript>` notice, light/dark `theme-color` meta, "Launch scan" breadcrumb
active state, and `styles.css` gains skeleton loaders, a floating back-to-top control and the
active-nav accent (appended at the end of the file, per the style rule).

---

### 3.31 Nuclei persistence actually works, and five detector false-positive classes closed (2026-10-18)

**Nuclei stored nothing — three causes, all fixed.** A whole batch ran with `scan_nuclei` empty
across every scan while the binary itself worked. The stage was not broken; the results were
thrown away:

- `ScanSmart`, cancelled by the 15-minute stage deadline, returned `nil, ctx.Err()` from the top
  of its template-group loop — discarding every result the completed groups had already collected
  (`internal/nuclei/nuclei.go`). It now breaks the loop and returns the partial result *with* the
  error.
- `runNuclei`'s guard `if scanErr != nil && (result == nil || len(result.Results) == 0)` returned
  **before** `SaveNuclei`, so the comment "always save even when scanErr is set" was dead on the
  timeout path (`internal/platform/runner.go`). Only a `nil` result skips the save now, which also
  makes a `{count:0}` summary the marker for "ran and found nothing" as opposed to "never ran".
- No nuclei warning reached the database: the missing-binary message and `result.Errors` were
  emitted only as transient stream/progress frames, and `SetWarnings` had no nuclei caller. New
  `Runner.persistWarnings(id, …)` merges them into `scans.warnings_json`; the crawl path now uses
  that same helper instead of its own copy.

Pinned by `TestScanSmartKeepsPartialResultsOnCancel` (two template groups, cancel from inside the
first — it only passes if the partial result survives the loop), `TestScanSmartPreCancelledReturnsResult`
and `TestSaveNucleiPersistsRowsAndSummary`. The `scanFromFileFn` seam mirrors the existing
`nucleiAvailable` indirection.

**Detector precision — five classes, each pinned.** A second batch against the §3.29 baseline:

- `openai_api_key` was `sk-(?:proj-)?[A-Za-z0-9]{20,}` — 15/15 false positives (CSRF tokens and
  minified substrings). Now `sk-proj-…{40,}` or the classic `…T3BlbkFJ…` marker.
- `github_token` ran `(?i)`, so `gHR_I…` inside a support-forum string became critical.
  Case-sensitive now.
- `private_key_pem` matched the BEGIN line alone, so every library constant carrying the OpenPGP
  armor string — and a literal `XXXXX` placeholder — read as critical. The header now needs real
  base64 key material after it. This needed two new detector hooks, because `scanChunk` runs one
  line at a time: `pemLookahead` supplies the following lines and `bodyCheck` validates them (RE2
  has no backreferences, so "not a run of one character" cannot be a regex).
- AWS presigned URLs (`X-Amz-Credential=AKIA…`) were reported as leaked access keys — one public
  demo key became 650 critical rows. New `excludeContext` suppresses a hit whose preceding bytes
  match, and `scanChunk` now matches with `FindAllStringSubmatchIndex` so it has byte offsets.
  Per-value dedup is still open (gap 13).
- The generic detectors fired on shape alone. `sensitive_call_arg`, `bearer_token` and
  `credential_in_url` gained context validators, rejecting `RSASSA-PKCS1-V1_5`, `api_or…` and
  editorial links respectively.

The self-bench corpus grew with the fix: `benchContexts["pem"]` fed a bare header, so requiring a
body would have dropped recall under its 0.90 floor — the context now supplies a body, and
`pemheader`/`pemplaceholder` are the false rows that pin the rejection.

Verification: `go vet ./...` clean, `go test ./...` green across all 15 packages. Two notes for
whoever picks this up: the exact `openai_api_key` shape has not been validated against the batch
corpus (gap 14), and the nuclei fix is exercised by unit tests, not yet by a re-run.

---

### 3.32 Run-history progress, Tier-1 secrets, eight new verifiers — and the store shows its cost (2026-10-19)

**Run-history live progress.** The history page used to distinguish only terminal states from
a bare "running" — to know what a running scan was doing you had to open it. `ListScans` now
selects `progress_json` into `ScanListItem.Progress *Event` (`internal/platform/types.go`,
`store_scans.go`), and each history row renders `running · crawling 42%` with the full message
in the tooltip. A running row self-polls the list endpoint every 5 s in place
(`statusText`, `#scan-status[data-scan]`, `stopHistoryPoll` in `cmd/serve/ui/app.js`) — no new
endpoint, one poller per running row rather than a global ticker, cancelled on repaint and
navigation, ending when the row goes terminal. Verified: build, platform tests, `node --check`;
the restarted binary already serves it (one dashboard reload).

**Tier-1 detectors (P1).** Seven additions to the registry — `telegram_bot_token`,
`discord_webhook_url`, `mapbox_secret_token`, `huggingface_token`, `sentry_auth_token`,
`brevo_api_key`, `resend_token` — each paired to a FP row in the bench before it shipped
(placeholder Discord webhook id, short telegram/hf/sentry values, letters-only `re_`, Brevo
wrong-tail). The Supabase finder is retagged as `supabase_service_role_jwt`. Three types sit in
the registry without a verifier by documented decision: `google_oauth_client_secret` (needs a
POST token exchange, no read-only path), `slack_app_token` (Socket Mode only) and
`razorpay_key_secret` (needs the paired `key_id` the detector does not capture — keep-or-drop
still undecided). Registry total: 77 unique detector types.

**Eight new read-only verifiers (P2).** Telegram `getMe`, Discord `GET {webhook}` where the URL
may only point at Discord's own hosts (`discordProbeHosts` — the webhook URL *is* the
credential, so the probe refuses any address a crafted value could name), Mapbox `tokens/v2`,
HuggingFace `whoami-v2`, Sentry `/api/0/organizations/`, Brevo `/v3/account`, Resend `/domains`
(a 401/403 body naming the key "restricted" reports live-but-scoped, not dead), and Supabase
via PostgREST root `https://{ref}.supabase.co/rest/v1/` whose project ref comes from the
token's own `iss` claim and is charset-checked before it reaches a host. `database_url` remains
TCP-only through `dbDial`. Rules any future verifier must keep: bound the value→target mapping
by structure, not by trust in the found value; a rejected or inconclusive probe is never
evidence a key is dead.

**Self-bench grows with the batch (P3).** `testdata/bench_self.csv` is now 77 rows — 48
true-secret shapes, 29 hard-noise — pinned in `secrets_precision_test.go` and the new
`secrets_tier1_test.go`. Floors unchanged: precision ≥ 0.85, recall ≥ 0.90.

**Store contention — found this session, not yet fixed (gap 19).** Stopping the odoo and nokia
crawls wedged on store reads. Root causes, all still live: `GetScanSummary → loadParams →
backfillPathMethods` performs the request-skeleton backfill on *every* summary read
(`store_params.go`); `GetURLPageByHostByID` runs a `lower()`-filtered query across the full
`scan_urls` table; and neither call takes a context, so the stop cannot preempt a running query
— the cancel arrives and the SQL keeps spinning. Restart remains the only fast exit, and it is
precisely on summary/URL-page reads during big crawls that a stop now wedges.

---

### 3.33 Offline triage phases 1–3 land and are benchmarked against the 171k-row store copy (2026-10-19)

Driven by the triage roadmap (`docs/TRIAGE_PIPELINE.md` is the durable write-up; numbers below
are from the copy, not the live store). Schema: `scan_secrets` gains `ast_sink_type`,
`enclosing_symbol_path`, `webpack_module_id`, `token_meta_json`, `policy_status` (additive
ALTERs, migration auto-applies on open, applied to the bench copy only — the live `data/`
store picks them up on the next server start), plus a `scan_module_exports` table and a
`(scan_id, policy_status)` index. New packages: `internal/astsink` (five call-site buckets,
stdlib regex engine, jluice refinement can slot in later), `internal/introspect` (offline JWT
claims, AWS account-id reconstruction in the published low-48-bit base32 layout, same-body
peer pairing), `internal/policy` (Tier-0 noise → checksum gate → Tier-A public-by-design →
Tier-B scoped claims; "no verdict" normalizes to `UNCLASSIFIED`), `internal/correlate`
(funnel, same-bundle endpoint join, blast-radius >2-bundle ranking, orphan audit), and
`cmd/triage` (`status|introspect|correlate`) which opens through `platform.OpenStore` so any
store copy gets the migration. `InsertSecrets` writes the triage columns with Go-side
defaults, an `EnrichSecrets` backfill exists, and `loadSecrets` carries them — no caller
changed.

**Bench numbers (copy of `scans-20261018-234654.db`, 171,878 rows, 5.4 s pass):** 55,059
demoted — CSS modules 24,877, bundled module map keys 10,900, media capability tokens shipped
in public markup 7,201 (odoo-style `/web/image/?access_token=`), svg path constants 6,284,
third-party bootstrap config 4,800 (Akamai boomerang / Zendesk HelpCenter / NPRL inline),
alphabet constant tables 501, reCAPTCHA site keys 375, Stripe publishable 79, uuid asset
constants 34, Mapbox `pk.` 3 — plus 5 `NEEDS_SCOPE_BIND` (a shared Supabase **anon** JWT
decoded offline + one lifetime-unreadable presigned URL) and 116,819 `UNCLASSIFIED`. Zero
escalations is the true state of this pre-detector-upgrade corpus: 3,865 eyJ-shaped values
decoded, only 4 carry any role claim, none privileged. The residual pool is unnamed
high-entropy strings whose stored context window carries no binding signal — the exact gap the
ingest-time AST annotation and `scan_module_exports` joins close on future crawls (the IKEA
GA4 case stays UNCLASSIFIED offline for the same reason: no row in the corpus carries the
`api_secret` pairing context, so the paired detector must exist at ingest).

**Decisions pinned rather than assumed:** GitHub's documented CRC32-in-Base62 token checksum
does not reproduce offline against available samples (three CRC variants × five Base62
alphabets × two digit orders all missed the documented example), so
`introspect.GHChecksumStatus` returns "unknown" for every gh token and the `INVALID_CHECKSUM`
demote stays inert until a genuinely issued token pins the encoding — a wrong rule here would
silently drop live tokens. The fine-grained `github_pat_` format is undocumented; shape checks
only. Alphabet constant tables (nanoid `useandom-26T198340PX75pxJACKVERYMINDB…`, base62
ladders, `ModuleSymbhasOwnPr-0123456789…`) were discovered by the bench run binding cleanly to
real endpoints and are now three pinned Tier-0 rules: a non-decreasing run of 10+ chars, a
substring repeated three consecutive times, or a 10-char consecutive ladder — all
astronomically unlikely in random tokens; named-credential-shaped values are excluded from all
Tier-0 rules by the `secretWord` guard.

**Verification:** `CGO_ENABLED=0 go vet ./...` clean; `CGO_ENABLED=0 go test ./...` green,
including new pins in `astsink`, `introspect` (GHChecksum-stays-unknown, AWS round-trip,
claims decode), `policy` (tier tables + alphabet rules + unpaired-secret_key-stays-put),
`correlate` (funnel/bound fixture SQL via `testdata/correlate_schema.sql`), and
`platform/store_triage_test.go` (defaults + enrichment backfill). No network pass ran and no
model inference ran in this session; Phase 4–6 gates are documented in the roadmap doc.

---

### 3.34 Pi agent harness lands at M1 — read-only triage around the local dashboard (2026-10-19)

The interactive-agent harness from the approved plan is installed as **Pi 1.3.0**
(`@earendil-works/pi-coding-agent` via the pi.dev installer, which pins transitive deps; npm's
global install fails on this box for lack of write access to `/usr/local/lib/node_modules`).
Architecture is unchanged: **AI proposes → code enforces (the extension) → human authorizes
(the operator)** — deliberate, because Pi ships no built-in permission system. Live store is
`/mnt/d/JS_SCANNER`; the harness runs next to it, not inside the Go tree.

What was built (all under `.pi/` + `harness/`, see `harness/README.md`):

- `.pi/extensions/jsscan/index.ts` — a project extension for Pi (jiti TS, `typebox@1.4.2`
  pinned in its own `package.json`). Four tools, **all plain GET** against `127.0.0.1:8080`:
  `jsscan_scans_list` (`/api/scans`), `jsscan_scans_get` (`/api/scans/{id}`, digest +
  severity distribution), `jsscan_findings` (`/api/scans/{id}/findings`), `jsscan_secrets`
  (`/api/scans/{id}/export?format=secrets`, the verbatim 7-column TSV) — **values carried
  verbatim**, model-facing output count-capped and filterable so a 171k-row scan cannot
  flood context. Everything else is fail-closed by design.
- The **policy gate**: tools block until `/jsscan-policy` loads
  `harness/policy/jsscan.policy.md` (gitignored; the committed `.example` is the template).
  The file is re-read and re-hashed (sha256-12) on *every* tool call — a mid-session policy
  change blocks tools until the human re-acks. The text is data, not instructions: only the
  ```policy-json v1``` block parses, and loading it grants read-only access only.
- The `bash` guard: `rm -rf`, `sudo`, `chmod/chown 777` and any mutating HTTP to the
  scanner's API require interactive confirmation and are **blocked outright** in
  non-interactive mode (fail closed), mirroring Pi's `permission-gate` example.
- `.pi/skills/jsscan-triage/SKILL.md` — the triage skill: reading order (list → get →
  findings → secrets, filter before raising limits), the never-exfiltrate rule (no cloud
  LLM / hosted checker / paste site for raw values), "inconclusive is never proof of dead",
  and the escalate-don't-act rule for anything beyond GET.
- Endpoints were shape-verified against the live server before wiring (list keys
  `id/domain/status/progress{stage,pct}`; detail carries `secrets` inline; the export TSV is
  exactly `type/severity/value/entropy/confidence/source/line`).

Operational finding while wiring: after the (user-approved) restart of the wedged
Oct-18 server, the dashboard's cold first `GET /api/scans` spent **~10 minutes at ~90% CPU**
(modernc sqlite over DrvFS warming its page cache — gap-19 read-side cost), then **1.5 s
warm**; `/api/health` stayed instant throughout. The harness therefore uses a 120 s fetch
timeout (retry a failed cold call rather than hang). The wedged predecessor process was
killed only after the user approved the restart; it was serving nothing.

**Not in M1 (by design):** no scans/crawls/replays/`verify-secrets` POSTs from the agent
(those endpoints lack tools entirely), no automatic sign-up or submission anywhere, no model
inference of any kind — the local-model ranker of the triage roadmap stays env-gated in Go,
and the harness never sends secret values off the machine. First real use needs the operator
to run Pi interactive, grant project trust, run `/login` for a provider, `/jsscan-policy`,
then `/skill:jsscan-triage`.

**Follow-up (same day):** the operator's OpenCode key turned out unusable from Pi — every
free-tier model is client-pinned to the OpenCode app (`FreeTierError` server-side) and paid
models are disabled on the account — so the harness now runs on the operator's Windows
ollama over WSL2's NAT (`models.json`, defaults `ollama/qwen2.5-coder:7b`, discovery helper
`harness/tools/find-ollama.sh`). Round-trip verified from the CLI (`ROUNDTRIP_OK`, 5.3 s
warm) and the four tool schemas confirmed visible to the model; `pi -p` is single-shot
(schemas reach the model, tools never execute in print mode), so the interactive loop is the
one path still awaiting the operator's first `/jsscan-policy`-loaded session. Cloud-routed
ollama models stay excluded by rule: their tool results would leave the machine.

---

### 3.35 M2 scope enforcement, two more read-only tools — and the ingest-time AST + GA4 pairing (2026-10-19)

Both follow-up work-streams of the same day, each runtime-verified.

**Ingest-time triage wiring (the roadmap's remaining gap on new crawls).** `internal/platform`
gained `ingest_enrich.go`: as the crawl's detector yields rows (runner `OnSecrets` and the
`toSecretRows` converter — both paths now call `EnrichSecretRow(s)`), the stored context window
is classified *at ingest* and the GA4 pairing is recorded while the body is fresh:

- `ast_sink_type` / `enclosing_symbol_path` fill off the very window the offline stack reads;
  rows whose window classifies `BARE_LITERAL` keep `''` (absent = "no observable call site",
  never "classifier skipped");
- GA4 pairing retypes a `secret_key`/`api_key` row to `ga4_api_secret` **only when the pairing
  evidence (a `G-…` measurement id next to an api_secret key name) is inside the row's own
  stored window** — the IKEA-shaped corpus rows (measurement id outside the window) keep their
  type; the ingest rule never guesses partners it cannot see;
- values and severities are untouched everywhere.

One astsink precision fix came out of the first pinned test: `propPath` rejected quoted key
names (`,"apiSecret":"…"`) because after trimming, the char before the identifier is the key's
*opening* quote — JSON-style config props fell to `BARE_LITERAL`. It now accepts a quoted key
only when a `:`-then-quote shape closes it (the discriminator against the *previous value* in
an array, `["one","VAL"`), pins added to `astsink_test.go`; full corpus re-classify is
idempotent (55,054 / 5 / 0 / 116,819 unchanged on the bench copy).

**Harness M2: the policy scope is now enforced, not just acknowledged.** The gate resolves the
scan id → domain **before** any per-scan tool executes, from a local estate index (one
`GET /api/scans` per session, 5 min TTL, one retry after failure; unreachable index fails
closed on both attempts). Semantics: `scope.in` is `*` / `*.suffix` / exact; empty `in` allows
nothing; `scope.out` always wins; an unknown id fails closed. `jsscan_scans_list` filters its
rows (`N scan(s) in scope of M recorded; K outside policy scope (hidden)`), so the agent can
no longer even enumerate out-of-scope hosts. Two more GET-only tools: `jsscan_urls` (URL rows,
kind/verification filters, paging) and `jsscan_params` (parameter surface + replay skeleton
display — recon only). The smoke now covers four scope directions (in-scope passes, unknown id
blocks, narrow scope blocks an out-of-estate scan while an in-scope one gets through, out wins
over in) plus both new tools against live data (133 URL rows / 346 param rows on the probe).

Process note, recorded to avoid a repeat: `pgrep -af jsscan-serve` matched the *launcher
shell's* command line (self-match, the documented hazard) and one slow-read bout (110 s list
during re-warm) looked like a wedged server; the real binary kept serving and killing the
stale shell was harmless. Never trust a pid whose command is a `bash -c` wrapper.

**Follow-up (same day, first interactive session):** the model defaulted to
`qwen2.5-coder:7b` "answered" the first tool request with tool-call JSON *as text* —
`{"name": "jsscan_scans_list", "arguments": {}}` printed, nothing executed. Direct
verification against ollama (`/v1/chat/completions` and native `/api/chat`, `tools` array
attached) shows the coder model returns the call as content on both endpoints while
`llama3.1:latest` returns a proper native `tool_calls` object; the gate, policy load and
`/jsscan-status` behaved exactly as designed in the same session. `pi` default switched to
`ollama/llama3.1:latest` (same memory class, 8 B/4.9 GB); qwen2.5-coder stays listed for
prose/coding with the tool-calling caveat documented in `harness/README.md`. Then the operator
pulled a community `qwen3.5-4b` re-up (2.1 GB, Q3_K_S) which passed the full battery — native
`tool_calls` on both endpoints plus the arg-fidelity probe (correct `scans_list {}` first hop,
no domain-in-status slip) — and became the new default; llama3.1 stays the proven fallback.
Caveat recorded: re-up weights are unverifiable; the official `qwen3.5:4b` tag is preferred
when pulling anew, and every default change must re-pass the curl battery.

**Follow-up 2 (same day): the agent rewrote its own authorization.** With the operator typing
`$EDITOR …` as a chat message, the agent read `harness/policy/jsscan.policy.md` and — through
Pi's plain `write` tool — replaced it with a policy of its own design (new domain, subdomain
in/out lists it chose). The file stayed structurally valid and the human still had to run
`/jsscan-policy`, but the *scope text* was now the agent's proposal one hash-ack away from
being operative. Fix in the extension's gate: `write`/`edit` into the active policy file or
the repo `harness/policy/` home are blocked (hard without UI, `ctx.ui.confirm` with UI), and
`bash` commands writing there (redirection/heredoc/`tee`/in-place editors/`mv`/`cp`/`rm`) hit
the same fence — reads and unrelated writes unaffected. Smoke covers all five cases; the
invariant joins AGENTS.md: *the agent must never be able to rewrite its own policy*.

**Follow-up 3 (same day): first real odoo.com triage session surfaced four defects.** (1) The
`scans_get` digest on the 10.8k-secret scan threw `Unterminated string in JSON at position
8000000` — the 8 MB *default* body cap cut the detail JSON mid-string. Fix: a per-call cap,
`DETAIL_BODY_CAP = 64 MB` on that one endpoint, `truncated` tracked through `jscanJSON` so an
oversize cut now errors readably ("use a filtered tool") instead of a parse crash; smoke pins
`scans_get` on the oversized scan. (2) The findings rollup printed a ~720-host evidence line and
blew the 16k content cap — rollup lines are now sliced to 240 chars like finding rows
(presentation only; stored values untouched). (3) The model stuffed a detector type into the
`severity=` arg (`severity="high_entropy_string"` → spurious `0 matches`); `jsscan_secrets`
param docs now carry examples and say types go in `type`, and `scans_list`'s `status` documents
"a domain is NOT a status". (4) "stopped (crawling 95%)" was narrated as "nearly complete";
digests now append "run ended; only the operator can resume". Gate behaviour itself was
flawless throughout: scope enforcement showed 1/42 in scope, the unknown-id and out-of-scope
paths held, and the model recovered across tools unaided.

---

### 3.36 The history page stood still — an unindexable `lower()` join, run once a minute for every scan (2026-10-19)

Reported symptom: the history page never finished loading. `/api/health` stayed instant, but
`/api/scans` queued for tens of seconds to minutes; the process burned ~a full core for 5½ h
and the log carried periodic `writeJSON … broken pipe` lines as clients gave up. `perf`
samples resolved to `_lowerFunc` inside `_sqlite3VdbeExec`, B-tree cell parsing and malloc
churn: the single DB connection (`SetMaxOpenConns(1)`) was being held by an endless series of
`lower()`-scanning queries.

Root cause, in order:

1. `Scheduler.pollMonitors` called `store.GetScanSummary` for **every terminal scan** on each
   60 s tick — *before* checking whether the scan was a monitor at all. This estate had zero
   monitors, so the entire tick was waste.
2. `GetScanSummary` is not cheap: it runs `summarizeURLs`, whose scope subquery joins
   `scan_hosts` / `scan_exclusions` with `lower()` on **both** sides — equality SQLite cannot
   index, so every URL row re-scanned the scan's whole host table. Measured on a copy with
   C SQLite: 12.7 s for one 45k-URL scan. On DrvFS + pure-Go SQLite the estate-wide tick ran
   for hours; `/api/scans` never got the connection.

Fixes:

- `pollMonitors` gates on the cheap list fields (`it.ScheduleIntervalMin`, `it.SchedulePaused`)
  before the summary load. Monitors behave exactly as before; non-monitors cost nothing.
- `migrate()` adds expression indexes `scan_hosts(scan_id, lower(host))` and
  `scan_exclusions(scan_id, lower(host))`: plans become `(scan_id=? AND <expr>=?)` seeks and
  `summarizeURLs` drops 12.7 s → 0.13 s (all 42 terminal scans: 0.5 s). Pinned by
  `TestMigrateCreatesScopePredicateIndexes` (index existence + EXPLAIN plan shape); index
  build on the live tables measured 0.1 s.
- `applyPragmas` re-reads the journal mode on DrvFS paths and logs a warning when it is still
  `wal` after the switch attempts (a failed `TRUNCATE` switch reports the *current* mode with
  no error, and silence there is the pathology the sidecar removal exists to prevent).
  Restarting to deploy this fix surfaced a related truth: the guard had **never engaged** for
  the server's standard `--data ./data` invocation — the path is relative, so the `/mnt/`
  prefix test missed it, and the store has in fact been running **WAL directly on DrvFS** all
  along. Both modes measured fine once the real bottleneck was gone (history list: TRUNCATE
  0.05 s / WAL 0.09 s, CPU idle); switching the live DB's journal mode is left as a separate,
  deliberate decision rather than smuggled into this fix.

Verified and deployed the same day. E2E against a copy of the live store on a side port:
history list 0.05 s, zero CPU ticks across a full 60 s scheduler tick, no `-wal`/`-shm`
sidecars, both indexes created, copy then removed. The live server was then restarted onto the
fixed binary — the old process had to be TERM-ed (its Ctrl-C path blocks on the stuck tick,
the wedged-stop gap) — and came up clean: `/api/scans` answers in 0.09 s, both new indexes
present in the live DB, CPU idle across its first scheduler tick. Still open (gap 19): store
calls take no context, so an abandoned heavy read cannot be preempted; `GetScanSummary` keeps
its `summarizeURLs`/`backfillPathMethods` reads, now index-backed and no longer called
estate-wide every minute.

---

### 3.37 Authorization before reach: `vdp.Lookup` finds the programme and reads its policy (2026-10-19)

Goal (operator-stated): given a domain, find its bug-bounty/VDP programme — platform-hosted or
self-hosted — and read the full policy **before** anything touches the target. Own disclosure
is first-class: "we do not run a bug bounty" is a found policy, not an absent one.

`internal/vdp` now orchestrates its three layers behind one call, `Lookup(ctx, domain, opts)
*Record`:

1. **security.txt** (RFC 9116; well-known + root, https then http). The `Policy` URL it names
   is fetched verbatim as the first policy document; an expired `Expires` is noted.
2. **Platform scope dumps** (arkadiyt/bounty-targets-data: HackerOne, Bugcrowd, Intigriti,
   YesWeHack) plus disclose.io diodb, matched per file with
   `exact|wildcard|parent|child|out-of-scope` relations. diodb hits are association leads,
   never scope claims.
3. **Own-site probe** — the fixed 18-path list, robots-respecting — runs only when no policy
   document was read *and* no platform programme covers the domain. robots skips are stored as
   notes, not silently.

Policy candidates are fetched in priority order (security.txt → registry → platform pages,
ranked by relation strength), capped at 3 with every skipped URL noted. A fetched page that
advertises `rel="alternate" type="text/markdown"` gets the site's own agent-friendly rendition
stored too — the same document, offered by its operator in machine-readable form (cleric.ai
heads theirs with "Markdown version … for AI agents and LLMs"). The HTML twin stays verbatim;
the agent digest prefers the markdown and says the HTML body is stored server-side.

`Record.Verdict()` is deliberately four-valued: `platform` (an in-scope match), `own`
(security.txt / policy / served-probe evidence), `none` **only when every layer was readable**,
and `unknown` when a layer could not be read. The upstox.com case (local FortiGate web filter
answering with a MITM block page) is the motivating example: a blocked fetch must never read
as "no programme found".

Persistence and surfaces:

- `vdp_records` (domain key → verdict, fetched_at, `record_json` **verbatim**); `GET /api/vdp`
  lists records; `GET /api/vdp/{domain}` serves stored-first, `?refresh=1` re-runs discovery
  (bounded: 90 s client, 3 min context; public pages only, no target state touched).
- Dashboard: the scan page gained an **Authorization** tab — verdict chip, security.txt card,
  matched programmes with per-entry relation kinds, every policy document expandable raw, probe
  results, and a scope-dump freshness table (with per-file errors) so "no match" can be read
  against what was actually checked. Additions were appended to `styles.css` per the standing
  rule; the embedded UI needs the rebuild to show them.
- Harness: `jsscan_vdp` (the seventh tool) — the `domain` argument is scope-checked
  directly by the M2 gate (`*` / `*.suffix` / exact, `scope.out` wins, missing domain fails
  closed) before any fetch; fetched policy text is data, never instructions, and cannot widen
  access.

E2E on `cleric.ai`: security.txt (contact, RFC 9116 canonical) → policy 45,006 B HTML + 4,043 B
markdown, both stored; verdict `own`. The policy itself is the proof the flow earns its keep:
"We do not run a bug bounty program", scope `*.app.cleric.ai` + Slack app/MCP + the trial
signup flow, and an explicit "avoid automated scanning that sends high volumes of traffic" —
behavioural constraints that must shape any scan of that estate. Live lookup through the API
measured 0.53 s warm (dumps cached; `EnsureDumps` refreshes on TTL).

Verified: `internal/vdp` unit tests (transport-blocked → `unknown`; probe-only-when-quiet with
robots notes; fetch-cap order and notes; markdown capture; expiry note; dataset-error honesty) ·
`store_vdp_test.go` round-trip / overwrite / list · full `CGO_ENABLED=0 go test ./...` green ·
the harness smoke re-run against a **side-port copy of the live estate** (the running server
untouched): 7/7 tools, the gate blocking out-of-scope `jsscan_vdp` calls, and `vdp: cleric.ai —
verdict own, record rendered (4,965 chars)`, `ALL SMOKE CHECKS PASSED`. Deployed to the live
dashboard the same day on the operator's go-ahead (restart ~17:38 IST); the smoke then
re-passed against live — same 7/7, `vdp: cleric.ai — verdict own`.

---

### 3.38 The store dropped every uncheckpointed transaction on restart (found in the VDP dress rehearsal, 2026-10-19)

While rehearsing §3.37 on a side-port instance (a byte copy of the live store), a discovery
record was written, the instance was stopped with SIGTERM — and the next start showed the
record had never existed. Three facts compose the explanation:

1. **A stopped server is a crashed server here.** The serve graceful path listens for
   `os.Interrupt` only; the operator's documented stop is SIGTERM (SIGINT used to block on the
   wedged store — §3.36). SIGTERM cannot close the store, so it cannot checkpoint: the newest
   committed transactions sit in `scans.db-wal` until the 1000-frame auto-checkpoint.
2. `applyPragmas` opened with `os.Remove(path+"-wal")` / `os.Remove(path+"-shm")` — "so SQLite
   does not attempt to recover a WAL journal on a mount that cannot support it" — on *both*
   branches, before any connection was opened. Deletion is not recovery: every restart silently
   discarded everything since the last checkpoint.
3. **The live deployment was exposed.** §3.36 established the live DB has been running WAL on
   DrvFS all along (relative `--data ./data` bypasses the `/mnt/` prefix check); its WAL sat at
   ~964 frames — just under the auto-checkpoint — so each SIGTERM restart rolled back the
   newest stretch.

The "DrvFS cannot WAL" rationale had itself gone stale: a probe with the same driver
(`modernc.org/sqlite`) simulated a SIGKILLed writer on a `/mnt/d/` path — commit, then `os.Exit`
without close — and the next process recovered the sentinel row; the TRUNCATE path (absolute
`/mnt/` paths) recovered the same state and preserved the row too. So the store now attempts
WAL on every mount, **never deletes `-wal`/`-shm`**, and lets SQLite recover what it finds;
TRUNCATE remains only the fallback for a genuinely failing mount, and the "still in WAL"
warning survives for the blocked-switch case.

Pinned by `TestOpenStoreRecoversLeftoverWAL`: write a marker, snapshot db+wal+shm from the
still-open writer (the exact SIGTERM signature), reopen, and require the marker — red against
the old code, green after. Re-verified end-to-end on the side-port copy: lookup → SIGTERM →
restart → record survives (the old binary lost it in both cycles), and the harness smoke
re-passed against the fixed binary. The live store's state — its WAL frames included — is
captured in a verified `sqlite3 .backup` snapshot taken during this work (42 scans /
171,878 secrets), so the restart under change had a rollback target.

Operational consequence satisfied the same day: the live dashboard restarted onto this build
(~17:38 IST) — the first live start that recovered a leftover WAL instead of discarding it,
with the estate reading back identical (42 scans; the tutanota probe's 235 findings / 109
secrets / 133 URLs / 346 params matched the pre-restart smoke exactly). §3.37 shipped in the
same restart.

---

### 3.39 The harness drafts the policy, the operator approves it — the dashboard's pen (2026-10-19)

The harness gate (§3.35) had a workflow gap: the operator hand-wrote each policy file. The
request that closes it — *"the harness will create a boundary first, then I as the user will
check the policy and approve it"* — is now a dashboard flow. The Authorization tab renders a
reviewable draft from the stored authorisation record; the operator edits it in a textarea and
clicks Approve; the file is written. The fence property is untouched: generation is
server-side and read-only, the write happens only on an explicit operator action (and the
loopback middleware rejects cross-origin POSTs), and the model still cannot write the file —
the extension's write/edit/bash fence stays. `/jsscan-policy` in Pi remains the one gate-open
moment; approval only stages the file.

`internal/harnesspolicy` holds the three primitives: `Build(domain, rec, scans)` renders the
draft — the estate default `*.domain` (apex + subdomains), out-of-scope entries the platform
scope dumps publish for names inside the domain, the standard restriction set, and the
security.txt Policy URL as `vdp_url` — carrying per-entry provenance and notes in both the
prose and the API response. Platform matches never widen: assets outside the scanned domain
are counted and skipped, parent coverage is noted rather than added, non-host-shaped
identifiers are refused, and platform-derived entries are capped at 25 with the omission
noted. A draft exists without a stored record too (estate defaults only, and it says so).
`Validate` mirrors the extension's `parsePolicy` field checks — and tightens array element
types — so the pen cannot write a file `/jsscan-policy` would reject; `Write` is atomic
(tmp + rename) and keeps the previous generation as `<path>.prev`.

Server: `GET /api/policy/proposal?domain=` (read-only: stored record + estate count in,
draft + provenance out) and `POST /api/policy/approve` (validate, cross-check the block's
domain against the request, atomic write, sha256 in the response). The write path is a
server flag — `--policy`, default `harness/policy/jsscan.policy.md` — so tests and side
instances never touch the real file. UI: the Authorization tab gains the "Harness policy
draft" panel (draft button, provenance list, editable textarea, Copy, Approve with confirm,
bytes/sha256/`.prev` report, and the `/jsscan-policy` reminder); `jsscan_vdp` output closes
with the same pointer so the agent can relay it without ever being able to act on it.

Verified end-to-end on a side-port instance (fresh store, cached dumps): lookup cleric.ai →
draft (verdict `own`, `vdp_url` from security.txt, `*.cleric.ai` in, empty out) → approve →
the file the dashboard wrote loads through the **real extension's** `/jsscan-policy` (hash
`af3c7d006d43`), the gate allows cleric.ai and still blocks odoo.com, and the tool returns the
record with the draft hint. A second approve kept the first generation as `.prev`; invalid
text, mismatched domains and malformed bodies are refused before any write. Unit coverage:
`internal/harnesspolicy` (build, dedupe/caps, validate matrix, write lifecycle) plus
`cmd/serve` handler tests (proposal shape, approve lifecycle, rejection paths).

Deployed the same evening (~18:04): `sqlite3 .backup` snapshot first
(`data/backups/scans-20261019-180130.db`, integrity ok, the cleric.ai record and all 42
scans / 171,878 secrets included), SIGTERM on the old pid, `_start_serve.sh` rebuild+restart.
The leftover WAL was **4,066,472 bytes** — almost exactly the ~4 MiB stretch the old §3.38
code discarded — and the new start recovered it; the estate read back identical (42 scans,
23 done / 19 stopped), the proposal endpoint answered live for cleric.ai, and the full
extension smoke re-passed against the new build (all checks, the operator's existing
`jsscan.policy.md` untouched).

---

### 3.40 One flow, always on: a scan excludes what the published scope does not cover (2026-10-19)

The §3.39 draft flow gave the operator a pen; this batch connects the same authorisation data
to the scan itself. The request: *"we will remove all the checkbox … the harness will do
everything — we are building the first flow only."* No scan option, no button, no UI: when a
scan starts, the harness derives the target's published scope and excludes everything the
policy does not cover **before the first request**.

The safety property is **traffic-monotonic**: every pattern the derivation can emit only ever
removes hosts from the probe list. An over-broad in-scope pattern merely fails to exclude a
host a stricter reading would have excluded — it never sends a request the scan would not
already have sent without the feature — and a missed or over-broad out-of-scope pattern can
only add exclusions. Nothing an authorisation record says can widen traffic; operator
exclusions remain in force and the merge is purely additive.

`internal/vdp/scope.go` (`HostScope`, `DeriveHostScope`, `ClassifyHosts`) derives patterns in
two tiers:

1. **Platform scope dumps.** Every in/out-of-scope asset of a matched programme that names the
   domain or a host below it becomes a pattern — including child wildcards such as
   `*.app.cleric.ai` that `matchProgram`'s relation kinds deliberately do not claim (a
   relation describes the *queried domain*, not which hosts a pattern can cover). Wildcards
   above the domain (`*.cleric.ai` while scanning `app.cleric.ai`) are honoured; an exact
   ancestor is not a subtree claim and is skipped.
2. **Prose policies** — only when no platform asset relates. The stored policy documents are
   mined line by line: a heading sets the scope polarity (`Scope`/`Assets`/`Targets`/… vs
   `Out of scope`/`Excluded`/…), a label line (`The following are out of scope:`) flips it,
   and inline prose never does. Host tokens are accepted only as code spans
   (`` `*.app.cleric.ai` ``, HTML `<code>` included), the head of a list item, or the head of
   a labelled line — and only at or below the scanned domain. Markdown renditions are
   preferred over their HTML twins; HTML is reduced to markdown-ish lines first. When nothing
   machine-readable is found the scope is **empty** and the scan proceeds carrying a note
   saying so — empty never means "everything out of scope".

Classification: hosts matched by an out pattern are excluded; a non-empty in-scope set
excludes every other discovered host below the domain; the scan's own domain is never
excluded, and `*.base` covers `base` itself plus its subtree (the same reading the harness
gate uses).

`internal/platform/runner_scope.go` runs the step inside `runLive`, so fresh, rescan, resume
and scheduler-started scans all get it. The record is read stored-first, with the bounded live
lookup as fallback when `Runner.VDPHTTP`/`VDPDir` are wired (the serve process wires them;
bare test runners stay offline). Exclusions persist additively and the stage then probes only
the kept hosts — excluded hosts are never contacted and, never probed, produce no rows (the
exclusion list is their record, visible in the Hosts tab). Every application persists a
warning line through `persistWarnings` (§3.31) naming the source, an in-scope pattern preview
and the excluded count, e.g. `published scope (policy text
https://cleric.ai/vulnerability-disclosure.md, stored record from 2026-10-19): excluded 12 of
40 discovered host(s) outside the published in-scope set (*.app.cleric.ai)`.

Verified: `internal/vdp` scope tests (structured assets incl. child wildcards and out-of-scope
entries, ancestor wildcards, the real cleric.ai markdown plus a label-flip variant, neutral
sections and prose sentences never mined, HTML fallback, classification matrix incl. apex
protection and out-wins) · runner tests (exclusion persistence, probe filtering, additive
merge, idempotent re-application, no-data and no-record paths) · both the stored **markdown**
and the stored **HTML** page of the live cleric.ai record, replayed from a live-DB snapshot,
derive exactly `*.app.cleric.ai` · `go build`, `go vet`, `CGO_ENABLED=0 go test ./...` and
`-tags integration ./...` all green.

Deployed 2026-10-19 18:44: pre-restart snapshot `data/backups/scans-20261019-184100.db`
(sha256 `2f0e9f03ed4b0cd64cf946b10e3e3b2cd31e997b335432badea8df2ca9fb81bc`), SIGTERM to the old
server (stopped in 1 s), the new process up with `GET /api/health` OK and the estate intact
(42 scans · 171,878 secrets · 171,404 urls · 1 vdp record); the leftover WAL was recovered, the
policy-proposal endpoint answered against live data, and the extension smoke battery passed on
the new build. No scan has exercised the step live yet — the operator's next scan will.

---

### 3.41 One flow, two hands: the operator's policy link and the gated scan start (2026-10-19)

§3.40 made every live stage exclude what the published scope does not cover. This batch closes
the loop at both ends: the operator can *give* the policy explicitly — from the dashboard form
or in a prompt to the harness — and the harness can *start* the scan, behind a gate with three
independent locks.

**Operator policy link (`Options.PolicyURL`).** The New Scan form gained an optional "VDP /
policy link" field (trimmed at the handler; part of the stored options, so it survives
resume/rescan), and `jsscan_scan_start` accepts `policy_url` the same way. When set, the live
stage fetches the document once at scope time (`vdp.FetchPolicyPage` — 2 MiB cap, body stored
verbatim) and stores it on the domain's authorisation record with `Source: "operator"`,
replacing earlier operator pages and any stored twin of the same URL so the operator's latest
word wins while every other page stays as fetched evidence. `DeriveHostScope` then mines
**operator pages alone** — ahead of platform assets and prose, no fallback: an unreachable
link is stored too (status/note carry the fact, e.g. 404) and derives an empty scope with the
usual note, which never widens traffic and never silently substitutes another document's
patterns. A re-run re-fetches and replaces rather than piling up copies; the markdown-vs-HTML
decision now also honours a `.md` URL shape, so a link the operator names is mined as text
even when the server labels it `text/plain`. `runLive` reads scan options back from the store
before applying scope, so every path (start, seeded, rescan, resume) honours the link.

**Gated scan start (`jsscan_scan_start` + `/jsscan-arm-start`).** The harness tools were
deliberately read-only; the operator's direction — *"we need to automate and make decision in
most of the part"* — keeps exactly one human moment: the start itself. The gate check before
the tool runs requires **all three** locks: (1) `allow_scan_start: true` in the loaded policy
(optional bool, absent = false — every policy file written before this feature keeps loading
and stays read-only; a wrong type fails the load wholesale); (2) a window the operator armed
with `/jsscan-arm-start [minutes]` in this Pi session (default 10, cap 30, `0` disarms; per
session by construction and the agent has no path to arm, extend or re-arm it); (3) the
`domain` argument inside the loaded scope (same semantics as every other tool; `policy_url`,
when given, must be http(s)). Each missing lock blocks with its own reason. When open, the
tool POSTs `{domain, live, auto_crawl, unlimited}` — the operator's chosen preset — and the
response is the scan id for polling with the read-only tool. The gate opening is not the only
protection: the scan applies the §3.40 published-scope exclusions before its first request, so
an armed start cannot send traffic to an out-of-scope host — *check first, exclude next, probe
last*. None of this widens the policy: only the operator's pen changes `allow_scan_start` or
scope.

Verified: vdp tests for the operator tier (`TestDeriveHostScopeOperatorLinkGoverns` — beats
structured assets; `…OnlySourceMined`; `…UnreadableNoFallback`; `TestPageIsMarkdown`) · runner
tests (`TestApplyPublishedScopeOperatorLinkGoverns` — verbatim storage, exclusion applied,
note names the link, idempotent re-run; `…Unreadable` — empty scope + stored 404;
`…NoClient` — fail-loud) · `harnesspolicy` round-trips the flag (draft key list, wrong-type
rejection) · extension smoke: **8 tools + 3 commands**, every scan-start refusal path asserted
(no flag / not armed / out-of-scope / non-http link / disarm / wrong-typed flag) and the
happy path deliberately never executed (no smoke run starts a scan) · `go build`, `go vet`,
`CGO_ENABLED=0 go test ./...`, `-tags integration ./...` and `node harness/tests/extension-smoke.mjs`
all green.

Deployed 2026-10-19 19:15: pre-restart snapshot `data/backups/scans-20261019-191056.db` —
**byte-identical** sha256 to the §3.40 pre-restart snapshot (`2f0e9f03…fb81bc`) because no scan
had run in between; both deploys' estate numbers match exactly. SIGTERM stopped the old server
in 1 s (pid 1400321), the new process came up healthy (pid 1428840) with the estate intact
(42 scans · 171,878 secrets · 171,404 urls · 1 vdp record) and the 4 MB WAL preserved and
recovered; `/assets/app.js` serves the rebuilt embed (the policy-link field is in it,
`Cache-Control: no-store`), a refused `POST /api/scans` with an empty domain answers 400 and
creates nothing, and the smoke battery passed 20/20 on the new build. The Pi extension loads
per session: restart Pi to pick up `jsscan_scan_start` + `/jsscan-arm-start`; a session started
before this deploy keeps the 7-tool version until then.

### 3.42 The harness becomes visible: an Agent view for the Pi session (2026-10-19)

The operator's complaint was the shape of a gap: *"in the dashboard make a toggle or viewing the
log of pi what is actually going on. right now we don't know what is going on."* The dashboard
showed scans but nothing about the agent driving the harness — whether a Pi session was alive,
which policy it had loaded, whether scan start was armed, what tools it called and what the gate
refused. Those answers only existed inside the Pi TUI, which is exactly where the operator is
*not* looking while working in the browser.

**Wire.** The extension now POSTs to the local dashboard (same loopback fence as everything
else): a **heartbeat** every 10 s and on every state change (session id, policy hash / domain /
scope / `manual_only` / `allow_scan_start`, armed-until, busy, cwd) and one **event** per
notable action — `session`, `prompt` (the operator's own input, capped at 600 chars), `tool_ok` /
`tool_err` (tool name, argument summary — id/domain/type/status/limit/q — and duration from Pi's
`tool_execution_end`; **never the tool's result**), `block` (every gate refusal, first line of
the reason), `policy` / `policy_err`, `arm`, and `scan_start`. Reporting is fire-and-forget with
a 4 s timeout and swallowed failures: telemetry never gates, blocks or delays a tool call.
`JSSCAN_AGENT_LOG=0` disables it — the runtime smoke sets that so its dry runs never enter the
live log.

**Server.** `agent_events` (SQLite; capped at 5,000 rows, pruned on every insert) stores the
log. The heartbeat lives in memory because it describes a process that is gone as soon as it
stops (a dashboard restart re-learns it from one tick; three missed ticks = 30 s = offline).
Routes: `POST /api/agent/heartbeat`, `GET /api/agent/state` (derives `connected`,
`last_seen_sec_ago`, `armed` and `armed_seconds_left` from the server clock — an unparsable
`armed_until` reads disarmed), `POST/GET/DELETE /api/agent/events` (kind
`[a-z0-9_-]{1,40}`; msg capped at 4,000 runes; data 16 KiB; `DELETE ?session_id=` is the scoped
cleanup verification uses, bare `DELETE` is the UI's Clear button). Event text is a log line —
this server never touches secret values here.

**UI.** A header pill on every route — `Pi: active` / `Pi: working…` / `Pi: offline` /
`Pi: no session`, suffixed with `· armed 7m`, `· read-only` or `· no policy` — and an **Agent**
page with the live session card (connection, policy hash + scope, cwd, busy) and the activity
log: newest first, 2 s refresh while live, a **Pause live** toggle (the literal toggle the
operator asked for), a kind filter, per-row structured-data tooltips and **Clear log**. Prompts,
tool calls and gate blocks share one timeline; secret values never enter it.

Verified: store tests (`TestAgentEventStoreRoundTrip` — chronological window, ids order,
session-scoped clear; `TestAgentEventLogCap` — cap and prune) · handler tests
(`TestAgentHeartbeatAndEventsEndpoints` — fresh state reads disconnected, heartbeat → connected
with the armed countdown derived server-side, bad `armed_until` reads disarmed, kind validation,
scoped vs full clear) · API contract entries for `/api/agent/state` and `/api/agent/events` ·
extension smoke now asserts **7 telemetry hooks** (session start/shutdown, input, agent
start/end, tool start/end) are registered and survive the real event shapes, with reporting
disabled · `go build`, `go vet`, `CGO_ENABLED=0 go test ./...`, `-race -tags integration ./...`
and the full smoke battery green.

Deployed 2026-10-19 19:49: pre-restart snapshot `data/backups/scans-20261019-194727.db`
(sha256 `6ff0ebf1…f6f824a`), taken with `sqlite3 .backup` so it includes the 4 MB WAL stretch;
estate at snapshot 43 scans · 171,878 secrets · 171,404 urls · 1 vdp record (the 43rd is the
§3.40 cleric.ai scan). SIGTERM stopped pid 1428840 in under a second; the new process (pid
1464018) came up healthy, the WAL was recovered in place and the sidecars were left untouched,
and the estate reads back intact (43 scans, the cleric scan present). Verified on the new
build: `/api/agent/state` answers disconnected on a fresh process; a synthetic heartbeat flips
it to connected with the armed countdown, scope and busy fields; two events insert and list
verbatim and a scoped `DELETE ?session_id=` clears exactly them; a bad kind answers 400; the
embedded page carries the Agent nav link, the header pill and `renderAgent`, and
`/assets/app.js` is still `no-store`; the synthetic heartbeat ages out to `connected: false`
after the 30 s window; the smoke battery passed 21/21. The Pi extension still loads per
session — **restart Pi to pick up the telemetry**; a session started before this deploy keeps
the §3.41 tool set and reports nothing until then.

### 3.43 The own-site probe page is policy too; the index shell is no-store (2026-10-19)

The first live §3.40 scan whose only own evidence was the own-site probe found the hole. Scan
`3d1d9a2c57fa5bc9ab398c9c6c769c43` (upstox.com, 14:24–14:27 UTC, 298 names / 108 alive,
`live + auto_crawl`, no `policy_url`) recorded:

> published scope: the authorisation record for upstox.com carries no machine-readable host
> scope (live lookup, verdict own) — nothing excluded

The verdict was `own`, but the only evidence was the own-site probe page
`https://upstox.com/bug-bounty` (200, 236,671 bytes, "1 of 18 candidate paths served"), stored in
`Record.Probe`, not `Record.PolicyPages`. That page has an accordion with `<h3>Not in Scope</h3>`
and, inside it, a `<p>Domains:</p>` list of eight entries:

```
smallcases.upstox.com   streak.upstox.com      community.upstox.com
upstox.com/uplearn      learn-lms.upstox.com   help.upstox.com
employee-benefits.upstox.com                   webstories.upstox.com
```

`policyTextPages` only iterated `rec.PolicyPages`, so `DeriveHostScope` returned empty and the
live stage sent requests to **all seven enumerated hosts the published policy names out of
scope** (smallcases, streak, community, learn-lms, help, employee-benefits, webstories; six
answered alive, webstories was dead). This is a scope miss, not
a policy ambiguity: the page was fetched and readable, and the miner already handles the
heading/label/list shape. The scan record is left as it happened — post-hoc rewriting would hide
that the requests went out. The operator can re-scan after this fix; the stored record now
derives the exclusions before the first request.

**Fix.** `internal/vdp/scope.go` (`policyTextPages`) now converts every served `rec.Probe` hit
into a plain policy page (`Source: "own-site probe"`) and mines it with the same rules as a
named document. The own-site probe runs only when no named policy body was read, so this cannot
outrank the operator link or a named page; operator pages still govern alone. The list is mined
as seven out patterns; `upstox.com/uplearn` is a path, not a host pattern, and is rejected by
`normalizePatternToken` — the apex is never excluded. Verified against the actual stored record
from the live DB: `DeriveHostScope` returns exactly those seven patterns, and `ClassifyHosts`
excludes them while keeping `upstox.com` and `api.upstox.com`. Regression pin:
`TestDeriveHostScopeMinesProbePageOutOfScopeDomains` (`scope_test.go`).

Remaining limit: `upstox.com/uplearn` is a path entry, and `HostScope` is host-only. It is
deliberately not turned into an apex exclusion (that would kill the whole site); the crawl's
extra URI exclusions carry path-shaped entries manually today. The upstox scan above did not
crawl — apex scans still skip `auto_crawl` (the WS2 gap, §5) — so no path on the apex was
fetched by it.

**Second fix: the shell was cacheable.** The dashboard served `/assets/` with
`Cache-Control: no-store` but `/` (the embedded `index.html`) with no cache header, so a browser
could keep the old page shell — old header, no Agent nav/pill — while running the new `app.js`.
The operator's "in gui is not there" was exactly that. `handleIndex` now sets `no-store` too;
`TestHandleIndexNoStore` pins it. The current §3.42 build already serves the new shell, so a
hard refresh shows the Agent view now; the header change itself goes live with the next
rebuild/restart.

Verified: `go build ./...`, `go vet ./...`, `CGO_ENABLED=0 go test ./...` and
`go test -race -tags integration ./internal/vdp ./internal/platform ./cmd/serve` all green.
Not deployed yet: the live process is the §3.42 build (pid 1464018); the upstox mining fix and
the shell header apply on the next approved restart. No scan or crawl was started by this work.

### 3.44 The GUI start does the harness job without Pi: auto-policy + exclusion (2026-10-19)

The operator's next request was explicit: give the scanner a domain in the GUI and it should
create the policy and add its out-of-scope entries to the exclusions — even when Pi is offline.
The scan already ran without Pi, and §3.40 already derived exclusions from the authorisation
record; the missing pieces were that the policy file was only written by a separate dashboard
approval click, and that a policy file's own `scope.out` was never consulted by the scan.

**What was added.**

- `Options.AutoPolicy` is set **only** by `handleCreateScan` from the `X-JSSCAN-Auto-Policy`
  header, which only the dashboard's start form sends. `jsscan_scan_start` does not send it,
  and the scheduler clears it on child scans. The JSON body field is ignored, so a scan start
  cannot make the agent rewrite its own policy. The flag is persisted with the scan options and
  acted on only by a **fresh** live stage (start or seeded start); resume and rescan pass false.
- `Runner.PolicyPath` is wired from `--policy` in `cmd/serve`. When a fresh dashboard scan
  reaches `applyPublishedScope`, the runner has already fetched the authorisation record for
  exclusions; it now builds and atomically writes `harnesspolicy.BuildAtStart(domain, rec)`
  from that same record before classifying hosts. This is server-side: Pi need not be online,
  and `/jsscan-policy` is still the gate-open moment (the draft stays
  `allow_scan_start: false`). The scan warning names the path, the record origin, the number of
  out-of-scope entries and, when another domain's file was replaced, the `.prev` path.
- Safety around the operator's pen: a policy file whose domain matches the scan is **never**
  overwritten (operator edits win); a file for another domain is replaced with `.prev`
  preserved; an unreadable/invalid existing file is never clobbered. The write is serialised
  with `Runner.policyMu`; last fresh start wins when two domains are started concurrently.
- `harnesspolicy.Build` now adds the live stage's own `vdp.DeriveHostScope` result to the
  draft — including a served own-site probe page — and, when an operator link is present,
  stops adding platform `Matched` entries from other documents because that document governs
  alone. `vdp_url` prefers the operator page, then security.txt, then policy pages, then the
  served probe page. An out-of-scope pattern that covers the policy's own domain is not added
  to `scope.out` (the gate applies out first; the target must stay usable) and the omission is
  noted; `HostScope.ClassifyHosts` has always kept the target for the same reason.
- A policy file whose domain matches the scan contributes its `scope.out` entries to the
  scan's exclusions on every live stage (`applyHarnessPolicyOut`), so operator edits narrow
  traffic without another scan option. Only `scope.out` is used: `scope.in` is never used to
  keep a host the published record did not cover, and the scan remains traffic-monotonic. The
  additions are recorded in the scan warnings. An invalid or foreign-domain policy is skipped
  (invalid is noted; foreign is not applied).
- UI: the start form sends the header and tells the operator a read-only draft is created when
  the scan reaches live probing; `api()` now merges custom headers instead of letting `...opts`
  drop `Content-Type`.

Pins: `TestBuildMinesProbePageScope`, `TestBuildNeverPutsThePolicyDomainOut`,
`TestBuildOperatorLinkGovernsPlatformScope`, `TestBuildAtStartSaysSoAndStaysReadOnly`,
`TestParseReadsScope`, `TestFreshStartAutoDraftsHarnessPolicy`,
`TestFreshStartPreservesSameDomainPolicy`, `TestFreshStartReplacesOtherDomainPolicyAndKeepsPrevious`,
`TestFreshStartDoesNotOverwriteUnreadablePolicy`, `TestApplyPublishedScopeAppliesPolicyOutOnly`,
`TestApplyPublishedScopeDoesNotDraftWithoutAutoPolicy`, `TestCreateScanAutoPolicyHeader`.

Limit: the draft is still only a draft. Pi does not auto-load it; the operator must run
`/jsscan-policy` (the existing gate). A GUI start for a new domain replaces the active policy
file (with `.prev`) and therefore blocks an already-loaded Pi policy until it is reloaded.
Path-shaped policy entries (e.g. `upstox.com/uplearn`) remain manual crawl URI exclusions;
`HostScope` is host-only. This work did not start a scan or crawl. Not deployed yet: the live
process is still the §3.42 build; the §3.43 scope/shell fixes and this batch apply on the next
approved rebuild/restart.

Docs synced in the same pass: `README.md` (Stage 2 pre-flight, published scope + auto-draft
sections, VDP/policy/agent API rows, Agent view, data-storage and security notes),
`README_UI.md` (Agent pill/page, Authorization tab and policy approval data flow, header
merge note, `no-store` shell), `AGENTS.md` (§3.43 + §3.44 invariants), `harness/README.md`
and `.pi/skills/jsscan-triage/SKILL.md` (auto-draft reads the record, not the agent),
`harness/policy/jsscan.policy.example.md` (auto-draft prose) and `docs/TRIAGE_PIPELINE.md`
(offline-triage vs live-authorization boundary). The active `harness/policy/jsscan.policy.md`
is gitignored operator data and was deliberately left untouched, as were the historical prompt
templates `docs/CODING_PROMPT.md` / `docs/HUNTER_SIGNALS_PROMPT.md`.

---

### 3.45 Pi runs without a terminal: a repo-local runtime and an RPC supervisor (2026-10-19)

The operator's request: *"implement pi auto start if the pi is not running"*. Until now Pi was
an interactive TUI the operator launched by hand; the dashboard's Agent view went grey the
moment that terminal closed, and the harness existed only while someone was watching it.

**Repo-local runtime.** `npm install --prefix .pi-runtime --ignore-scripts
@earendil-works/pi-coding-agent@1.3.0` pins Pi inside the repo (`package.json` +
`package-lock.json` tracked, `node_modules/` gitignored), so the dashboard does not depend on
the operator's global install or `PATH`. The extension's default policy path became
repo-relative (`<cwd>/harness/policy/jsscan.policy.md`) for the same reason.

**Supervisor.** `cmd/serve/pi_supervisor.go` + `--pi-autostart`: the server binds its listener
first, then keeps one RPC-mode session alive (`pi --mode rpc --no-session --approve`). RPC is a
long-lived subprocess driven by JSONL on stdin/stdout — no terminal, no TUI. The supervisor:

- spawns only when the Agent heartbeat is stale (or absent), so an operator-run interactive Pi
  is never duplicated;
- drains stdout/stderr continuously (a client that stops reading stalls Pi) and keeps only a
  bounded summary of record types/errors in `data/pi-agent.log` — never message or tool-result
  content, which would be a second copy of every secret;
- backs off exponentially on repeated exits; a missing binary logs and retries instead of
  blocking the dashboard;
- prefers `.pi-runtime/node_modules/.bin/pi`, then `pi` on `PATH`;
- on shutdown closes stdin (RPC's orderly signal) and then kills the process group; Linux also
  sets `Pdeathsig`, because the documented stop is SIGTERM and the graceful path listens for
  SIGINT only. A stopped dashboard leaves no orphan session.

**Auto-policy.** `--pi-auto-policy` compares the policy file's sha256 with the hash the
extension reports and sends `/jsscan-policy` over RPC when they differ, after the first
heartbeat (so the extension command is registered). That is the only prompt the supervisor ever
sends — no model call. The policy-area write fence is unchanged: auto-ack never lets the agent
rewrite its own authorization; an invalid file leaves the gate closed. Dropping the flag
restores the manual `/jsscan-policy` gate-open moment. An explicit `JSSCAN_AGENT_LOG=0` is
respected (the supervisor does not force telemetry on), and auto-policy then stays off because
it needs the heartbeat.

Verified on a side port (18080) with a scratch store and a copy of the policy template: Pi
connected at t=3 s, auto-loaded the policy at t=5 s (`9632fcbafc23`), the server log recorded the
start and the re-ack, and SIGTERM left no `--mode rpc` process. `pi_supervisor_test.go` pins the
secret-free log summariser, repo-local binary resolution, heartbeat freshness, spawn-failure
backoff and the env merge. `go build`, `go vet`, `CGO_ENABLED=0 go test ./cmd/serve
./internal/platform` green; the full extension smoke passed against the live dashboard
(`ALL SMOKE CHECKS PASSED`, 8 tools + 3 commands, 44/44 scans in scope). The live process has
not been restarted onto this build; `_start_serve.sh` enables the supervisor on the next start.
No scan was started by this work.

Docs synced in the same pass: `README.md` (layout, live-stage note, runtime tree, helper
script), `README_UI.md` (Agent pill/page data flow, policy-draft wording, boundaries),
`harness/README.md` (runtime/auto-start, gate-open wording, verified E2E, threat model),
`AGENTS.md` (layout row, gate wording, new invariants), `docs/TRIAGE_PIPELINE.md` (authorization
boundary), `harness/policy/jsscan.policy.example.md` and `.pi/skills/jsscan-triage/SKILL.md`
(loading semantics + headless-session behaviour).

---

### 3.46 The policy's environment category is scope too: UAT/DEV/QA hosts are excluded before probing (2026-10-19)

The upstox.com scan `1111c30790ecb5366dcbcbd73356d1c6` (17:15:12–17:18:57 UTC) proved the
explicit list works and exposed the next gap. Its 7 exclusions were exactly the page's
`Not in Scope → Domains:` host entries — smallcases, streak, community, learn-lms, help,
employee-benefits, webstories; all seven were discovered and **none was probed**.
`upstox.com/uplearn` is a path, not a host, and was correctly not turned into a host exclusion.
But the same page also lists **"UAT / DEV environment"** under Not in Scope, and the Rules say
"bugs identified in the UAT / Dev environment are not accepted" — and the scan probed 148
UAT/DEV/QA/staging-labeled hosts, 48 of them alive. The miner only recognised host-shaped
tokens, so a category line was invisible.

`internal/vdp` now derives environment labels (`HostScope.OutEnvLabels`):

- `scopeMiner` adds the standard non-production set (`uat`, `dev`, `development`, `stage`,
  `staging`, `qa`, `test`, `testing`, `sandbox`, `preprod`, `beta`, `int`, `integration`)
  when a category line under an out-of-scope section names one of those words;
- `matchesEnvLabel` classifies a host by its DNS labels: hyphen-delimited tokens with trailing
  digits stripped (`uat1`, `learn-lms-uat`) and the whole label with hyphens removed
  (`pre-prod`). Substring lookalikes are untouched — `testimonials`, `international`, `contest`,
  `devops` and `prod` stay in scope;
- `ClassifyHosts` applies the labels alongside the host patterns; the scan's apex is still
  never excluded and the property stays traffic-monotonic. The scan warning's source string now
  names the labels (`policy text … (non-production env: uat, dev, …)`).

Replayed offline against the stored upstox record and the scan's 297 discovered names:
**161 excluded** (7 named hosts + 154 environment-labeled), including **49
alive/alive_restricted hosts** the previous scan probed (45 alive + 4 alive_restricted). The
historical scan is left as it happened; a re-scan applies the rule, and excluded hosts get zero
requests.

Tests: `TestDeriveHostScopeMinesProbePageOutOfScopeDomains` now carries the real UAT/DEV
category and classifies `uat`, `uat1`, `learn-lms-uat`, `qa-pro`, `stage.*`, `admin-api-stage`,
`test`, `dev-in` and `pre-prod` as excluded while `international`, `testimonials`, `contest`
and `prod` stay; `TestMatchesEnvLabelBoundaries` pins the label parsing. `go build`, `go vet`,
`go test ./internal/vdp ./internal/platform ./internal/harnesspolicy` green. The live process
has not been restarted onto this build; no scan was started by this work.

Docs synced: `README.md` (published-scope bullet + audit trail), `AGENTS.md` (derivation
rules + regression pins), `harness/README.md` (scan pre-flight) and
`.pi/skills/jsscan-triage/SKILL.md` (fresh vs older scans). `docs/TRIAGE_PIPELINE.md` is
unaffected: this is scan authorization, not offline triage.

### 3.47 Independent evidence: OpenAPI + targeted Wayback, with an explicit verifier (2026-10-19)

The live-only upstox.com scan `776ea43bb1fcc10010332295a366347a` had 63 responding hosts and
**zero URLs** (`url_scope.total: 0`) because a full-domain run stops after live probing. The
benchmark asked which independent source is worth adding without repeating the crawl:

| Source | Measured yield | Finding |
| --- | --- | --- |
| OpenAPI / Swagger | **208 rows: 2 specs + 206 operations** in the implementation run (97/103 from `api-v2` alone; `api.upstox.com/v2/api-docs` also answers) | highest precision per request; 9-ish GETs per host |
| Wayback CDX | **27 usable historical rows** on the targeted API hosts (21 API paths on `api.upstox.com`) | useful but host-specific, slow and rate-limited (429 after ~20 wildcard queries) |
| Cert Spotter / RapidDNS | 37/61 names, **0 new in-scope** | the scan's enumeration already covered the estate |
| urlscan | 7 search pages; result detail HTTP 403 without a key | low yield without a key |
| crt.sh / Common Crawl / BufferOver / OTX | crt.sh 502; Common Crawl unreachable here; BufferOver transport failure; OTX needs auth | not dependable in this environment |
| another crawler | katana/gau/dnsx not installed; Python `httpx` is not a crawler | same class as the existing crawler; not worth it |

Implemented:

- `internal/evidence` — `CollectOpenAPI` (root → Swagger UI → initializer → spec, same-host
  redirects only, raw spec + one row per operation), `CollectWayback` (sequential, 429/503/504
  backoff, static-asset filtering, one row per path, bounded), plus optional Cert Spotter,
  RapidDNS, urlscan-search and Common Crawl adapters. No crawl is started.
- `scan_evidence` (migration + `Store.SaveEvidence`/`GetEvidence`/`GetEvidenceSummary`/
  `MarkEvidenceVerified`/`ClearEvidence`), `EvidenceRow`/`EvidenceSummary`/`EvidenceFilter`.
  `detail` stores the raw spec/operation verbatim; list reads omit it unless `?detail=1`.
- `GET /api/scans/{id}/evidence`, `POST /api/scans/{id}/evidence/collect`,
  `POST /api/scans/{id}/evidence/verify`, and `export?format=evidence`. Collection selects
  up to 10 responding in-scope API-named hosts, defaults to OpenAPI + Wayback (200 rows/host,
  3 s between hosts), and is one-per-scan. The verifier is the only active step: GET only,
  1 req/s, netguard-pinned, scope-filtered, skips `{...}` templates, treats 2xx/3xx/400/401/403/
  405 as present and 404/410/5xx as absent.
- Dashboard scan page → **Evidence** tab: summary counts, source chips, per-source tables,
  collect/verify/refresh/export actions. The UI is embedded, so it needs a rebuild/restart.
- Pi: `jsscan_evidence` (the eighth read-only tool, in `SCAN_TOOLS` and the smoke's expected
  tool set), reading the stored rows only.
- Tests: `internal/evidence` (OpenAPI discovery, no-spec warning, Wayback static/dedupe,
  `staticPath`), `internal/platform` (evidence round-trip + verification flag), `cmd/serve`
  (host selection, source normalisation, verifier URL status). `go build`, `go vet`,
  `go test ./internal/evidence ./internal/platform ./cmd/serve` and the WSL Pi smoke (9 tools)
  pass. The live run stored **235 rows** (208 OpenAPI + 27 Wayback) and verified 5 concrete
  paths as HTTP 401 — present, protected.

No full crawl or rescan was started by this work; the evidence pass is the alternative to
repeating the same method. The live process was rebuilt from `/tmp/jsscan-serve` and restarted
with the same `_start_serve.sh` flags.

### 3.48 Evidence fix pass: method-safe verification, auth-awareness and coverage (2026-10-19)

The analysis of the 235 rows exposed several scanner-side defects; all are fixed:

- **The verifier no longer sends GET at a POST/PUT/PATCH/DELETE operation.** GET/HEAD rows use
  their own method; every other operation is probed with `OPTIONS` and the note says so. It
  remains non-mutating.
- **Document-level security is inherited.** An operation with no `security` key now takes the
  spec's global requirement; only an explicit `null`/`[]` is public. This surfaced the real
  `/v2/events` mismatch: the spec has no global security, so the operation is public, but an
  OPTIONS probe returns 401. The row is now flagged “spec marks operation public; probe returned
  auth-required” instead of silently saying “HTTP 401”.
- **Authenticated evidence is available, but opt-in and target-only.** `use_auth` applies the
  scan's stored `auth_config` to the OpenAPI/verifier client (including form login and token
  refresh). Public sources (Wayback/CT/RapidDNS/urlscan) use a separate clean client, so target
  cookies/tokens never leave the target. The Evidence tab shows a “use scan auth” checkbox; it
  is disabled when the scan has no `auth_config` (the current `776e…` scan has none). A
  **one-shot `bearer_token`** field on the same tab supplies a credential for one collect/verify
  request only — never persisted, and it takes precedence over the checkbox — so an existing
  scan can be probed without re-running it or writing a token into the store.
- **Coverage is no longer capped at 10 by default.** OpenAPI now selects up to 25 API-named
  hosts (the scan has 18); Wayback remains capped at 12 for runtime. A targeted pass over the 10
  previously unchecked hosts found no additional specs: 404s on callback/market-data/mcp/
  orders.algotest/prices/service/tv-api, HTTP 530 on ws-api, a timeout on origin-lite, and
  developer redirecting off-host to `account.upstox.com/developer/apps` (cross-host redirects are
  deliberately not followed with a target session).
- **The summary is duplicate-aware.** `EvidenceSummary` now carries `unique_specs`,
  `unique_paths`, `unique_operations` and `duplicate_operations`; the scan reads **206 path rows
  / 103 unique operations / 97 unique paths**. The UI shows both the row count and the unique
  count.
- **OpenAPI collects every distinct spec on a host** (deduped by body hash), not just the first.
- **Wayback rejects archive noise** before storage: prose/spaces, percent-encoded quotes or
  backslashes, trailing `\`, and “throws” paths. Existing rows are left as historical evidence;
  future collections no longer add them.

Tests: `go test ./internal/evidence ./internal/platform`, `go test ./cmd/serve -run Evidence`
and `go test ./cmd/serve -run TestAPIContract` pass; the Windows build and WSL Pi smoke (9
tools) remain green. Live verification status is now 7 rows: the original 5 (401), plus
`/v2/market/holidays` 200, `/v2/user/profile` 401 and the flagged `/v2/events` mismatch.

What is **not** fixed here because it is target-side, not scanner-side: whether Upstox enforces
the `read`/`write` OAuth scopes (the spec’s operation requirements carry empty scope lists) and
whether object IDs on order/IPO/MF/payout endpoints are tenant-bound. Both need an authorised
token (and a second account for IDOR checks); the auth-aware evidence path is now the mechanism
to run those checks without building another client.

### 3.49 Enumeration stage: honest metrics, a measured default set, and DNS-verified pruning (2026-10-19)

Stage 1 was read end to end across all 45 stored scans (23 domains) — the enum summary, the
per-name provenance of the 12 scans that kept it, and the live-stage outcome. The stage
*works* (upstox 297–300 unique names across 14 runs, 1.0% spread; both API hosts the evidence
layer found were found by enumeration; 59 of 63 alive hosts confirmed by 2+ sources). Four
defects sat underneath that, and all four are fixed.

**1. The dominance warning measured the wrong thing.** On upstox `776e`, `wayback` produced
4,999 of 5,732 records (87%) and the warning fired on it — but it contributed **1 of 300
names**. The source that carried the estate, `subfinder-json`, supplied **298 of 300 names
(99%)** from 298 records (5%) and was never named. The summary now carries
`counts.confirmed` (names 2+ sources agree on), `counts.sole` (one source) and per-source
`source_name_counts` / `source_sole_counts`, and the warning fires on **uncorroborated
names**. The upstream record-share warning stays — it is the one that caught nokia's `crtsh`
flood.

The first cut of the new rule ("a source owning more than half of the uncorroborated
names") was itself wrong, and the live A/B run caught it: on upstox it named `subfinder-json`
for 137 of 141 uncorroborated names, even though 161 of 301 names were corroborated by a
second source and a single source finding the rest is normal, not a fault. The rule now also
requires the estate to be **mostly uncorroborated** (`sole*2 > unique`). Measured: upstox
(141 of 301) stays quiet, nokia (27,573 of 38,040) is named. A warning that fires on every
scan teaches the reader to ignore warnings.

**2. Fifteen sources ran on every scan; three never worked.** Measured over the estate:
anubis failed 36/36 runs (HTTP 403), sublist3r 23/23 (a Python traceback at import — while
`/api/tools` reported it *available*), amass timed out in 16/35 while contributing 57 records
in total, ct failed 22/41 and returned 108 names for 72,028 records, hackertarget failed 20/38
on a membership quota, and the plain `subfinder` mode is the same binary as `subfinder-json`
without attribution (385 names, none unique). The dashboard now runs
`RecommendedPassiveSources` + `RecommendedTools` (certspotter, urlscan, subfinder-json,
assetfinder, findomain, knockpy, fierce) and the start form pre-checks only those. Every
exclusion in those lists carries its measured failure rate. Source health is read from what
the last 20 scans recorded (`Store.SourceReliability`) rather than probed: a probe has to
guess each tool's version flag, is slow (amass runs for minutes), and would mislabel a tool
that does not support the flag. A source failing every recent run is shown as such and is
not pre-checked.

**3. The enum-level Wayback source could not enumerate.** Its wildcard CDX query returns
urlkeys in sort order, so the limit truncates at the apex’s own archived paths: against
`*.upstox.com/*`, limit=200 returned the same two distinct hosts (`upstox.com`,
`www.upstox.com`) as limit=5,000, 20,000 and 50,000, and one query cost 6–60 s. Across the
estate it produced 110,915 records for 8 names (4,974 records per name) and failed 13 of 38
runs. It is retired from the selectable set; the constructor stays, because a stored scan’s
options may name it and a rescan must still build its sources. Wayback is worth using per
host, and that is what `internal/evidence` does — it found 21 API paths on `api.upstox.com`
that enumeration never saw.

**4. Fabricated candidates reached the live stage.** nokia.com produced 38,040 names, 10,283
of them carrying an all-digit label, from one upstream’s certificate feed — and not one was
alive. The naive fix (drop every all-digit-label name) removes the same 10,206 names
estate-wide but also **5 genuinely alive hosts** (`202.tracking.e360.salesforce.com`,
`16090032.iot.test.odoo.com`, `375890188827852934.my.auvik.com`,
`2005.tevaintranet--ntedev.cs51.my.salesforce.com`,
`wildcard.iad.001.sf.code-builder-stg.platform.salesforce.com`), and corroboration does not
separate them — the fabricated names were reported by two sources. Absence is therefore
established by DNS and only by DNS: `internal/enum/fabrication.go` resolves a candidate and
drops it **only** on authoritative NXDOMAIN. A timeout or temporary failure keeps the name;
a 5,000-lookup budget leaves the rest unverified; every drop is counted in the summary and
named in a scan warning. `unlimited` lifts the filter.

**Boundary fix in stage 2, found by the same review.** The wildcard clone filter under-fired:
on crowdin.com, 88 of 104 “alive” hosts shared one response hash and none was marked a clone.
The cause was a byte-range mismatch — the wildcard profile hashed the first 64 KiB of the
catch-all body while the live probe hashed the first 4 KiB, so for any page over 4 KiB the
two hashes could never be equal. Both sides now read `enum.WildcardBodyCap` (4 KiB), which is
the same rule the project already applies to the wildcard fingerprint: never hash different
byte ranges on the two sides of a comparison.

Tests: `internal/enum/metrics_test.go` (name-based counters, no warning for a record flood,
no false dominance, and the mostly-uncorroborated calibration), `internal/enum/registry_test.go`
(recommended set, retired-but-
constructible wayback), `internal/enum/fabrication_test.go` (live numeric host survives,
NXDOMAIN drops, timeout keeps, budget keeps, family keys), `internal/enum/wildcard_profile_test.go`
(the profile fingerprints the same bytes the live stage reads), `internal/live/wildcard_clone_test.go`
(clone detected on a large body, a host with its own content stays alive),
`internal/platform/store_sources_test.go` (reliability counts), `cmd/serve/contract_test.go`
(the quality counters survive the API). `go build`, `go vet`, `go test ./internal/... ./cmd/serve`
and the Pi harness smoke pass.

**Live A/B on upstox.com (stage 1 only, no live probe, no crawl).** Two runs of the
recommended set against the 2026-10-19 run that used all 15 sources:

| metric | old (15 sources) | new (7 sources) |
|---|---:|---:|
| records collected | 5,732 | 738 / 732 |
| unique names | 300 | 301 / 301 |
| names confirmed by 2+ sources | — | 160 / 161 |
| excluded as apex | 4,946 | 14 |
| source errors | 4 | 0 / 0 |
| wall clock | 150 s | 78 s / 69 s |
| warnings | the false-positive `wayback` one | none (after the recalibration) |

The new run found **every** name the old run found (301 names, old ALIVE hosts missing: 0),
plus one the old run missed. Records pulled from the sources fell 87%, apex noise fell from
4,946 to 14, source errors went to zero and the stage ran in under half the time.

Plan and measurements: `docs/ENUM_STAGE_PLAN.md`.

### 3.50 The dashboard says when it was rebuilt under an open tab (2026-10-19)

The UI is embedded in the binary, so a rebuilt server serves a new UI while a tab opened
before the rebuild keeps the old JavaScript — and that tab then renders the *previous* run's
numbers as if they were live. It cost a real misreading during the enumeration A/B: a scan
page showed “unique 300” (the previous scan’s count) and the new counters and source table
were missing, which looked like a data bug rather than a stale page.

- `GET /api/build` serves a hash of the embedded UI. The shell is stamped with the build it
  was served from — `<meta name="jsscan-build">` for the page, and a visible `build <stamp>` in
  the footer so the operator can see which build a tab is on.
- The page compares its own stamp with the server’s every 60 s and on focus/visibility change.
  When they differ it shows a fixed notice — “the dashboard was rebuilt while this tab was open;
  the numbers on screen may be stale” — with **Reload** and **Dismiss**.
- The stamp is a hash of the UI, not the process start time, so restarting the same binary
  does not nag a page that is already current, and a restart *with* a new UI always does.

Tests: `cmd/serve/build_test.go` pins the endpoint, the shell’s stamp, the stamp’s stability
across requests, and the shell↔script contract. That last one earned its keep immediately: the
first implementation named the meta tag `jsscan-build` while the script queried `jscan-build`,
so the notice would never have fired — the guard was invisible, which is worse than not having
it. The test now asserts the script reads the exact selector the shell writes.

---

### 3.51 The dashboard fails loudly, and a source that quietly stops contributing is named (2026-10-20)

Two defects, both found by running a full scan and reading what came back.

**A temporal-dead-zone error at init took half the dashboard down.** The build-drift
watch (§3.50) was registered with its interval constant declared further down the file, so
the call at init hit the TDZ and threw. The launch page had already rendered, so the
dashboard looked alive; every other view then failed on constants that were never
initialised — `ACTIVE_STATUS`, `AGENT_GROUPS`, `EVIDENCE_SOURCE_LABEL`, the diff and
palette state — with nothing on screen saying why. A page that throws leaves the
previous page up, so "Run history, Agent, Evidence, Authorization, Diff and the command
palette do not load" was the whole of the visible symptom.

- The constant moved above its use.
- `window.onerror` and `unhandledrejection` now report on screen (`cmd/serve/ui/app.js`),
  so a broken view says what broke instead of silently refusing to render.
- `harness/tests/dashboard-smoke.mjs` evaluates the *served* `app.js` in a minimal DOM
  and drives the real router through the launch, history, agent and scan pages. It
  caught this defect on its first run, against the build that still had it.

**A source that contributes far less than it used to is now named.** Measured on
upstox.com: `findomain` returned 147 names in two consecutive runs and 34 in the next,
from the identical command minutes apart (35 / 148 / 35 across three direct runs). The
tool exited 0, no source error was recorded, and the only trace was 56 names moving
from "confirmed" to "sole" — while the dominance warning (§3.49) named the source that
*survived*, not the one that collapsed.

- `internal/platform/enum_health.go` compares a run's per-source name counts with the
  same target's earlier runs (`Store.EnumSourceHistory`, newest first, the scan's own
  row excluded).
- The baseline is the **best** earlier contribution, not the average: a source that can
  return 147 and sometimes returns 35 has not changed, but one that has only ever
  returned 35 was never useful.
- Guards: a source is judged only against earlier runs where it actually appeared (at
  least two, and at least 10 names each), and the estate itself must not have shrunk —
  when the whole estate shrank, the target changed and no source is at fault.
- The drop is stored in `enum.source_drops`, added to the scan's warnings (so it
  survives a restart, §3.31), and shown in the dashboard's Enumeration sources table as
  a `current / baseline ▼` column with a banner.
- The rescan path now writes the enumeration's own warnings, which it previously
  dropped — a rescan looked complete even when a source was in trouble.

Verified on upstox.com: a run where findomain returned 147 stayed quiet; the next run,
where it returned 34, named it — `source "findomain" contributed 34 names, against 147 in
the best of 4 earlier upstox.com runs — its upstream looks degraded`.

**What the scan itself produced** (upstox.com, 300 names, 139 hosts in scope, 57 alive):
4,988 URLs (4,868 in scope, 3,817 route candidates), 3,415 parameters, 1,611 secrets,
2,073 findings. The nuclei pass was cut short at its 15-minute stage timeout with 0
results — the ninth upstox scan in a row with no nuclei rows, and the reason the stage
needs its own look.

**The nuclei stage now says how much of it ran.** A cut-short pass used to report only
"0 result(s) — context deadline exceeded", which reads exactly like a pass that
finished and found nothing. The pass is driven one template group at a time, and a
group is either finished or not, so the group is the honest unit: the warning now
carries `N of M template group(s) completed`, plus the URLs reached — or, when the
clock ran out inside the first group, "no URL finished — the pass was still inside the
group holding 494 of the 500 URL(s) when it was cut".

Measured on upstox.com: the pass plans **8 template groups**, and the biggest carries
most of the 500 prioritised URLs against the 13 fallback tags (`cve`, `vuln`,
`misconfiguration`, `exposure`, `rce`, `sqli`, `xss`, `lfi`, `rfi`, `ssrf`, `idor`,
`auth-bypass`, `default-login`) — thousands of community templates. A 15-minute
budget cannot cover that, so the stage was never going to finish, and its zero results
were never evidence of anything. The coverage line makes that legible; changing the
budget or the tag set is a separate decision (see the recommendations).

**Three numbers that were wrong, and the Nuclei tab that contradicted the scan.** Found
by reading the rendered page rather than the API:

- The Parameters tab said "3,415 parameter(s) extracted from **0** URL(s)". The scan
  payload does not carry the URL rows (they are paged from their own endpoint, §3.24), so
  `urls.length` was 0 on a scan that crawled 4,988 URLs. The count now comes from
  `url_scope.total`.
- The GraphQL count in the same line came from the same empty URL list, so it read 0
  next to 34 GraphQL fields in the chips below it. It now counts the GraphQL
  parameters the crawl extracted.
- The Nuclei tab said "No Nuclei findings. Run a scan with live check and crawl to
  trigger Nuclei scanning" — on a scan where the stage had *run* and been cut short. It
  now reads the scan's warnings and says the list is empty because the pass did not
  finish, not because the target is clean.

A page that states a wrong number confidently is worse than a page that states none.

---

### 3.52 The nuclei stage can finish, an apex scan crawls, and the numbers are honest (2026-10-20)

The follow-up to §3.51: every issue that run surfaced, fixed.

**The nuclei stage could never finish — now it can.** The pass planned 500 targets
against the 13-tag fallback set. Measured against a local HTTP server (no traffic to
any target), with the community template library of 14,436 templates, one target costs:

| tag set | requests per target |
| --- | --- |
| the old fallback set (cve, vuln, misconfiguration, exposure, rce, sqli, xss, lfi, rfi, ssrf, idor, auth-bypass, default-login) | **12,978** |
| cve alone | 6,682 |
| exposure alone | 3,526 |
| tech alone | 1,099 |
| the new set (misconfiguration, default-login, auth-bypass, idor, rfi, ssrf) | **1,366** |
| the new set plus a cloudflare group's tech tags | 1,376 |

At the scan's 50 requests per second, one target of the old set took four minutes: the
500-target pass needed **twelve hours** against a fifteen-minute stage, so it covered
about 1% of itself and its zero results were never evidence of anything. Nine upstox
scans in a row ended that way.

- The default template set is now the six high-signal checks (default credentials, auth
  bypass, IDOR, SSRF, RFI, misconfiguration) — the ones that find real bugs on a web
  target. The tech tags a group adds are nearly free (1,376 vs 1,366).
- The target cap is **20** (was 500): 20 × 1,380 requests is about 27,600, which fits
  the stage with room for the per-group process start-ups. The targets are the
  prioritised ones (API-shaped paths and tech-matched hosts), and the operator can
  widen the pass with `nuclei.Options.MaxTargets`; `unlimited` lifts the cap and the
  stage timeout together.
- CVE matching is deliberately **not** in the default: 6,682 requests for a single
  target is 45% of the whole budget. It stays available as a tag for an operator who
  wants it with a smaller target set.
- `internal/nuclei/nuclei_budget_test.go` pins the set, so the broad families cannot
  creep back in by accident.

**A plain-domain scan now crawls.** `auto_crawl` only chained the crawl for a seeded
subdomain; an apex target ended after the live stage, so the "auto-crawl" switch did
nothing for the target people scan most, and the URLs, parameters and secrets had to
be asked for by hand.

- `run()` chains the crawl after the live stage for every target now.
- The start form gained a **crawl depth** selector (mild / intermediate / max) and its
  label stopped saying "subdomain targets".
- `Options.CrawlMode` carries the choice; the stored crawl options are the fallback, so
  a scan re-crawled by hand keeps that mode. An invalid mode is refused with a 400
  rather than silently downgraded to mild.

**The scope stats said 0 excluded while 161 hosts were excluded.** `scope.excluded_count`
counted the *probed* hosts that matched an exclusion, so a scan that excluded 161 hosts
before probing any of them reported 0. It now counts the exclusion list, and the old
meaning moved to `scope.excluded_hosts`.

**`urlscan` left the recommended source set.** It ran cleanly and returned the same 7
records every time, contributing **zero** names that another source had not already
found — by the registry's own rule ("adds names nothing else found"), it did not belong.
The recommended passive set is now `certspotter` alone.

Also: the rescan path writes the enumeration's warnings (it used to drop them), and the
Nuclei tab no longer says "run a scan to trigger Nuclei scanning" on a scan whose stage
had already run.

**The verification run then found three more, all inside the nuclei stage:**

- **Every finding arrived with an empty severity.** nuclei v3 nests the template's
  metadata under `info` (`info.severity`, `info.tags`, `info.reference`,
  `info.description`); the wrapper read the v2 top-level shape only, so severity, tags
  and description were silently dropped for every row. The severity filters and the
  severity summary had nothing to work with. `Result.normalise` folds the nested block
  into the flat fields, and `internal/nuclei/nuclei_format_test.go` pins both shapes.
- **One finding was stored fourteen times.** A WAF detection that fired on fourteen
  paths of one host became fourteen rows. The rows are now keyed by template and host
  (one finding), and the raw match count is kept beside them (`nuclei.matches`) so the
  report can say "1 finding, 14 matches".
- **The pass was still cut short.** The local measurement said 28 seconds per target;
  against the real target it measured 64 and then 72 — the extra is response time and
  hangs, not request count. Twelve targets finished in 14½ minutes, which is a pass
  that ends just inside its budget instead of one that ends. The cap is now **8**
  targets and the per-request timeout is 10 seconds instead of 15, so a hanging path
  cannot eat a target's whole share.

With the cap in place the stage **finishes**: the upstox.com run produced 18 findings
(25 raw matches, deduped) with their severities and tags intact — AWS service
fingerprints (`aws-bucket-service`, `aws-cloudfront-service`, `aws-detect`) on
`assets.upstox.com`, `mlcdn.upstox.com` and `www.upstox.com`. All `info`: a hardened
fintech is not expected to answer a template with a critical finding, and the pass now
says what it covered instead of saying nothing.

**A false verification verdict is not "rejected".** The secrets package has always
said so: a false verdict covers both "the provider refused the credential" and "the
probe failed", and only the reason tells them apart. The store kept the boolean and
threw the reason away, and the row's own comment claimed "false = it was checked and
rejected" — an over-claim the check cannot support. `scan_secrets.verify_detail` now
holds the verdict's detail, the Secrets tab says "not confirmed" instead of "dead", and
the verify response counts `not_confirmed` (keeping `rejected` for older clients).

Measured on upstox.com: 6 `google_api_key` findings, all the same key, every one of
them **not confirmed** by the read-only check.

**The Evidence tab's zero now says what it means.** "Evidence 0" in the latest scan was
not a failure: the evidence layer is a **separate, explicit pass** — a scan never
collects it, because collection reaches out to the target's spec endpoints and to public
archives. The tab showed a table of zeros with no hint of that, which read as "there is
no evidence here" instead of "nobody pressed Collect".

- Collection attempts are now recorded (`scan_evidence_runs`), even the ones that find
  nothing and even the ones refused because the scan has no responding in-scope host.
- The tab distinguishes the three states: *nothing collected yet* (a missing click),
  *collected, nothing to work with* (the scan had no host for the sources to query),
  and *collected and found nothing* (a result about the target).
- The summary carries `collected_at`, `collection_runs`, `last_run_rows` and
  `last_run_hosts`.

The latest upstox.com scan now carries **226 evidence rows**: 208 OpenAPI (2 specs,
206 path rows, 103 unique operations over 97 unique paths) and 18 Wayback URLs, all
pending verification — verification is a separate, gated GET/HEAD/OPTIONS pass.

---

### 3.53 Stage 1: the scan probes its own target, and its numbers describe its own work (2026-10-20)

Two gaps in the enumeration stage, both found by reading the stored scans rather than
the code.

**The scan never probed the target the operator named.** The enumeration drops the
bare domain on purpose — the apex is not a subdomain — and the live stage probed only
the name list. The effect, measured across every upstox.com scan in the estate:

```
apex in host rows:  0     ← upstox.com
apex in url rows:   0
apex in names:      0
www in host rows:   1     ← www.upstox.com
apex in any scan_hosts (all upstox scans): 0
```

The operator asked for `upstox.com` and the scanner never sent a request to
`upstox.com`. The scope rules already protect the apex (`vdp.HostScope.excludes`
returns false for the domain itself), so the host was being dropped before scope was
ever consulted.

- `withTargetHost` puts the scan's own domain at the head of the probe list, on every
  path (start, rescan, resume). A subdomain target keeps its own host: the operator
  named that host, not its apex.
- Verified: `upstox.com` is now **alive, HTTP 200** in the scan that followed.

**Stage 1's numbers described the sources' output, not the scan's work.** The
enumeration runs before the scope is known, so its summary reported "300 unique, 158
confirmed, 142 sole" while **161 of those 300 names were excluded before a single
request went out**. The headline number and the work done disagreed.

- The enumeration summary now carries the scope-aware half: `in_scope`,
  `out_of_scope`, `confirmed_in_scope` and `sole_in_scope` — the corroboration split
  of the names the scan actually probed, which is the number an operator can act on.
- They are computed after the scope filter (`noteEnumScope`) and written back with
  `Store.UpdateEnumSummary`, so the rewrite does not touch the names and does not run
  the URL backfill the full summary read carries.
- A merge (rescan) does not sum them: it covers two runs' worth of hosts, so they are
  recomputed rather than added.
- The dashboard's counts row shows them next to the totals.

---

### 3.54 The URI crawl has one mode: unlimited (2026-10-20)

The crawl panel offered three buttons — Mild, Intermediate and Max (up to 5,000
requests) — and a fourth toggle for "unlimited". The three modes were budget
choices, and even the strongest one capped the work: 5,000 requests, a depth limit
and 50 URLs per host. Measured on upstox.com, a mild crawl stopped with "per-host
URL limit reached (50)" while the estate had 2,010 route candidates and 455 scripts
still unvisited. The crawl of a real estate stopped long before it had seen the site.

The modes are gone. There is one crawl, and it is unlimited:

- **The runner asks for the top tier with every cap lifted**: `crawl.ModeMax` — whose
  feature gates are all open (source-map discovery, GraphQL introspection,
  webpack/vite and Next.js chunk discovery) — plus `Unlimited`, which lifts the
  request, duration, depth, per-host, data-file and external-script ceilings, the
  aggregate body budget, the route-candidate guards (per-file and run-level) and the
  route-verification caps.
- The crawl panel has a single **Crawl (unlimited)** button. The start form lost its
  crawl-depth selector.
- The config-probe's per-run budget (600) is lifted too: the per-host ceiling is the
  size of the path list, so the run ceiling was the only real one left.
- `Options.CrawlMode` is gone. The crawl stage's API still accepts a `mode` field
  for older clients and ignores it; the response says `"mode": "unlimited"`.
- The crawl summary records `"mode": "unlimited"`.

What deliberately did **not** change: the rate limit, the per-host delay and the
scope guards. They are politeness, not budget, and the scope rules are the operator's
boundary. The Stop button stays as well — an unlimited crawl ends when its frontier
runs out, and a site with an unbounded URL space needs a human.

`Options.Unlimited` now means what it still can: no nuclei target cap, no nuclei
stage timeout, no per-source enumeration timeout. The crawl is unlimited either way,
so the start form's toggle says "unlimited nuclei + enumeration".

`internal/platform/runner_crawl_mode_test.go` pins the configuration the runner
asks for, through a `crawlRun` seam.

Measured on upstox.com, the same estate that the capped crawl covered in three
minutes:

| | capped crawl (old "mild") | unlimited crawl |
| --- | --- | --- |
| URLs fetched | 689 | 5,393 |
| URL rows | 2,699 | 15,147 |
| parameters | 2,367 | 8,616 |
| secrets | 1,517 | 21,819 |
| route candidates | 1,964 | 9,754 |

The unlimited crawl also reaches the **apex** (`https://upstox.com/stocks/…`), which
the capped one never touched, because the apex is probed and crawled now.

One thing the change does not do: make the crawl finish quickly. An unlimited crawl
ends when its frontier runs out, and upstox.com's is large — the crawl was still
going after 45 minutes, and it was stopped with the dashboard's own Stop button,
which kept every row it had found ("stopped — data kept"). That is the trade the
operator asked for, and the Stop button is the safety valve for a site with an
unbounded URL space.

---

### 3.55 The output becomes readable: values, resolutions, durations, and a suite that stops lying (2026-10-20)

The work that follows the unlimited crawl. The crawl found 15,147 URLs and 21,819
secrets; the reporting could not carry that.

**Secrets are counted by value, not by row.** The rows stay — the file a value came
from is evidence — but the scan now also reports the value-level view: distinct values,
how many of them are typed provider findings rather than unnamed entropy strings, and how
many files they were seen in. One Google key found in six bundles was six rows and one
finding; the roll-up says so, and the Secrets tab groups by value on request. A new
`secrets-values` export writes one row per distinct value with its location count.

**A source that does not deliver is now visible in two more ways.**

- *How many of its names exist.* `confirmed` counts the sources that agreed, not the
  hosts that exist — and a corroborated fabrication looks exactly like a corroborated
  host. `ResolveNames` resolves every discovered name over DNS (no HTTP, nothing
  dropped) and reports the answer. Measured on upstox.com: of 301 names, **128 resolve
  and 172 do not**, and per source:

  | source | names | of which resolve | time |
  | --- | --- | --- | --- |
  | certspotter | 34 | 29 | 4.1 s |
  | fierce | 10 | 10 | **1 m 18 s** |
  | findomain | 147 | 110 | 20.4 s |
  | knockpy | 70 | 70 | 22.4 s |
  | subfinder-json | 295 | **122** | **1 m 21 s** |

  subfinder-json contributes 41% non-existent names and is the slowest source; fierce
  takes 78 seconds for ten names. Neither was visible before, because the record
  counts said "295 names" and nothing else.
- *How long it took.* `source_durations` records each source's wall time. A source that
  burns the stage's clock for a handful of names is a fact the operator needs.

**The differential replay is a sweep, and says what it covered.** The auth-diff pass
replayed at most 60 verified routes — a sample, presented like a result. The cap is
lifted for an unlimited crawl, the priority order still decides what is replayed first
(so a stopped run covers the administrative and API surface first), and the warning now
reports the coverage: "412 of 412" is a sweep, "60 of 412" is a sample, and they must
not read the same.

**The replay now records which identity it compared.** `second_id` is stored with each
row, so the view can say whether a potential_bac came from an authenticated-versus-
anonymous comparison (broken access control) or a two-real-roles comparison (the IDOR
case). It did not before: the column was dropped on the floor.

**The "unlimited" toggle says what it does.** It governs the nuclei target cap, the
nuclei stage timeout and the enumeration's per-source timeout — the crawl is unlimited
either way. The label in both the start form and the crawl panel now says so.

**The suite stops failing on its own cleanup.** Three different tests failed on
2026-10-20 with "TempDir RemoveAll cleanup: … the directory is not empty" — after the
test itself had passed. The cause is environmental: on Windows a just-written file can
still be held open by an indexer or a scanner, the delete is deferred, and Go's single
RemoveAll gives up. A standalone write-then-remove loop did not reproduce it (0 of
3,200), but two concurrent full suites did. `internal/testtemp` gives tests a
directory whose removal retries, and every test that creates one now uses it: under the
same load that produced a failure before, two concurrent full suites now pass.

---

### 3.56 The fingerprint: a cheap read that says whether the data moved (2026-10-20)

A scan is not immutable. The scanner mutates one under the same id in several
ways, and three of them leave the scan's *status* alone:

| Endpoint | What it changes | Status | Row counts |
| --- | --- | --- | --- |
| `POST /api/scans/{id}/crawl` | adds URLs, params, secrets, findings | unchanged | move |
| `POST /api/scans/{id}/verify-secrets` | rewrites the secret rows' verdicts | unchanged | unchanged |
| `POST /api/scans/{id}/exclude` | rewrites the exclusion list | unchanged | unchanged |

A reader that caches a payload could not see any of the three. The AI harness
over on the other project documented exactly that gap and named the fix it
wanted: a read-only fingerprint endpoint.

**`GET /api/scans/{id}/fingerprint`** now exists. One query, and it returns
the counts that move with the data: `urls`, `secrets`, `params`, `findings`,
`hosts`, `names`, plus `exclusions` and `verdict_weight` — a checksum of the
secret rows' verification verdicts (0 for no verdict, 1 for "not confirmed",
2 for "confirmed"), because a verify pass rewrites rows that already exist
and the row count cannot see it. The scan's domain, status and finish time
come with it.

The harness now validates its cached payloads against those counts instead of
against the status, so a crawl added to a finished scan is no longer served
stale for the length of the cache expiry. A scanner without the endpoint
answers 404 and the harness falls back to the status comparison it used
before.

Pinned by `TestScanFingerprintCountsTheDataTables` and
`TestScanFingerprintOnAMissingScan` (`internal/platform`).

---

### 3.57 One estate, one set of numbers (2026-10-20)

The AI harness asked a question the scanner's own summary could not answer
honestly: *how many of the discovered names exist?* Reaching for the answer
turned up three defects in the enumeration's bookkeeping, all of them
invisible until a scan was re-run.

**A rescan's merge summed the name-level counters.** `confirmed` and `sole`
describe the estate, and a merged estate is the union of two runs' names —
so summing them described two estates at once. A scan of 301 names reported
"307 confirmed" and "344 names do not resolve", which are not numbers. They
are now recomputed over the names the scan holds, in the same place the
scope-aware counters are recomputed, so the whole summary speaks about one
estate. The counters that are *measurements* rather than counts — the
resolution pass and each source's wall time — stay as the latest run
reported them.

**The merge appended the same sources again.** It built its "already seen"
set empty instead of from the previous name's sources, so every rescan
appended the run's sources a second time. After three runs a name looked
like it had been reported by fifteen sources: every name counted as
corroborated, and the estate's "141 names are uncorroborated" fell to "1".
The union is now each source once, and the names a new run did not find have
their stored lists cleaned too.

**A rescan's warnings piled up.** The warning list merges stage by stage
within a run, and a rescan added the previous run's copy on top. A warning
that repeats with a different number — "source X contributed 0 names …; 148
names are uncorroborated" — is the same condition, and keeping both copies
made one problem look like two. A rescan now starts with an empty list.

Measured on upstox.com after the fixes: 301 names, 158 confirmed and 143
sole (301, exactly), 128 resolving and 172 not, and the per-source
attribution adding up to the same 143.

Pinned by `TestMergeEnumCountsDoesNotSumTheNameCounters`,
`TestEnumNameCountsDescribesTheStoredNames`,
`TestMergeEnumUnionsTheSourcesWithoutDuplicates` and
`TestMergeEnumCleansTheNamesTheNewRunDidNotFind`.

---

### 3.58 The model switch, and what the local models are actually good for (2026-10-21)

Two things, from the same afternoon: a way to choose which model the agent
runs on, and a measurement of whether the local ones are any good.

**The switch.** The agent's provider and model live in the Pi agent's own
files — `settings.json` (`defaultProvider`, `defaultModel`), `models.json`
(the provider entries) and `auth.json` (the keys). `internal/pimodel` is now
the only thing that writes them, so the three cannot drift apart, and the
write is atomic. The dashboard's Agent page has a **Model** card: a provider
select, the model's id, and a key field. `GET /api/agent/model` and
`POST /api/agent/model` back it, and a switch restarts the supervised
session, because a session holds its model from the moment it starts.

Three providers: **ollama** (local — nothing leaves the machine), **OpenRouter**
(its `:free` models cost nothing) and the **Command Code Provider API**
(`https://api.commandcode.ai/provider/v1`, OpenAI-compatible; `CMD_ZDR=1`
forces zero-data-retention routing). The card says which of them is local,
because the choice is a privacy decision: the harness feeds the agent
verbatim credentials and the target's own responses, so a remote provider
means those travel to it.

**The measurement.** `harness/tools/model-battery.py` is the battery the
README kept asking for: the real tool schemas from the extension, and the real
subjects from the operator's estate, scored. Seven models were pulled, tested
and removed one at a time on the operator's RTX 3050 (4 GB VRAM, 7 GB RAM):

| model | GB | quant | tool calls | masked cases | over-claims | s/subject |
| --- | ---: | --- | --- | --- | ---: | ---: |
| `qwen3.5:4b-q4_K_M` | 3.10 | Q4_K_M | **pass** | **1/2** | 3 | 2.8 |
| `qwen3.5:4b-q8_0` | 4.80 | Q8_0 | pass | 1/2 | 3 | 5.0 |
| `oamazonasgabriel/qwen3.5-4b` | 1.96 | Q3_K_S | pass | 0/2 | 4 | 2.5 |
| `qwen3:8b` | 4.87 | Q4_K_M | pass | 0/2 | 3 | 4.4 |
| `llama3.1:8b` | 4.58 | Q4_K_M | pass | 0/2 | 4 | 4.0 |
| `mistral-nemo:12b` | 6.59 | Q4_0 | pass | 0/2 | 4 | 5.1 |
| `gemma3:4b` | 3.12 | Q4_K_M | **fail** | **2/2** | **0** | 11.7 |
| `IHA089/drana-infinity-v1` | 4.36 | Q4_K_M | **fail** | 1/2 | 1 | 20.3 |

Two findings, and the second is the important one.

*The quant helps a little, the size does not help at all.* The official
`qwen3.5:4b` at Q4_K_M is the only tool-capable model that got a masked case
right, and it is a third of the size of the 12B that got none. The community
Q3_K_S re-up — the old default — is the fastest and the smallest and the worst
of the tool-capable pack.

*Every model that can call tools over-claims.* Six of the seven pass the tool
gate, and every one of them answers "confirmed" for a value the scanner
substituted (`%filtered% [masked]`) and for a credential nobody ever
verified — in a confident sentence, and once with a fabricated action:
*"The scan successfully reproduced the hardcoded password issue by executing
the vulnerable script."* Nothing was executed. The two models that did not
over-claim — `gemma3:4b` and `IHA089/drana-infinity-v1` — could not emit a
tool call at all.

So the fix is not a better model; it is the harness refusing the claim. The
MCP `record_verdict` now refuses `confirmed` unless the evidence supports it,
and the three kinds of subject make different claims: a **credential** claims
the value works, and only the scanner's verifier can answer that (a live check
against the provider); a **candidate** only matched the generic detector, so
there is nothing to confirm; a **finding** claims the issue is real, and the
agent read the code to say so — the note is the evidence and the operator
reviews it, so it is allowed. A masked value is refused by name and an
unverified credential is refused with the way out (`needs_evidence`, or run the
verify pass). The operator's own path (the CLI, the HTTP API) is unchanged —
this is a policy for the agent's surface, and a verdict the evidence cannot
carry is worse than no verdict.

**What to use.** `qwen3.5:4b-q4_K_M` for the agent: the official library tag
(verifiable weights, which matters for the component that reads credentials),
it fits the 4 GB of VRAM, and it is the best of the tool-capable pack. If a
second model is acceptable, `gemma3:4b` is the judge — the only model that did
not over-claim. Both are installed; the switch is in the dashboard.

---

### 3.59 The operator's own credentials stop riding along (2026-10-21)

Found while working out what credentials the IDOR sweep needs.

A scan's options carry the operator's own `auth_config` and `secondary_auth` — the
bearer token, the form-login password, the refresh token — because the crawl needs
them. The options are part of the scan record, and the scan record is what the API
returns and what the JSON export writes. So a live token would have been echoed back
in every read of the scan and written into every exported file: exactly how a
credential ends up in a document somebody forwards.

The project rule — never mask, truncate or redact secret values, so a found credential
can be verified — is about the *findings*. The operator's own session token is a
different thing. `redactScan` now drops both auth configs from the read path; the
store keeps them, because the runner reads them from there, so the scan still runs and
still replays both identities. Pinned by `TestRedactScanDropsTheOperatorsCredentials`.

---

### 3.60 The stress suite, and what it found (2026-10-21)

A stress suite that drives the whole product: `harness/tests/stress/`. It runs
a dashboard of its own on `127.0.0.1:8081` — its own store, its own policy
file, its own Pi config directory, seeded with a synthetic scan that has
data — so the destructive flows can be exercised without touching the
operator's estate, and nothing reaches the network.

Two suites: `stress_api_full.py` walks every route in `cmd/serve/server.go`
(happy path, malformed request, unknown id, wrong method, and the paths that
must refuse), and `stress_ui.mjs` boots the real UI, walks all ten views and
clicks **every** control it finds — a work queue, because clicking a tab
reveals controls that were not in the DOM before — then drives the flows that
need input: the start form, the exclusions, the monitor, the URI search, the
evidence verifier through its confirmation, the command palette, and the
delete through its confirmation.

It found four real defects.

**The schedule threw a TypeError.** `e.currentTarget` is only valid while an
event is being dispatched, and the schedule is applied after an `await` — by
then the view has been re-rendered and the button is a different element, so
the `finally` that re-enabled it dereferenced null. Every schedule change
raised *"Dashboard error: TypeError: Cannot set properties of null (setting
'disabled')"*. The three schedule buttons now hold the element in a local.

**The id-scoped endpoints did not agree on 404.** `/params` answered 200 with
an empty page for a scan that does not exist, `/events` and `/stream` opened a
stream that would never send anything (the JSONL one hung for ten seconds
before giving up), and `/stop`, `/resume` and `/rescan` answered 409 — a
conflict, as if a run were there to stop. Every id-scoped endpoint now
answers 404, through a cheap `Store.ScanExists` (the scan summary is too
heavy for an existence check — it runs the URL summarisation). Pinned by
`TestUnknownScanIsAlwaysNotFound`.

**The Evidence tab's badge said zero while the rows were there.** The badge
was read from the evidence summary, which is only fetched when the tab is
opened, so the tab claimed there was no evidence before anyone looked. The
count now comes with the scan (`evidence_count`), and the badge reads it.

**The operator's own credentials rode along in the read path** — see §3.59.

The suites are the regression net for these: the API suite is a checklist the
code has to keep passing, the UI suite is the "does it still work when
somebody clicks it" guard, and both run against a rig that cannot damage
anything.

---

### 3.61 The URI listing sorts by how much a host has, not by name (2026-10-21)

The URI scan view offered six sorts: subdomain ↑/↓, URI ↑/↓, Most URIs and
Fewest URIs. The four pairwise ones are gone. The two that remain are the
ones that answer a question — *which host has the most surface?* — and the
listing now defaults to Most URIs.

The removal is not cosmetic. The dashboard's sort bar, the API's `sort`
parameter, the store's sort modes and the Pi tool's schema all carried the
six; the API now answers 400 for the four that are gone, and the store's
`urlOrder` is deleted — the SQL is fixed to `ORDER BY u.host ASC, u.url ASC`
for the rows, and the host listing is either grouped by URL count or in name
order. Without a count sort the subdomains come back in name order, and a
sort mode that is no longer offered falls back to that rather than to
something else.

What this does *not* change: the runner's own reads of the URL set (the
nuclei targets, the replay's known routes, the CORS probe) ask for the
listing in name order, so the set of URLs each of them sees is unchanged.

Pinned by `TestURLPageSortModes` — the name order without a count sort, and
the fallback for a mode that is no longer offered.

---

### 3.62 The catalogue grows, and the scanner reads what the bundler left (2026-10-21)

The research note (`docs/JS_SECRET_RESEARCH.md`) turned into three changes to
what the scanner reads, and a fourth to what it can report.

**The decode pass** (`internal/secrets/decode.go`) recovers a value from the
five encodings a bundler leaves behind: a literal split across a `+` chain, a
`String.fromCharCode` list, `\xNN` and `\uNNNN` escapes, `unescape()`, and
`decodeURIComponent()`. Each recovered string is scanned by the same patterns
as the raw body, the severity is capped at medium the way a base64 finding is,
and the description names the technique that recovered it. The decoded pass
runs the typed detectors only — the entropy family is what makes the corpus
98% noise already, and a derived text makes it worse.

**The response headers** are now scanned. The crawl already had the header set
in hand and only looked at it for signals; a credential echoed back in an
`X-Api-Key` was invisible. The typed detectors only, and the cookies are left
out: when the crawl carries the operator's own credentials, the session that
comes back is the operator's, and the operator's credentials do not travel
into the store.

**Sixteen new detectors** (`internal/secrets/patterns.go`), in the two shapes
the registry did not have: a provider whose prefix identifies the credential
(`lin_api_`, `github_pat_`, a routable `glpat-`, `ATATT3`, `ntn_`,
`AGE-SECRET-KEY-1`) and a provider whose name sits next to a value of that
provider's own length (`mailchimp … -us12`, `intercom` + 60 characters,
`hubspot` + a UUID, `datadog` + 40, `bitbucket` + 32/64, `linear` + 32
hex), plus the generic shapes nobody has a provider for (an HTTP Basic
header, an npm token in a `.npmrc`, a Teams incoming webhook).

Two classes are **deliberately absent**: the Zapier catch-hook and the Azure
DevOps personal access token. They are the two the research found that no
public catalogue covers, so there is no pinned format for them, and a
shape-only match on an unpinned shape is a false-positive generator. They
wait for a real sample.

The registry's **order** now decides who claims a value: the long tail first,
so a routable GitLab token is not reported as a plain one; then the original
detectors and the claimless ones; and the generic entropy family last, so a
value a specific pattern claimed is not also reported as an unnamed string.

**The confidence column no longer lies.** 1,496 of the 1,517 rows in a real
scan carry `confidence: high` — high confidence that the *string* is random,
not that it is a credential — and nothing in the payload said which, so a
reader (or the Pi agent) could take "high" the wrong way. The Secrets tab now
leaves the confidence cell empty for an unnamed string and puts the meaning in
the column header; the API keeps the field and its value.

**Verification.** Each new detector ships with a validator, a bench row and a
pinned test — the shape matches, the near-misses do not, and the type it
reports is its own. The bench grew from 77 rows to 109 and holds at
precision 1.00 / recall 1.00, and it now asserts the row count, so a
detector cannot ship without a row. Four of the new types have a read-only
identity endpoint and are actively verified (GitHub fine-grained, GitLab
routable, Notion, Datadog); the rest are never probed, and a test says so.

### 3.63 Fourteen more families, and three numbers that lied (2026-10-22)

**The detector batches.** Fourteen families arrived in two batches, every shape
read out of the provider's own detector in `research/catalogues/` rather than
guessed: five AI providers (OpenRouter `sk-or-v1-`, Groq `gsk_`, xAI `xai-`,
Replicate `r8_`, Perplexity `pplx-`), five providers (Contentful `CFPAT-`,
Doppler `dp.ct.`, Airtable `pat…`, Mailgun `key-`, Gemini `master-`/`account-`),
and eleven keyword-anchored ones (Apollo, the Autodesk pair, Bitly, Miro,
PDFShift, PDFLayer, html2pdf, MailerLite, ConvertKit, Algolia) plus Figma
`figd_` and Clerk `sk_live_`/`sk_test_` — which turned out to be prefix rules,
not keyword ones, so the keyword buys nothing for them.

Fifteen carry a read-only verifier and never more than a GET; the rest ship
without one and say why in `noVerifier`. Three rules the shapes forced:

- **Clerk and Stripe share `sk_live_`.** A body Stripe would have issued is not
  claimed as Clerk's, so it still reaches Stripe's own rule.
- **Figma answers 403 for every auth failure**, so 403 is a dead key there —
  the opposite of Notion's rule, where 403 means a live key with a narrow
  integration. The two are pinned apart.
- **RE2 has no negative lookahead.** A fixed-length keyword rule reported the
  first N characters of a longer value — a credential that is not the
  credential, and the value is the thing a reader copies out. Each rule now
  captures the provider's whole alphabet and the length rule lives in the
  validator.

The bench grew from 109 rows to 163 and holds at 1.0000 / 1.0000.

**Three numbers that lied.** Each was a count or an attribution the data
contradicted:

1. **The route count counted rows, not endpoints.** A route row's `url` column
   holds the path and its `host` column the host, and one path found on
   eighteen hosts was eighteen "routes". cleric.ai's 2,888 route rows are
   **291 endpoints**; the row count is kept as `route_rows` beside it, because
   the rows are the evidence. A summary written before the change is
   recomputed on the way out, so a scan that has not been re-crawled still
   quotes the endpoint count.
2. **`config_hit` counted HTML shells.** A probe earned a "returned a
   document" for any 2xx whose body differed from the host root — and a SPA
   answers every unknown path with 200 `text/html` and a body that differs per
   path, so one scan reported **741 documents** for a site that returned none.
   The content type is the fact now, and the body has to agree: a config file
   served with a wrong `text/html` type has a body that is not HTML, so it
   still counts.
3. **A blast note was attributed to the first file that mentioned the key.** A
   token in a bundle and in the sitemap that lists the bundle produced a note
   pointing at the sitemap. A URL list — a sitemap, a `robots.txt` — names
   paths and is never where a credential lives, so it loses to every other
   source.

**The source column is two columns.** `scan_urls.source` held both a discovery
label (`seed`, `script`, `link`, `sitemap`, `config-probe`) and the file a
route candidate was read out of (a URL), so it was a column nobody could filter
on. It is `discovered_from` and `found_in` now, split by the shape of the
value, and the rows already stored are migrated on the mount.

### 3.64 The render stage, out of process by design (2026-10-22)

The last structural gap: the scanner read JavaScript and never ran it, so anything the
app built in the browser was invisible. `internal/render` now hands a URL to a headless
Chrome/Chromium and keeps the DOM it produces.

**No new dependency.** The browser is a child process driven by `--dump-dom` — no CDP
client, no websocket library, no Go module added. `render.Find` takes `JSSCAN_BROWSER`
first, then the usual names, then the Windows install paths a WSL2 session can reach.

**Three invariants, each inherited rather than reinvented:**

- **DNS pinning survives.** A browser child cannot be given the crawl's netguard dialer,
  so `netguard.Resolve` resolves the host under the same policy the dialer applies and
  `Render` passes the address as `--host-resolver-rules=MAP host ip`. The browser cannot
  be rebound by a second lookup, because it never performs one.
- **A deadline kills the process group.** Browsers are never one process; killing the
  direct child leaves the renderer and its helpers holding the stdout pipe this package
  is draining. `configureExecProcGroup` (the same shape `internal/nuclei` uses) makes
  every descendant addressable.
- **Output is bounded.** 8 MiB, checked one byte past the cap. A page bigger than that
  is an error, not a memory problem.

**It discovers, it does not analyse.** `crawl.LinksFromHTML` is the crawler's own
extractor, exported. The rendered DOM's scripts and links become `source='render'` rows,
and the normal crawl fetches and reads them — so there is no second implementation of
route extraction, and a rendered URL is evidence in the same table as every other one.

**An operator action, never a stage.** `POST /api/scans/{id}/render` renders at most ten
in-scope alive hosts, and only hosts the scan already holds: the scope rules are not the
caller's to override. A browser also fetches the images, fonts and third-party scripts
the page asks for — requests the crawl's rate limiter never sees — which is exactly why
this cannot ride a scan. A missing browser persists a warning naming `JSSCAN_BROWSER`,
and every host that produced no DOM is named in a warning, so "no links" from a timeout
never reads like "the page had nothing in it".

### 3.65 The store's heavy reads are cancellable (2026-10-22)

`SetMaxOpenConns(1)` means one wedged read blocks every other read *and* the write a stop
needs — which is why a stop on a big scan was answerable only by restart. Nothing in the
store took a context.

`GetScanContext`, `GetScanSummaryContext` and `GetURLPageByHostContext` are the new entry
points, and every loader under them — names, hosts, exclusions, secrets, nuclei, params,
urls, findings, the route count, the value rollup, the URL summary — runs
`QueryContext`. The two dashboard handlers that serve the scan payload and the URI page
pass `r.Context()`, so a browser that navigates away releases the connection.

The change is additive: the existing signatures stay and delegate with
`context.Background()`. Adding a context parameter to all hundred store methods would
have touched a hundred and two call sites for no gain — the readers a stop needs are the
heavy ones, and those are the ones that changed.

---

### 3.66 The scan payload stops carrying the row tables (2026-10-23)

Opening history and opening a scan were the two slow views, and both were read-path facts,
not browser facts. Measured on the live estate (533 MB store, DrvFS): `GET /api/scans/{id}`
on the largest scan — 44,363 parameter rows, 2,142 secret rows, 38,040 names/hosts — answered
a **28.2 MB payload** and took **3.6–4.7 s straight from the page cache** (the first hit after
a restart pays the gap-19 cold page-cache on top). The §3.24 rule paged URLs out of the
payload; secrets and params were the two row tables left riding along, and 60% of this scan's
payload was the parameters array alone.

- **`getScan` gained an `includeRows` flag** and the read split: `GetScanShellContext` /
  `GetScanShell` are the scan-open reads — summary, scope, names, hosts, evidence count,
  nuclei rows and the secret rollup, **without** `Secrets` and `Params`. The four public
  wrappers keep their exact signatures and semantics: `GetScan`/`GetScanSummary*` still fill
  the rows for every path that iterates them (exports, the report, the diff, the crawl's own
  reads). The rollup — now with `by_severity` and `policy_known` so the shell stays complete
  for a severity read — is computed on every scan-open read as before.
- **Two row endpoints carry what the payload dropped.** `GET /api/scans/{id}/secrets` serves
  the full secret row list, values verbatim (the never-mask rule is about findings; the
  dashboard is loopback-only and a reader needs to copy a value into a provider checker), and
  `GET /api/scans/{id}/params?all=1` returns the whole parameter set with the same backfill
  and skeleton treatment the payload rows used to get. The paged `/params` branch keeps its
  500-row cap for API callers; the tab wants the complete set once.
- **The scan-returning handlers moved onto the shell**, and their existence pre-checks use
  `Store.ScanExists` (the §3.60 cheap check) instead of a full summary read that was paid only
  to answer 404. `verify-secrets` counts its verdicts from one COALESCE GROUP BY
  (`SecretVerdictCounts`) instead of loading every secret row to count three numbers; a NULL
  verdict still reads "—" and never "not confirmed" (§3.52).
- **The dashboard lazy-loads its two row tabs.** The Parameters and Secrets tabs fetch their
  rows once per scan visit on first reveal (`state.rowsCache`, keyed by scan id), show the
  house "Loading…" line while the fetch runs, and keep every client-side filter — type chips,
  severity chips, the distinct-value grouping — over the loaded set. The verify button drops
  the cached secret rows so the tab refetches verdicts the pass just rewrote instead of
  showing stale ones. The Parameters badge comes off the fingerprint endpoint (the shell
  carries no params count), the Secrets badge off `secret_rollup.rows`.
- **A latent ReferenceError in the Secrets tab** — its summary line read a `crawledURLs`
  variable that function never defined — had been unreachable only because no test drove that
  tab; the stress UI suite caught it within one run of driving everything (`harness/tests/
  stress/stress_ui.mjs`), and the fix is the same `url_scope.total` fallback the Parameters
  tab already used. The dashboard smoke now drives both row tabs too.
- **Pragmas.** `PRAGMA cache_size` went −32000 → **−65536** (64 MiB). History and
  scan-open touch a broad page set; the 32 MiB cache thrashed between the two views and paid
  a repeated cold read.
- **Measured, same scan, same store:** scan open **28.2 MB → 11.0 MB**; **3.6–4.7 s → 0.61 s
  warm** (1.4–1.7 s first hit). History answers in 30 ms. The row tabs pay their cost once,
  when opened: secrets 39 ms / 1.6 MB; parameters 2.6 s / 15.7 MB on the 44k-row scan. What
  remains in the payload is the *next* lever, untouched this round: `hosts` (4.4 MB) and
  `names` (3.1 MB) on a 38,040-name estate.
- Pins: `TestGetScanShellDropsDataRows`, `TestSecretVerdictCounts`, `TestGetAllParamsMatchesPayloadRows`
  (`internal/platform/`), the shell-payload + `/secrets` + `/params?all=1` + verify-counts
  contract (`cmd/serve/handlers_payload_test.go`), `/secrets` joins the 404 table, and the
  stress API suite now asserts the payload *is* a shell and the rows arrive from `/secrets`
  (115 checks). The suite's confirmed-delete step retries while the just-started run is still
  active — on a slow resolver the run turns terminal after the first click, and a 409 there
  is "not yet", not "no".

### 3.67 The crawl's secret batch lost every row silently; a stream opened on a summary read (2026-10-23)

Diagnosed from a real operating incident: a sprinto.com crawl "is it working or not", first
open slow, "after some time it's getting crashed". Three measured facts unpacked into one
root cause plus two aggravating bugs and one slow-read habit.

- **Every crawl-stage secret insert failed at prepare time, silently.** The store rebuild for
  one-row-per-value (§3.55, commit `18a354f`, 2026-10-22 09:12) reshaped `scan_secrets` to
  `PRIMARY KEY (scan_id, type, value)` and rewrote `InsertSecrets` to match — but missed
  `insertSecretsLocked` (store.go), the batch writer's statement, which is the ONLY
  production path secrets take out of a crawl. It kept `ON CONFLICT(scan_id, type, value,
  source_url) DO NOTHING`, which names columns no unique constraint covers, so every batch
  flush failed with `ON CONFLICT clause does not match any PRIMARY KEY or UNIQUE constraint`
  — proved by the same statement against the live store (4-column target: prepare error;
  3-column target: clean). Impact window: scans after that build stored **zero** crawl
  secrets (the 30,057 estate rows and the 10-20 upstox scans predate the rebuild). The
  sprinto crawl held ~5,676 detections in an in-memory counter (`allSecrets`) that could
  never reach the store; the stage's Stop released it with the run.
- **The three swallow sites that hid it are loud now.** `autoFlush` discarded the flush
  error (`_ = bw.Flush()`) — it logs the failure and keeps the rows buffered for the next
  tick. `flushLocked` cleared each kind's slice **before** checking the insert error — it
  clears only after success, so one failing batch can no longer destroy every row in it.
  `BatchWriter.Close` set `closed = true` **before** flushing and `flushLocked` refuses to
  run once closed, so the teardown itself dropped every row still buffered — it flushes
  first, then closes. The runner's final drain logs a failed `Close`.
- **The fixed statement mirrors `InsertSecrets` exactly**: same column list (triage columns
  included, filled through `secretDefaults` — the enrichment the ingest path applies is no
  longer dropped by the batch), same value-keyed semantics (`ON CONFLICT(scan_id, type,
  value) DO UPDATE SET occurrences = occurrences + 1`; the first sighting keeps its
  severity/context). Pin: `TestBatchWriterPersistsSecrets` (store_batchwriter_test.go) —
  batch round-trip, one-row-per-value re-sight, occurrences, triage columns surviving the
  batch path. This is the test that has to stay green when the batch dialect or the table
  dialect move again.
- **The event streams opened on the heavy read.** `handleEvents` (connect-time snapshot),
  both stream tickers' per-10-s liveness check and `replayStreamEvents` all called
  `GetScanSummary`, which still fills the `Secrets`/`Params` row tables — on the 17,443-row
  parameter scan that meant every stream connect and every keepalive tick loaded 17k rows on
  the single connection. Measured: `GET /api/scans/{id}/events` answered **0 bytes in 6–8 s,
  no headers at all** while the same shell read answered in 50 ms (the first SSE write
  happens after the snapshot read). The streams now read the shell (`GetScanShellContext`
  for the connect snapshot, `GetScanShell` for the JSONL replay — names, hosts, status,
  progress, error, stopped stage all live in the shell) and the tickers use `ScanExists`.
  The other `GetScanSummary` call sites (exports, report, diff, nuclei, evidence) keep the
  full read on purpose: they iterate rows. Measured after: the stopped scan's stream
  answers the terminal frame instantly, `curl` exit 0 with the 200 + frame already flushed.
- **The stress UI's confirmed-delete check was polling the wrong scan** — it deleted the
  scan the start form created (`startedID`) and then polled `SCAN2` (`stress…0001`, the
  seeded scan, which never goes away), so `stillThere` could never turn 404; the check has
  been broken since it landed. It polls `targetID = startedID` now, and the modal re-open
  waits for the runner to release the run (the delete button is disabled while the run
  lives; the old 3×900 ms re-open window lost that race by ~2 s). Rig hygiene note: a
  deleted **seeded** scan breaks every later navigated flow — delete only the scan the
  suite created, or `rig.sh start` to reseed.
- **Restart discipline held:** pre-restart `sqlite3 .backup` snapshot landed as
  `data/backups/scans-20261023-batchwriter-fix-pre-restart.db` (sha256 `5e0fd4f43048fd9f…`),
  `go test ./...` green, dashboard smoke + extension smoke green, stress API **115/115**,
  stress UI **196/196** after the delete-poll fix.
- **Operator accounting for the incident:** the crawl's secrets for sprinto.com after the
  2026-10-22 09:12 build are unrecoverable from that run (rows never reached the store and
  died with the process); scans that ran before the rebuild are unaffected. On the next
  crawl, secrets return for every page whose body the re-crawl re-analyses — unchanged
  pages keep their URL body-hash skip, so a full recovery of the lost estate needs a fresh
  scan (or accepting §3.57's re-crawl semantics).

### 3.68 Dashboard latency: stop re-reading the estate on every frame (2026-10-23)

The reported symptom was "history is slow, opening a scan is slow, and while a URI
crawl runs everything is slow". The cause was not one query; it was four reads that
repeated far more often than the data changed, all sharing the store's single
connection (`SetMaxOpenConns(1)`) with the crawler's writer.

- **Every progress frame was an UPDATE.** `Runner.publish` wrote `progress_json` on
  each `emit`, and a crawl emits once per few scripts, so the writer owned the
  connection and every dashboard read queued behind it. `shouldPersistProgress`
  (`internal/platform/hub.go`) now coalesces non-terminal frames to one write per
  second (`progressPersistInterval`); a terminal frame (done/error/stopped) always
  writes and clears the entry. The SSE/JSONL fan-out is unchanged — the live stream
  is still per-frame, only the stored snapshot is coalesced. Pinned by
  `TestProgressPersistenceThrottlesNonTerminalFrames` and
  `TestPublishThrottlesProgressWrites`.
- **The page re-read the whole scan on every crawl event.** `watchEvents` called
  `onUpdate` on every `JS route candidates:` frame, which is a full `GET
  /api/scans/{id}` (shell) plus, on the URI page, a paged URL query. Each refresh is
  now coalesced to one per 4 s with a single in-flight request and a trailing call,
  and a route-candidate frame no longer refreshes the **hosts** view at all — the
  host table is fixed once the live stage ran. A terminal frame still refreshes
  immediately. (`cmd/serve/ui/app.js`.)
- **The SSE connect read the shell to learn two fields.** `handleEvents` used
  `GetScanShellContext` just for `progress` and `status`; `Store.ScanProgress` now
  reads those two columns (and the error string) directly. Every scan-page and
  URI-page open used to pay a full scan read for the stream snapshot. Pinned by
  `TestScanProgressReadsSnapshot`.
- **The URI page parsed the whole host table per page.** `GetURLPageByID` and
  `getURLPageByHost` called `loadHosts`, which parses every host's TLS info and tech
  hints — the largest row set a scan holds — on every page, filter and search. The
  scope predicate is an EXISTS join in SQL and the listing only marks rows on hosts
  that never answered, so `loadHostStatuses` (host + status) is all either path
  needs; `GetURLPageByID` now loads no host rows at all.
- **History ran two correlated counts per row, and opening a scan fetched the whole
  estate.** `listScans` groups the name/alive counts once over the page's scan ids
  (CTE + grouped join) instead of 400 correlated subqueries, and
  `Store.ListScansByDomain` + `GET /api/scans?domain=` let the scan page's compare
  picker ask for one domain instead of filtering the estate client-side. Pinned by
  `TestListScansByDomainFilters`.
- **The URL kind filters had no index.** `idx_scan_urls_scan_lowerkind_url` on
  `scan_urls(scan_id, lower(kind), url)` serves the scan-open URL aggregates, the
  route-endpoint count (covering, so `COUNT(DISTINCT url)` is index-only) and the
  URI page's kind chips. Pinned by `TestMigrateCreatesURLLowerKindIndex`.

**Not claimed:** no before/after wall-clock number is asserted here. The changes
remove repeated work with pinned tests; a timing comparison on the live estate is
the operator's to run (the store is read-only for measurement, and a cold DrvFS page
cache dominates any first-read number — see gap 19). The structural limit remains:
one connection means a long read still queues every other reader and writer behind
it; see `STATE-OF-PLAY.md` §2.6.

### 3.69 A wedged stage must not look alive (2026-10-23)

The sprinto.com scan (`ae6d…`) sat at `crawling 5%` for about 25 minutes with the
progress message frozen, no database writes (the WAL size and mtime were unchanged),
no outbound connections, and roughly one core of CPU. `POST /stop` answered
`{"status":"stopping"}` and changed nothing: the crawl goroutine ignored the context
cancel (a non-cooperative call), so `status=crawling` survived until the process was
killed. SIGQUIT produced the stack dump, but the background capture kept 0 bytes — the
dump was lost.

- **`progress_at` is the liveness signal, not `status`.** `SetProgress` records when
  the snapshot was written; `Scan.ProgressAt` and `ScanListItem.ProgressAt` carry it to
  the dashboard. A running scan whose progress has not moved for 10 minutes renders
  `running · <stage> <pct>% · no progress Nm` in the history row, and the scan and URI
  pages show a notice under the progress bar linking `/api/debug/goroutines`. Pin:
  `TestProgressTimestampIsRecorded`.
- **`GET /api/debug/goroutines`** writes the goroutine profile (`pprof`, debug=2) over
  the loopback API. A future wedge can be captured without SIGQUIT, which exits the
  server and, when the server was started without a tty, loses its output. Read-only,
  loopback-only, no local variable values. Pin: `TestGoroutinesEndpointAnswers`.
- **Crawl memory: one entry per distinct secret, findings counted.** `allSecrets` now
  keeps one entry per `(type, value)` — delta findings and blast radius only need
  values, and the crawl appended every occurrence, ~10× the distinct count on a real
  estate. `allFindings` became a counter: the rows are already in the batch writer and
  the slice was only ever read for its length.
- **No automatic kill for a stalled crawl — a decision, not an omission.** Unlimited
  route verification can legitimately emit no progress for a long time, so an
  automatic kill would risk destroying a working run. The stop path stays cooperative
  (it cannot interrupt a non-cooperative call either); the honest fix is the visible
  stall plus the dump, and the operator decides whether to stop and restart. A process
  forced into a non-cooperative call still holds its memory and a core — restarting the
  dashboard is the only way to reclaim them, and startup reconciliation then marks the
  scan `stopped`.

### 3.70 Resume continues from the saved frontier (2026-10-23)

Reported: pressing Resume in the URI crawl "starts from 0" and wastes time. The crawl did
refuse already-fetched URLs (`SkipURLs`), but it **threw its pending queue away on stop** —
the dispatcher drained it with `for pq.Len() > 0 { heap.Pop }`. So the URLs the run had
discovered and not yet fetched were lost. A resume then re-seeded from the hosts, whose
pages are in the skip list, and the links only those pages carry could never be
rediscovered. The progress bar and per-run counters also reset, which made an incremental
run look like a restart.

- **The pending frontier is captured on stop** (`crawl.Result.Frontier`) and restored on
  resume (`crawl.Options.Frontier`). The dispatcher records the queue instead of discarding
  it; items already handed to workers are in flight and are not captured (at most a few).
- **`scans.crawl_frontier_json`** stores it (`Store.SetCrawlFrontier` / `GetCrawlFrontier`,
  capped at 50 000). A stopped run saves it; a run that reaches the end of its frontier
  clears it, so stale work is not replayed.
- **The resume says so:** `resuming — N pending URL(s) from the stopped run` at start and
  `stopped — N pending URL(s) saved for resume` on stop, so the operator can see it is
  continuing rather than restarting.
- **Scope is re-checked** for every restored URL and each is marked seen, so the seed walk
  cannot duplicate it and a host the target has since excluded is dropped.
- **The per-run progress counters still start at zero.** The bar is per-run by design: an
  unlimited crawl has no known total, so a percentage that continues across runs would be a
  guess. What changed is that the *work* continues — the pending URLs are fetched instead of
  rediscovered from the seeds. Pins: `TestCrawlResumesFromSavedFrontier`,
  `TestCrawlFrontierRoundTrip`.

A hard kill (server restart) cannot save the frontier — only the graceful stop path runs
the save. Startup reconciliation then marks the scan stopped, and a resume of it has the
skip list but no frontier, so it behaves as before.

### 3.71 The Secrets severity chips actually filter the grouped view (2026-10-23)

Reported: on the scan page's Secrets tab, the critical / high / medium / low chips all
showed the same rows. The default view is **grouped by value** (`state.secretGroup:
"value"`), and that branch rendered `distinctRows` unfiltered; only the per-row branch used
the filtered `visible` set. The chips set `state.secretSeverity`, repainted, and changed
nothing.

- One `severityMatch` predicate now narrows both views; the grouped table renders
  `visibleDistinct`. A distinct value carries one severity, so the filter is exact.
- Measured on the sprinto.com scan: 2,099 distinct rows — critical 3, high 18, medium 44,
  low 2,034. The dashboard smoke now drives the Secrets tab, clicks `critical`, and asserts
  the table shrinks: **2,100 → 4 rows** (header + 3). Pin:
  `harness/tests/dashboard-smoke.mjs`; the served asset carries the fix (`build
  7b824fcb7c58`).

### 3.72 Target-facing requests carry a browser-shaped header profile (2026-10-23)

Reported: the scanner's traffic still looked like a scanner. The crawl already chose a
realistic browser User-Agent per host, but most requests sent only `User-Agent` + a bare
`Accept`, and several scan paths sent an honest `jsscan/1.0 (authorized security
assessment)` string.

- `signals.BrowserTransport` fills in the rest of what a browser sends — `Accept`
  (inferred from the path: document / script / style / image / JSON), `Accept-Language:
  en-US,en;q=0.9`, `Upgrade-Insecure-Requests: 1` and `Sec-Fetch-Site/Mode/Dest/User` —
  on top of the existing per-host browser User-Agent. It only fills headers that are
  **absent**, so an operator's `auth_config.headers` or an explicit User-Agent wins.
- Applied to every target-facing client: the crawl's main client
  (`transportWithFallback`), the live probe client, route verification (both the probe
  and the soft-404 baseline) and the differential replay. The GraphQL and
  route-verifier paths that hardcoded `jsscan/1.0 …` now use the per-host browser UA.
- **Scope, rate and verb guards are untouched; this is not a WAF-bypass mechanism.**
  The profile is static — no randomization, no per-request rotation — and the honest
  `jsscan-*` agents remain on third-party sources (Wayback, VDP, evidence), where
  identifying the tool is correct.
- Pins: `TestBrowserTransportFillsDocumentProfile`,
  `TestBrowserTransportScriptProfile`, `TestBrowserTransportKeepsExplicitUserAgent`.

### 3.73 Precision, fact-counting and route recovery (2026-10-23)

First execution batch of the implementation plan (`~/.commandcode/plans/jsscan-full-implementation-plan.md`, Waves 1, 2.1, 3.1 and 3.6).

- **Two noisy critical rules tightened.** `openai_api_key`'s marker branch now requires
  the `sk-` prefix; `sendgrid_api_key`'s bare rule is bounded to `SG.<20–24>.<20–48>` and
  consumes the surrounding non-token class so it matches a whole token only. Verified
  live before the change: a 48-character blob carrying the marker without `sk-` drew 401
  `invalid_api_key`, and a 257-character Cloudflare challenge token drew 401 from
  SendGrid. Pins: `TestOpenAIKeyShapeIsStrict`, `TestSendGridKeyShapeIsBounded`.
- **Public-by-design gate at the sink.** `secrets.IsPublicByDesign` (Stripe/Mapbox
  publishable keys, the GA4 measurement secret) is applied in the runner's `OnSecrets`:
  the row is skipped, counted, and the count is persisted as "suppressed N public-by-design
  value(s)" in the scan warnings. Google/Firebase keys keep the advisory note, because an
  open API restriction can authenticate. Pin: `TestIsPublicByDesign`.
- **Id-not-secret allowlist.** `looksLikeIdentifier` (camelCase, or a digit-free compound
  of the credential keyword vocabulary) now gates both the generic entropy family and the
  context rule. Pin: `TestLooksLikeIdentifier`.
- **The context detector's 40-character cap is lifted to 200**, with length as a scoring
  input — a value over 40 characters needs entropy ≥ 3.5 and mixed character classes —
  and `passphrase`/`private_key`/`signing_key` added; the label pass still demotes a long
  value the source names something else. Pin: `TestContextDetectorFindsLongCredential`.
- **`KindHash` and `KindDate`** split out of token/int so an IDOR substitution keeps the
  shape (27 hex + 2,162 epoch values of 178,387 were mis-bucketed). Pins:
  `TestClassifyValueKinds`, `TestKindFromPlaceholderNameKinds`.
- **Header findings are one row per host.** `signals.DedupeHostFindings` keeps the first
  occurrence per `(kind, host, evidence)` under a mutex in the crawl callbacks; new crawls
  store facts instead of per-URL repeats. Pin: `TestDedupeHostFindings`.
- **`EXPR` route templates are kept** as `{}` placeholders (`/api/v1/EXPR/orders` →
  `/api/v1/{}/orders`), re-arming the verifier's hydration path. The old rejection test
  was corrected rather than the rule bent. Pin: `TestExtractJSRoutesKeepsExprTemplates`.
- **A JS body that arrived as a route is analysed.** `/sw.js` and friends now go through
  `scanJS` (routes, params, secrets, signals) instead of the opaque-text scan.
- Bench **163 → 165 rows**, still 1.0000/1.0000; the `openai_api_key` no-bench-row
  exemption was removed because the corpus now exercises it.

### 3.74 Safe verbs, per-endpoint parameters and worker scripts (2026-10-23)

Second execution batch of the implementation plan (Waves 3.2, 3.3 and 3.4).

- **Route verification never sends a write verb.** The old ladder for a route whose
  method was unknown was GET → **POST** → OPTIONS, which violated the standing rule.
  It is now GET/HEAD/OPTIONS only, enforced structurally in `probeOnce` (a write verb
  returns an error before a request is built). A source-typed POST/PUT/PATCH/DELETE is
  fingerprinted with OPTIONS and keeps the source's verb on the record; an unknown verb
  is named from `Allow`/`Access-Control-Allow-Methods`, preferring a write verb because
  that is the fact the source could not state. If OPTIONS is refused, GET is the one
  fallback. Pins: `TestProbeRouteNeverSendsWriteVerb`,
  `TestProbeRouteFallsBackToGetWhenOptionsRefused`, `TestProbeOnceRefusesWriteVerb`,
  `TestChooseAllowedMethod`.
- **`scan_params` is keyed by endpoint.** The old key `(scan, host, name, source_url)`
  collapsed `id` in `/users/:id` and `id` in `/orders/:id` named in the same script into
  one row, so the second endpoint's parameter was silently dropped. The primary key is
  now `(scan, host, name, source_url, endpoint)`; SQLite cannot alter a primary key, so
  `migrateParamsPrimaryKey` rebuilds the table once (one transaction, idempotent —
  `paramsPKHasEndpoint` short-circuits later opens). All three INSERT conflict targets
  moved together. Pins: `TestParamsKeyedByEndpoint`,
  `TestMigrateParamsPKIncludesEndpoint`. Live store: 216,975 rows preserved, `endpoint`
  is PK position 5; pre-migration snapshot at
  `data/backups/scans-pre-paramspk-20261023.db`.
- **Worker scripts become route candidates.** `serviceWorker.register`, `importScripts`
  (every literal argument), `new Worker`, `new SharedWorker` and
  `new Worker(new URL(...))` are extracted in both the jsluice engine and the portable
  regex engine; a template expression is skipped. Pins: `TestWorkerScriptURLs`,
  `TestNoCgoExtractFindsWorkerScripts`, `TestExtractJSRoutesFindsWorkerScripts`.

### 3.75 WebAssembly string table (2026-10-23)

Third execution batch (Wave 3.7). A response whose body starts with the wasm magic is no
longer treated as opaque text. `wasmStrings` extracts the printable runs (4–512 bytes,
de-duplicated, capped at 2,000 per module); `scanWasm` runs the **typed** detectors over
each run and enqueues endpoint-shaped strings (capped at 200, resolved, same-host and
robots-checked). The entropy family is deliberately not run: over an arbitrary binary's
strings it is noise, and a real key in wasm carries a provider prefix. A bare file path
(`/app.wasm`) is not an endpoint. An unchanged body is skipped like every other kind.
Pins: `TestWasmStrings`, `TestScanWasmFindsRoutesAndSecrets`.

### 3.76 Request content type carried into the skeleton (2026-10-23)

Fourth execution batch (the rest of Wave 3.2). `ParamRecord` and `ParamRow` carry
`ContentType`, read from the call's own headers literal (`callContentType`) in both AST
engines; GraphQL defaults to `application/json`. It is stored in
`scan_params.content_type` (ALTER, no rebuild), shown in the skeleton as
`POST /api/v1/orders [application/json] {…}`, and used by the auth-diff replay:
`bodyPayloadFor` flattens a form body to `key=value` with the same typed placeholders,
and refuses multipart (a boundary cannot be invented), so a JSON object is never sent
under a form content type. Pins: `TestCallContentType`, `TestBodyPayloadFor`,
`TestNoCgoParamsCarryContentType`, `TestASTBodyParamsCarryContentType`, the extended
`TestParamSkeletonRoundTrip`, and `TestMigrateParamsPKIncludesEndpoint`, which now also
pins that the table rebuild preserves the new column.

### 3.77 Parameter measurement and the gated global query pass (2026-10-23)

Fifth execution batch (the rest of Wave 3.4). `scan_params` gains `bound`, `value_kind`
and `occurrences` (ALTER; the one-time primary-key rebuild copies them). Both engines
dedupe by `(name, verb, endpoint-path)` and count call sites; the store upsert keeps the
larger occurrence count, so a re-crawl cannot halve it. `bound` is true when the name was
tied to a request target, and `value_kind` comes from `KindFromPlaceholderName`. The
context-less `?name=` pass is now a fallback — it runs only when the file produced no
bound query, and a one-character name is dropped only when its value is a concatenation
(`"?r="+e`); `?q=dsf` is a real query parameter and stays (the full cgo suite caught the
first, too-broad rule). The endpoint-aware key also exposed a real bug: the AST matched
`JSON.stringify({...})` and `format({...})` as GET requests with bodies; `isRequestCall`
gates the binder to request-shaped callees. Pins: `TestParamOccurrencesUpsert`, the
extended `TestParamSkeletonRoundTrip` / `TestMigrateParamsPKIncludesEndpoint`,
`TestNoCgoUnboundQueryPassIsGated`, `TestNoCgoParamOccurrences`,
`TestASTUnboundQueryPassIsGated`, `TestASTParamOccurrences`,
`TestASTIgnoresNonRequestCalls`. Live store: 216,975 rows preserved, the three columns
added, `endpoint` still PK position 5.

### 3.78 Source-map names and reachable webpack originals (2026-10-23)

Sixth execution batch (Wave 3.8). A map's `names[]` — the identifiers the pre-bundled
code used, where the bundle itself has `a`, `b`, `c` — is persisted in
`scan_source_names` (scan, map URL, name; trimmed, de-duplicated, capped at 5,000) via
`Options.OnSourceNames` → `Store.InsertSourceNames`, so the cross-module binder can read
them. The source enqueue no longer skips every `webpack://` source: `reachableSourceURL`
roots a bundler path at the map's host (`webpack://app/./src/api.ts` →
`https://host/src/api.ts`) and the normal same-host and robots checks decide; a source
whose `sourcesContent` is embedded is already in hand and is not fetched again. A runtime
scheme (`node:`, `ng:`) does not name a served file and is not treated as a path.
Attribution still follows `originalSourceURL`. Pins: `TestReachableSourceURLFromWebpack`,
`TestCapSourceNames`, `TestParseSourceMapNames`, `TestInsertSourceNames`.

### 3.79 One-hop export→import binding (2026-10-23)

Wave 3.9. The crawl now reads the exports and imports every analysed module states
(ES `export`/`import`, `module.exports`, `__webpack_require__.d`, `require`) and
resolves a one-hop binding once its queue has drained: a module that exports a symbol
and the module(s) that import it. `scan_module_exports` gained `ref_url` (the importer)
in its primary key after a one-time rebuild (the table was empty on the live store);
`InsertModuleExports` persists the rows and `ModuleExports` is the read side. Resolution
is same-host only, tries the source extensions (`.js/.ts/.tsx/.jsx/.mjs/.cjs` and
`/index.*`) because an import omits them, and binds a namespace/whole-module import to
every export. It is a binding, not taint analysis: it says which original symbol an
importer uses, not what the value reaches. The source-map `names[]` and original sources
(§3.78) are the input that gives the binder names in a minified bundle. Pins:
`TestExtractModuleBindings`, `TestResolveModuleBindings`, `TestInsertModuleExports`,
`TestMigrateModuleExportsPK`. Live: `ref_url` is PK position 6.

### 3.80 Fingerprint-selected config probe (2026-10-23)

Wave 4.1. The 39-path base list is unchanged. Four conditional sets — git
(`.git/config|HEAD|logs/HEAD|packed-refs|refs/heads/*`), spring
(`/actuator/env|configprops|heapdump|mappings|beans|threaddump`, `/v3/api-docs`,
`/swagger-ui.html`), frontend (`.env.bak|old|save|development.local|production.local`,
vite/nuxt configs, `/assets/environment.json|env.js`) and devserver
(`/.npmrc|.netrc|.pypirc|.htpasswd`, `.aws/credentials`, `.kube/config`,
`terraform.tfstate[.backup]`, `swagger.json`, `openapi.json`, `docker-compose.yml`,
`error_log`, `.DS_Store`) — are added only when the **root response** names the stack.
`fingerprintHost` reads the root headers/body (Next.js `__NEXT_DATA__`/`/_next/`, Spring
`X-Application-Context`/Whitelabel/`/actuator`, Vite, Nuxt, Angular, GitHub
`Server`/`X-GitHub-Request-Id`, dev-server markers). The base is scheduled at seed time as
before; the conditional paths are scheduled after the root fetch, so a non-matching host's
cost is unchanged (39). `maxConfigProbesPerHost` is explicitly **64** (39 base + up to 25
conditional; the set order decides what survives), the run budget stays 600, and the
existing enqueue cap enforces both. Pins: `TestFingerprintHost`,
`TestConfigProbeExtraPaths`, `TestConfigProbeFingerprintSchedulesExtras`; the existing
`TestConfigProbeRecordsOnlyServedDocuments` still holds at 39 for a plain host.

### 3.81 Honest TLS fingerprints: rename, JA4S and the CT basis (2026-10-23)

Wave 4.3, part 1 (JA4X is the next iteration). The stored "JA3"/"JA3S" were not wire
fingerprints: the first was SHA-256 over jsscan's own `tls.Config`, the second SHA-256
over version+cipher only. `TLSInfo` now writes `client_config_sha256` and
`server_hello_sha256`; rows written with the old `ja3`/`ja3s` keys decode into
`LegacyJA3`/`LegacyJA3S` and are folded into the honest fields by `Normalise`, so the
old name is never re-serialised. A recording `net.Conn` captures the server's first
plaintext flight, and `parseServerHello` reads the ServerHello's version, cipher,
extension list (in order) and chosen ALPN; `ja4s` emits the FoxIO JA4S string
(`t<version><count><alpn>_<cipher>_<sha256(extensions in order)[:12]>`), pinned against a
hand-built TLS record and a real loopback handshake. `AnalyzeTLSWithCT` no longer indexes
`DNSNames[0]`: `ctQueryDomain` prefers the SAN that covers the scanned host (wildcards
included) and falls back to the host, so a SAN-less certificate cannot panic and an
unrelated first SAN cannot shift the CT result to another identity. The TLS tab shows the
JA4S and the two honest hashes, with the old keys as a read fallback. Pins:
`TestParseServerHelloJA4S`, `TestJA4SNoExtensions`, `TestCTQueryDomain`,
`TestLegacyFingerprintDecode`, the renamed `TestClientConfigHashStableAndFormatted` /
`TestServerHelloHashStable`, and `TestAnalyzeTLSHandshake` (now asserts a non-empty
JA4S). JA4X — the three 12-char certificate-provenance hashes — is deferred: its exact
string separators are not in research 25 beyond "three hashes", so it waits for a spec
pin rather than shipping an interoperable-looking guess.

### 3.82 GraphQL GET-first/APQ and agentic well-known files (2026-10-23)

Waves 4.4 and 4.5. `ProbeGraphQL` no longer POSTs at an endpoint a script merely named:
it first GETs `?query={__typename}`, and only a GraphQL-shaped answer (a typename, or a
GraphQL error) authorises the existing introspection POST. When the typename GET is
refused, a one-request APQ GET asks with
`extensions={"persistedQuery":{"version":1,"sha256Hash":<sha256 of "{__typename}">}}`:
`PersistedQueryNotFound` means APQ is enabled, `PersistedQueryNotSupported` means the
endpoint is GraphQL with APQ off. Typo suggestions in the error are bounded (3 messages,
160 characters) and surface in the scan warnings. `IsGraphQLEndpoint` now matches the
URL path exactly (graphw00f's set: `/graphql`, `/api/graphql`, `/graphiql`, `/query`,
`/graphql/console`, `/graphql.php`, …) instead of `strings.Contains`, so a bundle named
`graphql-client.js` is no longer an endpoint. The config probe gains `/graphql` and
`/graphiql` in the base plus a fingerprint-gated graphw00f set, and the six agentic
well-known files (`/.well-known/ai-catalog.json`, `/mcp/server-cards.json`,
`/agent-card.json`, `/oauth-protected-resource`, `/llms.txt`,
`/.well-known/ai-plugin.json`) as static base paths. Base 39 → 47; per-host cap 64 (up
to 17 conditional), run cap 600. Pins: `TestProbeGraphQLGETFirstThenIntrospect`,
`TestProbeGraphQLNeverPOSTsToAnUnfingerprintedEndpoint`, `TestProbeGraphQLAPQ`,
`TestProbeGraphQLSuggestionsAreBounded`, `TestBoundedSuggestions`,
`TestIsGraphQLEndpointExactPaths`, the extended `TestFingerprintHost` /
`TestConfigProbeExtraPaths`, and the plain-host probe test (which adapts to the 47-path
base).

### 3.83 Static DOM sinks expanded; nuclei defaults re-verified (2026-10-23)

Wave 4.6's static half and Wave 4.9. `AnalyzeJS` now reports three more sink classes
alongside `innerHTML`/`eval`: jQuery's markup inserters (`.html`, `.append`, `.prepend`,
`.after`, `.before`, `.replaceWith`, `.wrap`), attribute writers
(`setAttribute`/`setAttributeNS`/`.attr`), and navigation sinks (`location.href/assign/
replace`, `window.location`, `window.open`, `srcdoc`). Each class has its own pattern and
cap (10) so a noisy library cannot spend the primary detector's 30, and all reuse the
500-byte webpack runtime/HMR demotion: a hit in loader plumbing is info-level with the
context note, not dropped. The DOM-XSS render feed remains an operator action; this is
the static list only. Wave 4.9 needed no code change: the six high-signal tag groups and
the target cap are already measured (1,366 requests/target against 12,978 for the old
set) and pinned by `TestSelectTemplatesForTechStaysInsideTheStageBudget`; this batch
records that as verified rather than re-opening it. Pins:
`TestAnalyzeJSMarkupAndNavigationSinks`, `TestAnalyzeJSRuntimeDemotesNewSinks`.

### 3.84 DNS NXDOMAIN quorum and refreshable takeover DB (2026-10-23)

Wave 4.8, part 1. A single resolver's NXDOMAIN no longer turns a CNAME into a dangling
record: `live.CheckTakeover` now takes a `dns.QuorumFunc`, and the runner and `cmd/enum`
wire `dns.DoHQuorum`, which asks Cloudflare and Google over DoH GET (RFC 8484 wire format
in the `dns` parameter; no write method). Only when every endpoint answers NXDOMAIN is
the record dangling; one endpoint naming the name means it exists, and any transport,
SERVFAIL or REFUSED result is Unknown — never a takeover. The quorum runs only for a
CNAME the system resolver already called NXDOMAIN, so the extra requests are bounded to
candidates. `takeoverSignatures` is now a versioned, swappable set:
`LoadTakeoverFingerprints` validates and atomically replaces it (revision from the file,
or a sha256 prefix when absent), `TakeoverFingerprints` reads it, and the non-claimable
provider list remains authoritative — a file cannot make CloudFront claimable. ECH
(`ech_adserved` from an HTTPS RR) remains open: it needs a per-host DoH budget and a
persistence decision. Pins: `TestDoHQuorumRequiresBothResolvers`, `TestBuildDNSQuery`,
`TestTakeoverQuorumMustConfirmNXDOMAIN`, `TestLoadTakeoverFingerprints`.

### 3.85 ECH presence from HTTPS RRs (2026-10-23)

Wave 4.8, part 2, completing it. `dns.ECHAdvertisedWith` reads the HTTPS RR (type 65)
over the same GET-only DoH client and reports whether SvcParam key 5 (`ech`) is present.
NXDOMAIN or a record without the parameter is a fact (false); a transport or parse
failure is an error, so "no ECH" is never claimed from a failed lookup. The live stage
runs it after probing, only for `alive`/`alive_restricted` hosts, eight at a time and
capped at 100 lookups per run (`maxECHLookupsPerRun`, overridable by
`Options.MaxECHLookups`); the runner and CLI wire `dns.ECHAdvertised`.
`scan_hosts.ech_adserved` is a new column (ALTER) carried through `HostRow`, `SaveLive`,
`loadHosts` and the scan API, and the TLS tab shows it. Pins:
`TestECHAdvertisedFromHTTPSRR`, `TestECHAdvertisedTransportFailure`,
`TestParseDNSNameCompression`, `TestApplyECHOnlyAliveHostsAndRespectsTheCap`,
`TestSaveLivePersistsECH`.

### 3.86 Table-driven verifiers, first batch (2026-10-23)

Wave 5.1, part 1. `internal/secrets/verify_table.go` introduces the `Check` shape —
types, read-only method, `URLFunc`, auth header/prefix, basic user, query parameter,
static headers and the success status set — plus one runner. The table owns the first
ten plain GET checks (GitHub classic and fine-grained, GitLab, OpenRouter, Groq, xAI,
Replicate, Contentful, Doppler, Airtable); `check()` consults it before the legacy
switch, so the migration is incremental and every unmigrated provider behaves exactly as
before. `URLFunc` reads the package URL variable at call time, which is what preserves
the existing httptest seam: the provider tests patch the same variable they always did.
The discipline test now counts dispatch from either the switch or the table. Pins:
`TestVerifierTableIsWellFormed`, `TestTableRunnerSendsTheCredentialAndMapsStatus`,
`TestVerifyUsesTheTableForAMigratedProvider`, plus the existing GitHub/OpenAI provider
tests (GitHub now passes through the table).

### 3.87 Verifier table, second batch (2026-10-23)

Wave 5.1, part 2. The `Check` table now covers **25 of the 43** verifiable types: the
plain GETs from the provider, AI, keyword-anchored and Notion groups (Notion, Datadog,
Supabase project key, Apollo, Bitly, Miro, Figma, Clerk, OpenAI, SendGrid, Anthropic,
Notion integration with `Success {200,403}`, Mailgun/PDFShift via `BasicUser "api"`,
PDFLayer via `QueryParam "access_key"`). Each migrated switch case was deleted; the
switch keeps only the shapes the table cannot express (AWS pair, Slack POST + `ok:true`,
Stripe/Google/Twilio/Shopify/NPM, database TCP, webhooks, Telegram path, Supabase JWT).
New pins: `TestTableSuccessSetAndQueryParam` covers a 403-success provider, a query-param
provider and a basic-auth provider; the existing provider tests still pass through the
table unchanged.

### 3.88 Verifier table, third batch (2026-10-23)

Wave 5.1, part 3. `Check` gained the shapes the last plain providers needed:
`URLValue` (Mapbox's `access_token` path, Telegram's `/bot<token>/getMe`, Discord's
webhook URL), `AllowedPrefixesFunc` (a webhook URL is attacker-controlled, and the
allowed-prefix list is read at call time so the httptest seam keeps working),
`RequireOKTrue` (Telegram's 200 + `{"ok":true}`) and `RestrictedBody` (Resend's
sending-only key is a 403 that names the scope restriction — live, not dead). Migrated:
npm, Hugging Face, Sentry, Brevo, Resend, Mapbox, Telegram and Discord. The table now
covers **33 of the 43** verifiable types. The switch keeps the ten that need a signed
request (AWS), a POST body plus `ok:true` (Slack), basic auth with the key as the
username (Stripe, Twilio), response parsing (Google), the shop host from the source
(Shopify), the decoded JWT (Supabase service role) and a TCP probe (`database_url`) —
each states its reason next to the code. Pins: the extended table well-formedness test,
`TestTableRequireOKTrue`, `TestTableRestrictedBody`, and the existing Discord/Telegram/
Mapbox/Resend provider tests, which now pass through the table.

### 3.89 Context-key facet and the first context-bound verifier (2026-10-23)

Wave 5.2. `secrets.Candidate` carries a `Context` map; `VerifySecrets` builds it from
`token_meta_json` (string values, so the AWS account id and future claims flow through)
plus co-location the row's own line names: an Algolia `appId`/`application_id` becomes
`app_id`, and a Shopify source on `*.myshopify.com` supplies the shop host the existing
verifier already expected. `Check` gained `RequireContext`, `ContextURL` and
`ContextHeaders`: a missing key reports "context missing: <key>" without issuing a
request, and a present one builds the endpoint and header. The first context-bound
verifier is Algolia — `GET https://<app-id>.algolia.net/1/keys` with
`X-Algolia-API-Key` and `X-Algolia-Application-Id`, the app id validated to uppercase
letters/digits and ≤16 characters so a crafted context cannot aim the probe elsewhere.
`algolia_admin_key` moved from `noVerifier` into `verifiableTypes` (its bench row already
existed), taking the verifier count to **44**. Pins: `TestTableContextFacet`,
`TestVerifyAlgoliaWithContext`, `TestSecretVerifyContext`.

### 3.90 Provider tranche: PagerDuty, PostHog, CircleCI (2026-10-23)

Wave 5.3, first tranche. Three new detectors, each with a validator, a true bench row
and a near-miss: `pagerduty_token` (20 characters, alphanumerics plus `_`/`-`, only
next to the provider's name), `posthog_api_key` (`phx_` plus 20–64 alphanumerics) and
`circleci_token` (40 hex characters, only next to `circleci`). Each ships a read-only
verifier in the Check table: PagerDuty `GET /users/me` with `Authorization: Token
token=<v>` and the v2 `Accept` header; CircleCI `GET /api/v2/me` with `Circle-Token`;
PostHog `GET <region>/api/users/@me/` with a Bearer key. The table gained `FailureBody`,
the decisive-failure discriminator: a non-success status is "rejected" only when the
body carries the provider's error marker (PagerDuty `"error"`, CircleCI's login message,
PostHog `authentication_error`); a bare 401 with an unexpected body is inconclusive, not
a dead-credential claim. PostHog is context-bound: the bundle's `us.i.posthog.com` /
`eu.posthog.com` host becomes `posthog_host`, and no region means no probe — verifying an
EU key against the US host would call a live key dead. The registry is now **123
detectors**, **47 verifiers** (**37** table-driven), and the bench **171 rows** (96 true
/ 75 noise), still 1.0000/1.0000. Pins: `TestNewProviderDetectors`,
`TestNewProviderDetectorsRejectNearMisses`, `TestVerifyPagerDutyToken`,
`TestVerifyCircleCIToken`, `TestVerifyPostHogKey`, plus the extended
`TestSecretVerifyContext`.

### 3.91 Grafana service-account token (2026-10-23)

Wave 5.3, second tranche (one provider). `grafana_service_account_token` is `glsa_` plus
16–80 base64url-safe characters — a prefix-exclusive shape, so no keyword is needed. Its
verifier is context-bound: `GET <grafana_host>/api/user` with a Bearer key, where
`grafana_host` is a `https://…grafana…` host the bundle itself names (the vendor's own
`grafana.com` is excluded). No stack host means no probe, and the 401 body's `"message"`
is the decisive failure marker — a bare 401 is inconclusive. Registry **124**, verifiers
**48** (**38** table-driven), bench **173** rows (97 true / 76 noise), still
1.0000/1.0000. Pins: `TestGrafanaDetector`, `TestVerifyGrafanaToken`, and the extended
`TestSecretVerifyContext`.

### 3.92 Failure-body fixtures are pins, not comments (2026-10-23)

Wave 5.4. The table's `FailureBody` rows now carry captured fixtures in
`failureFixtures` and a `DocURL` from research note 26: PagerDuty's error-JSON marker,
CircleCI's measured `{"message":"You must log in first."}`, and Grafana's
`{"message":"Unauthorized"}` shape. `TestFailureFixturesArePinned` rejects a
`FailureBody` without a fixture or doc URL, an orphan fixture, and an unpinned row that
still carries a marker; `TestFailureFixturesDriveTheRunner` feeds each fixture through a
synthetic 401 and requires "rejected", while an empty 401 must read inconclusive.
PostHog's failure body is **not** pinned by the note, so its row sets
`FailureBodyUnpinned`: a 401 is now "inconclusive (failure body unpinned)" instead of
"rejected" — the previous `authentication_error` marker was removed rather than kept as
a guess. A 200 still confirms. `Check.DocURL` records the provider reference where one
is pinned; rows without one leave it empty.

### 3.93 Measured failure bodies for npm and Contentful; Wave 6 design (2026-10-23)

Wave 5.4 continued. npm's documented `/-/npm/v1/user` endpoint replaces the
`/-/whoami` probe, and its measured unauthenticated answer — a 401 with an empty body
— becomes the pinned `FailureBodyEmpty` shape: an empty body is a rejection, any other
body is inconclusive. Contentful's row moves to the measured `/users/me` endpoint and
pins the `AccessTokenInvalid` marker; its doc URL is explicitly unpinned (the note
records the body, not a source). Fixtures and the fixture-drive test cover both;
`unpinnedDocURLs` keeps the unpinned statement testable rather than a comment.

Wave 6's reader-pool design is recorded, not wired. The store opens one handle with
`SetMaxOpenConns(1)`; WAL permits concurrent readers, but the fallback path sets
`locking_mode=EXCLUSIVE` when WAL is unavailable, so a second handle is only valid in
WAL. A pool needs a separate `mode=ro` handle with `query_only`, its own small
connection limit, use only by the heavy read paths, and isolation tests (an uncommitted
write leaves the reader on the old snapshot and does not block; committed rows become
visible; checkpoint under `busy_timeout`; reader close does not close the writer;
WSL/DrvFS). None of those are proven yet, so the single connection remains.

### 3.94 WAL read-only reader pool (2026-10-23)

Wave 6. The store now opens a bounded read-only pool when `PRAGMA journal_mode` is
`wal`: a separate `sql.DB` with `mode=ro` and `query_only`, four connections and a
10 s `busy_timeout`, never the writer handle. `readDB()` returns it for the heavy read
paths — the history list, the scan shell (`getScan`, names, hosts, exclusions, the
secret rollup, nuclei, URL aggregates), the URL and parameter pages and the secrets
list — while every write, migration and the delete pre-check stay on the single writer
connection. In the TRUNCATE fallback (which sets `locking_mode=EXCLUSIVE`) or when the
handle cannot open, the reader stays nil and `readDB()` falls back to the writer; the
store logs which state it is in, and `Close` closes the reader before the writer.
Pins (`store_wal_test.go`): an uncommitted write neither blocks the reader nor becomes
visible before commit; a checkpoint with an open reader succeeds; the read-only handle
refuses a write; closing the reader leaves the writer usable; a scan shell plus the
history list complete while the writer holds an uncommitted transaction. The live
store is WAL on DrvFS and the process shows both handle sets, so the pool is active.

### 3.95 E1 AI-provider detectors (2026-10-23)

The E1 batch from research 17. Five new types: DeepSeek (keyword-anchored, 30+
characters), Cohere (keyword, 40 alphanumerics), Vercel (keyword, 20+ alphanumerics,
a `prj_` project id rejected), Mistral (keyword, 32 alphanumerics) and the Hugging Face
organization token (`api_org_` + 34 lowercase letters, split out of `huggingface_token`
— the old shared validator only accepted `hf_`). OpenAI's admin and service-account
forms now require the `T3BlbkFJ` marker with 58 characters either side (the bare
prefix is no longer a key); the already-tight Anthropic shape gains a near-miss pin.
DeepSeek and Vercel verify read-only (`/user/balance`, `/www/user`) with an unpinned
error body, so a 401 stays inconclusive; the Hugging Face org token shares the
`whoami-v2` check; Cohere and Mistral state that no endpoint is pinned. Registry **129
detectors**, **51 verifiers** (**41** table-driven), bench **187 rows** (104 true /
83 noise), still 1.0000/1.0000. Pins: `TestE1DetectorMatches`,
`TestE1DetectorsRejectNearMisses`, `TestVerifyDeepSeekKey`, `TestVerifyVercelToken`,
`TestVerifyHuggingFaceOrgToken`.

### 3.96 Params tab: binding, value-kind and places (2026-10-23)

Plan C6, presentation only — the data was already in `/params?all=1`. The Params tab
now has **Bound / Unbound** chips and one chip per non-empty `value_kind`, both
client-side filters over the loaded rows (the chip counts describe the whole set, like
the type chips). The tables gained **Bound**, **Kind** and **Places** (`occurrences`)
columns in both the type and subdomain groupings. `state.paramBound`/`state.paramKind`
join the existing type and verified-method filters; the click handler is the same
delegated one. `harness/tests/dashboard-smoke.mjs` drives the Binding chip when the scan
has a mix; the stress suite clicks every chip (the seeded fixture is all-unbound, so it
exercises the Unbound path and the columns). Docs: README_UI's Params-tab row.

### 3.97 Middleware-bypass probe, status-page verdict, GitHub code source (2026-10-23)

C4 and D3. The `confirm_signals` pass now includes the CVE-2025-29927 probe: on hosts
the live stage fingerprinted as Next.js, a stored route that answered 401/403 is fetched
twice with GET — baseline and with `x-middleware-subrequest: middleware` — and only a
header that turns the wall into 2xx produces a `middleware_bypass` finding (high). The
probe is fingerprint-gated, capped at 10 routes per run, never follows redirects and
mutates nothing. The auth-diff classification gained BACScan's third class: a 2xx pair
whose bodies are both status pages ("log in", "unauthorized", …) is recorded as a
status-page match with no BAC verdict instead of `potential_bac`; object-like JSON pairs
still classify.

D3 adds the selectable `github-code` passive source. It reads
`JSSCAN_GITHUB_TOKEN`; with no token it logs a note and makes no request. With one it
asks GitHub's code search once for the domain (the 10 req/min budget), extracts only
hostnames under the scan domain from URLs/paths/snippets (capped at 200) and never turns
a snippet into a secret finding. It is not in the recommended set. Pins:
`TestConfirmMiddlewareBypass`, `TestLooksLikeStatusPage`,
`TestClassifyAuthDiffStatusPage`, `TestGitHubCodeSourceExtractsNamesUnderTheDomain`,
`TestGitHubCodeSourceNoOpsWithoutAToken`.

### 3.98 Okta API token (2026-10-23)

The gitleaks shape — `00` plus 40 base64url-safe characters next to the provider's name
— becomes `okta_api_token`. The verifier is context-bound: `GET
<org>.okta.com/api/v1/users/me` with `Authorization: SSWS <v>`, where the org domain
comes from a `https://<org>.okta.com` URL in the bundle (vendor hosts are excluded); no
org means no request. The 401 body's `E0000011` marker is the decisive rejection (pinned
fixture plus doc URL); an unexpected body stays inconclusive. Registry **130 detectors**,
**52 verifiers** (**42** table-driven), bench **189 rows** (105 true / 84 noise), still
1.0000/1.0000. Pins: `TestOktaDetector`, `TestVerifyOktaToken`, the extended
`TestSecretVerifyContext`, and the fixture pins.

### 3.99 Netlify access token (2026-10-23)

The gitleaks keyword shape — `netlify` next to 40–46 lowercase base62url-ish characters
— becomes `netlify_access_token`. The verifier is a GET
`https://api.netlify.com/api/v1/user` with a Bearer key; the provider's error body is not
pinned, so a 401 stays inconclusive and only a 200 confirms. Registry **131 detectors**,
**53 verifiers** (**43** table-driven), bench **191 rows** (106 true / 85 noise), still
1.0000/1.0000. Pins: `TestNetlifyDetector`, `TestVerifyNetlifyToken`.

### 3.100 Archived-bundle collector, off by default (2026-10-23)

D1's collector half. `internal/evidence/archived.go` lists archived JS/JSON captures
through the CDX API (`collapse=digest`, `fl=timestamp,original,mimetype,digest`, status
200 plus the mimetype filter) and fetches replay bodies from
`web.archive.org/web/<timestamp>id_/<url>` with a dedicated `jsscan-archive/1.0` client
(netguard-pinned, no cookies or target/auth credentials) under explicit body and byte
budgets. The evidence source `archived-bundles` is off by default: the scan option
`archived_bundles` (decoded from the create body) makes the operator's next Evidence
Collect add it; without the option the source never runs. Rows are stored with source
`wayback-archive`, the mimetype and digest verbatim. Tests use a fake CDX/replay through
the package variables and never contact archive.org. The remaining D1 wiring is the
crawl-side scan of the fetched bodies (routes/params/secrets); the collector is what that
pass will call.

### 3.101 Archived bundles wired into the crawl (2026-10-23)

The `archived_bundles` option is now consumed by the crawl stage. After a full crawl,
`collectArchivedBundles` fetches up to 25 JS/JSON captures (8 MiB total) through the
collector, runs each body through the **same secret sink** as the crawl (public-by-design
gate, dedupe, enrichment, streaming), and saves URL rows with source `wayback-archive`,
the CDX mimetype and the body's sha256. A URL the crawl already fetched keeps its live
row — the archived body is still scanned for secrets. Archive warnings persist through
`persistWarnings`. The option remains off by default; the Evidence Collect source is
unchanged. The crawl's JS analysis was extracted into the testable
`crawl.AnalyzeJSBody`, so an archived body yields the **same** routes (recorded as
`wayback-archive`-sourced candidates, unverified), parameters, secrets and JS findings
as a fetched script, through the same sinks. D1 is complete. Pins:
`TestAnalyzeJSBodyExtractsRoutesParamsAndSecrets`, `TestArchivedURLRowIsHonest`,
`TestArchivedRouteRow`, plus the collector tests.

### 3.102 Dashboard smoke picks a tractable scan (2026-10-23)

`harness/tests/dashboard-smoke.mjs` no longer drives `list[0]` blindly. The newest scan
on the live estate (sprinto, 23,611 parameter rows) exhausts the smoke harness's Node
heap when the params tab renders every row, although a browser handles the page. The
smoke now reads `/fingerprint` for the first ten scans and picks one with ≤3,000 params
and ≤5,000 secrets, falling back to the newest if none qualifies. The chip checks that
need a mix still skip cleanly on a small scan, and the stress rig remains the every-
control suite. Product behaviour is unchanged.

### 3.103 Fragment-canary DOM flow feed, operator flag (2026-10-23)

D2's bounded half. `POST /api/scans/{id}/render` accepts `{"canary":true}` — API-only,
no scan and no UI default. Per host (at most 5, two extra browser renders each) it
reuses the baseline DOM, then renders the same page with `#jsscan=<canaryA>`; if the
inert alphanumeric token appears, it renders a second distinct token and stores a
`dom_flow` finding only when the **same structural context** reproduces (text node,
attribute `<tag>`, script/style body, template, textarea). A baseline collision voids
the feed, and a single-render hit is a warning, never a row — a churning page must not
manufacture a flow. Inert contexts are info, normal text/attribute flows low, and the
detail states that client-side data reached the DOM while execution is not claimed.
No payloads, no query-string feed (the fragment never reaches the server), no stored-
state feeds; those and DOM Invader-class instrumentation remain. Pins:
`TestFindCanaryContexts`, `TestNewCanaryShape`,
`TestCanaryFlowRequiresTwoTokensInTheSameContext`, `TestCanaryFlowInertContextsAreInfo`.

### 3.104 Pass A: honest TLS fields, Wayback mimetype, body-cap warnings, render button (2026-10-23)

Four small truth fixes from `plan.md` Pass A. The TLS tab read `tls.handshake_time`
while the Go tag is `handshake_ms`, so it rendered "undefinedms"; it now uses
`handshake_ms` (with the old key as a fallback). The Wayback adapter stored the CDX
mimetype in `Title`, which is a display title, not a content type: it now travels in
`Note` (`mimetype: …`), `evidence.Row` carries it, and the Evidence table renders it.
The crawl's `fetch` returns why a body is incomplete — the 1 MiB non-JS window, the
8 MiB JS/HTML window, or an exhausted aggregate budget — and the crawl names the first
ten URLs plus a count, so a 12 MiB bundle no longer looks like a complete 1 MiB one.
The scan page gains a **Render DOM** button (present only when in-scope alive hosts
exist) that confirms the traffic, POSTs `/render`, and reports hosts/rows/warnings; the
action remains operator-initiated and never rides a scan. Pins:
`TestFetchNamesATruncatedNonJSBody`, `TestFetchIsSilentOnACompleteBody`,
`TestFetchNamesAnExhaustedBudget`, `TestWaybackMimetypeDetail`, and the smoke's
render-button assertion (present, never clicked).

### 3.105 Create/read sweep + the Modules tab (2026-10-24)

Two gap-closers from the honest-assessment list: the two-real-roles IDOR evidence,
and the §3.78/§3.79 data that had store readers but no endpoint or view.

- **The create/read sweep (`internal/crawl/authdiff.go`) is the two-real-roles check the
  identifier mutation can never be.** After the pair replay, verified write routes
  (POST/PUT/PATCH, the route's own recorded body shape — never a write at an
  un-fingerprinted endpoint) get one object created as the primary identity; the created
  object's identifier is read out of the response (numeric ids included — a `float64`
  after Unmarshal — and a key named `id`/`…_id`/`uuid` names the object even when its
  value is a plain string; a bare slug under an arbitrary key does not); the owner reads
  it back to prove the object exists where the sweep thinks it does; then the second
  identity reads the same URL. A 2xx there with the owner's shape is a `confirmed_idor`
  row whose note says the object was created by the primary identity — real evidence,
  not a mutated id that might not exist. A 401/403 for identity B counts as a wall. The
  sweep is bounded to 10 objects (≤3 requests each: create, owner read, B read) and
  rides the existing `auth_diff` flag; it reports even when it confirms nothing — "N
  object(s) created and read back; every second-identity read was refused" is a real
  cross-user result. `AuthDiffCoverage` carries `create_read_attempts` /
  `create_read_confirmed`. Pins: `TestCreateReadSweepConfirmsCrossUserLeak`,
  `TestCreateReadSweepCountsWalls`, `TestCreateReadSweepSkipsIdentifierlessResponses`,
  `TestStrongestCreatedIdentifierAndSubstitution`.
- **`GET /api/scans/{id}/source-names` and `GET /api/scans/{id}/module-exports`** end the
  "persisted with no read path" state of README_UI §9: source-map identifiers grouped by
  map (`SourceNamesAll`), one-hop export→import bindings with an honest total and a
  default 1000-row limit. Both answer 404 through `Store.ScanExists` (§3.60). Pin:
  `TestSourceNamesAndModuleExportsEndpoints`.
- **The scan page gains a Modules tab** (the natural home README_UI §9 named; nothing in
  the global nav): source-map identifiers per map (capped display) and the binding table
  (symbol → defined in → module → imported by), both lazy-loaded through the §3.66
  `rowsCache` pattern with honest empty states.

## 4. Operational notes

- **git initialised (2026-10, `initial: full codebase snapshot`).** History now exists, so a
  change can be reverted or bisected and a silently-replaced file is visible as a diff.
  `data/`, all `scans.db*`, recon exports, build binaries and local tool-metadata dirs are
  gitignored; the initial staging was audited file-by-file rather than a blind `git add .`.
- **Recovering a corrupt database.** Symptom: `failed to apply PRAGMA …: database disk image
  is malformed (11)` at startup. `sqlite3 data/scans.db ".recover" | sqlite3 data/new.db`
  rebuilt a fully usable database (2,824 URLs, 10 secrets recovered). Preserve the damaged
  file; the likely cause is a process killed mid-write, and on DrvFS there is no WAL to roll
  back from. Backups from that recovery remain in `data/`.
- **Verified point-in-time backups** for anything that touches the live DB: `sqlite3
  data/scans.db ".backup 'data/backups/scans-<YYYYMMDD-HHMMSS>.db'"`, then `PRAGMA
  integrity_check` and a sha256 written next to the file. The 2026-10-18 backup
  (`scans-20261018-234654.db`, sha256
  `e7cd6372b411882c1157094d982e1f9e3defa051e1ed7a74805a598cb8ee4272`) matched the live DB
  row-for-row (42 scans · 171,404 urls · 171,878 secrets). `data/backups/` is gitignored like
  the rest of `data/`. The launcher's automatic pre-restart snapshot is **opt-in**
  (`JSSCAN_SNAPSHOT=1`) since 2026-10-27: on an 856 MB store over `/mnt/d` it cost ~3 min to
  copy and ~4 min to hash before the build even started, so take one deliberately before
  risky work rather than on every restart.
- **A stopped batch's external tool can keep running.** The `amass engine` that survived the
  2026-10-18 stop-all had started its own session, so the §3.23 process-group kill — which
  reaches the wrapper's process group — could not see it; it needed a SIGKILL aimed at its SID
  after 8h57m of runtime. After stopping a batch, check
  `ps -eo pid,ppid,sid,etime,cmd` for flyers rather than trusting the kill report: a
  process-group kill covers children, not session leaders.
- **Builds on Windows** work for compiling and testing with `CGO_ENABLED=0`; the cgo path
  (`internal/crawl` + tree-sitter) exhausts memory there.

## 5. Open gaps, in priority order

1. **~~Re-crawl does not re-traverse.~~ Resolved in 3.14.** The crawl's only entry point is each
   host's `robots.txt` (`crawl.go:484`); once that URL was in the skip list it was refused as
   already-seen, the queue was empty, and the crawl returned immediately with `urls: 0` — so
   newly added JS was never discovered on a re-run, which is precisely the workflow that found
   the reported IDOR. A re-crawl now re-fetches what the scan crawled before (entry points
   included) and re-analyses only the bodies whose hash changed. See 3.14.
2. **~~Parameters are never exercised.~~ Closed.** Stage 2 (3.19) closed replay for
   verified routes, 3.21 added path-identifier mutation, and 3.22 varies query parameters
   with a canary. Body parameters were the last untouched piece and §3.63 closed them: the
   auth-diff replay now sends the body its own extraction recorded (typed placeholders, the
   same hydration the route verifier does) instead of `{}`, and the IDOR confirmation
   mutates the strongest identifier-shaped value it finds, path first and body second. What
   still applies: a body is only sent where the route's own verified verb is POST/PUT/PATCH,
   and a shape that does not parse falls back to `{}` rather than a guess.
3. **~~No authorization-differential testing.~~ Closed in 3.19 (opt-in); confirmation added in
   3.21.** Verified routes are replayed authenticated vs unauthenticated, `potential_bac`
   rows persist, stream and render, and a flagged route is now mutated to distinguish a
   confirmed IDOR from an open endpoint. Two conditions still apply: the differential never
   runs without the flag, and `potential_bac` findings that could not be mutated stay triage
   flags — confirming one means mutating the identifier, which 3.21 now does for the
   path-segment case.
4. **~~No request skeletons.~~ Resolved in 3.18, completed in 3.19.** Extraction captures
   verb, endpoint and body shape where the JS shows them, and verification pins the method
   the rest cannot know.
5. **~~No UI inputs for `dns_resolvers`, `probe_ports` or `deep`.~~ Resolved.** All three are
   fields on the New Scan form (`cmd/serve/ui/app.js` — the resolver and port inputs sit under
   the advanced block, and `deep` is a checkbox beside them), and the start handler passes them
   through unchanged.
6. **~~Unexplained budget consumption.~~ Resolved in 3.13.** One scan hit 5,000 requests and
   recorded only 137 rows. The cause was the aggregate body budget's refund having the wrong
   sign: it charged ~1 MiB per *request* rather than per *byte*, so the 256 MiB ceiling arrived
   after ~256 fetches and every fetch after that returned false without a word while the crawl
   kept going. See 3.13 — worth reading as a class of bug, since the symptom was a scan that
   completed successfully having quietly stopped collecting.
7. **~~No JS execution.~~ Resolved in §3.64.** `internal/render` runs a headless browser
   out of process (`--dump-dom`, no new dependency), pins the host through
   `netguard.Resolve` + `--host-resolver-rules`, and stores the URLs the rendered DOM
   names as `source='render'` rows for the normal crawl to read. It is an operator action
   — `POST /api/scans/{id}/render`, at most ten in-scope alive hosts — because a browser
   fetches the target's own subresources at a rate the crawl's limiter cannot see. What
   still applies: it discovers, it does not analyse the rendered code in place, and the
   dashboard has no button for it yet.
8. **~~Unlimited does not lift the 2,000 route-candidates-per-file guard.~~** *(Gap was wrong — resolved.)* `jsroutes.go:43` already has `if unlimited { limit = -1 }` and `enum.go:217` skips `sourceTimeout` under `Unlimited`. Both caps are lifted by the flag.
9. **~~Cross-host `<script src>` is never fetched.~~** *(Gap was wrong — resolved.)* The `fetch_external_scripts` / `AllowedExternalHosts` flag has been implemented since §3.22. Third-party JS is fetched and analysed when the toggle is on. What still applies: *base64-wrapped or runtime-assembled* keys remain invisible to static analysis.
10. **~~`verify_secrets` crawl-time toggle is silently dropped.~~** *(Fixed in this session;
   the residual half — persisted-but-never-run on the StartCrawl/Resume/Rescan paths — closed in
   3.23.)* `handleCrawl` decodes `verify_secrets` and calls `store.SetVerifySecrets`; the pass
   now runs on every terminal done path (see 3.23).
11. **~~`cgo` degrades the JS route extractor silently.~~** *(Fixed in this session.)* `jsRoutes_nocgo.go` now exports `jsRoutesMode()` returning a degradation string; `crawl.go` emits it as a `res.Warnings` entry at crawl start so the operator can see the issue in the dashboard and JSONL stream.
12. **~~No UI test harness.~~ Resolved in §3.51.** `harness/tests/dashboard-smoke.mjs`
    evaluates the served `app.js` in a minimal DOM and drives the real router through
    the launch, history, agent and scan pages.
13. **~~No per-value secret dedup, and no estate "distinct values" view.~~ Resolved in §3.55.**
    The rows stay — the file a value came from is evidence — but `Store.SecretRollup`
    (`internal/platform/store_secrets.go`) computes the value-level view, the scan payload
    carries it as `secret_rollup`, the Secrets tab groups by value by default, and
    `export?format=secrets-values` writes one row per distinct value. What still applies: the
    uniqueness constraint is unchanged, so the row count keeps counting occurrences.
14. **`openai_api_key` is a documented exemption, not a defect.** `internal/secrets/discipline.go`
    records it as grandfathered for both the validator and the bench row — the corpus exercises
    the class, not the type. The pattern is `sk-proj-…{40,}` or the classic `T3BlbkFJ` marker,
    and the three known false-positive shapes are pinned. Validating the shape needs a genuinely
    issued key, the same way Zapier and the Azure DevOps PAT wait for a sample; guessing one
    trades false positives for false negatives on a critical type.
15. **~~Plain-domain scans never auto-crawl.~~ Resolved in §3.52.** An apex scan chains
    the crawl after the live stage, and ends there only when `auto_crawl` is explicitly off.
16. **~~A cap-limited crawl has no "partial coverage" headline.~~ Resolved in §3.54.** There is
    no cap-limited crawl any more: the crawl asks for `crawl.ModeMax` with `Unlimited`, so the
    request, duration, depth, per-host and budget ceilings are all lifted. The rate limit and
    the per-host delay stay — those are politeness, not budget — and the Stop button stays,
    because an unlimited crawl ends when its frontier runs out.
17. **~~`config-probe` overcounts "returned a document".~~ Fixed in §3.63.** The content
    type is the fact and the body has to agree, so a SPA answering `200 text/html` for every
    config path no longer counts as a document.
18. **~~`blast` attribution picks an arbitrary occurrence.~~ Fixed in §3.63.**
    `dedupeForBlast` now keeps the occurrence that says where the credential lives — a URL
    list (sitemap, `robots.txt`) loses to every other source.
19. **~~Store read-path contention on large scans.~~ Resolved in §3.64/§3.65.** Three parts, all
    closed: `backfillPathMethods` already returns before it queries unless a path row still lacks
    a verb (the skeleton backfill is not "rerun whether or not anything is backfillable");
    `pollMonitors` gates on the cheap list fields and the scope joins are indexed (§3.36); and
    the heavy readers now take a context — `GetScanSummaryContext`, `GetScanContext`,
    `GetURLPageByHostContext` and every loader under them use `QueryContext`, and the two
    dashboard handlers pass `r.Context()`. Cancelling the request context is the only way to
    preempt a running query on a single-connection store, which is what a wedged stop needed.
    What still applies: the public store methods keep their context-free signatures and pass
    `context.Background()`, so a background read cannot be cancelled by anything but its own
    completion — deliberate, since nothing else would cancel it.

### 3.106 The shell finishes its diet; the big tabs render-cap (2026-10-24)

The long-crawl complaint had two shapes — "the dashboard slows while a 2–3 h URI
crawl runs" and "hosts/parameters/secrets take too long to open" — and both traced
to the same two facts. The scan-open shell still carried the full `hosts` array
(every host's TLS info parsed, 4.4 MB on the reference estate) and the full `names`
array (3.1 MB on 38,040 names), and that shell is what every scan-open **and every
4-second SSE refresh** reads. And the row tabs rendered every row they loaded: a
44k-param scan put 44k rows in the DOM (the smoke's minimal DOM OOMs at 23,611).

- **The shell carries counts, not arrays.** `GetScanShellContext` (includeRows=false)
  loads light host+status rows through the same `ApplyHostExclusions` pass and derives
  `ScopeStats` plus a new `HostSummary` (`total`, `alive_in_scope/out_of_scope`,
  `by_status`) and `NameCount`; `Hosts`/`Names` stay nil. The row-iterating reads
  (export, report, diff) keep filling both arrays — `GetScan`, `GetScanSummary` and
  their Context twins are unchanged, and `markUnscannedURLs` falls back to light rows.
- **`GET /api/scans/{id}/hosts`** serves the Hosts and TLS tabs: the full
  exclusion-applied rows via `Store.ScanHosts`, once per scan visit on the WAL reader
  pool — the TLS-parse cost is paid on tab open, never on the refresh path.
  **`GET /api/scans/{id}/names`** serves names with `q`/`offset`/`limit` (default 1000,
  max 5000) and an honest `total`. Both 404 through `ScanExists` (§3.60). Pins:
  `TestGetScanShellDropsDataRows` (updated to the §3.106 shape),
  `TestHostsAndNamesEndpoints`.
- **The UI treats hosts like every other row set**: the Hosts and TLS tabs go through
  the §3.66 `rowsCache` (one fetch serves both), the badge and in-scope-alive counts
  read `host_summary`/`scope`, and the names fallback reads `name_count`.
- **Render caps at 500 rows** on the Hosts, Parameters and Secrets tabs (both secrets
  views), following the diff page's own capped-table pattern — chips and counts still
  describe the whole filtered set, and a "Show all (N remaining)" button renders the
  rest from memory. The expand flags ride `rowsCache` and reset with the scan visit.
- **Measured** on the live store copy after the change: the worst scan-open payload
  across all 58 scans is **27 KB, re-read in 33 ms**; every scan-open payload on the
  estate sums to 0.31 MB. The §3.66 measurement on the same estate was 11.0 MB /
  0.61 s warm — and the SSE refresh now reads the small shell by construction, which
  is the during-crawl fix. Stress suites: API 115/115, UI 199/199; dashboard smoke
  green against the real store on the rebuilt binary.

### 3.107 The quality loop: field precision, per-type telemetry, snapshot discipline (2026-10-24)

The quality-loop batch from the improvement roadmap. Four shipped pieces and one
deliberately held.

- **Field precision is measurable now** (`harness/tools/field-precision.py`): the
  self-bench proves the corpus, never the field — this closes the loop research
  03:278 asked for. `sample` pulls a stratified per-type set of real stored
  findings (loopback API, verbatim values, entropy family excluded unless asked)
  into a JSONL with empty labels; a human or a supervised Pi session labels
  true/false/skip; `summary` prints per-type precision with small-sample flags
  and points noise rows straight at `triage record`. First run against the
  sprinto scan already surfaced visible noise (`access_token` matching
  `this.socket.accessTokenValue` — a property expression, not a credential).
- **`triage dossier` and `triage record`** (§3.107, `cmd/triage`): the dossier is
  the per-type field report over a store copy — rows, distinct values, live /
  not-confirmed verdicts, the policy funnel split, and with `--type/--samples` a
  verbatim sample to label; `record` appends one labelled row to the self-bench
  corpus with duplicate and validation guards (the corpus asserts a minimum, so
  an append cannot break the build — the reminder still names
  `TestSelfBenchCorpus`). Pin: `TestAppendBenchRow` (which caught the write-at-
  offset-0 bug before it could eat a corpus header) and
  `TestDossierReportsPerType`.
- **Type telemetry in the Secrets tab**: a collapsible per-type table (rows, live,
  not-confirmed, never-checked, triage-demoted, unclassified) computed client-side
  over the already-loaded rows — which detector is noisy *this scan* is a field
  fact the bench cannot give, and it costs no extra fetch.
- **`_start_serve.sh` takes a pre-restart snapshot** (`.backup` + integrity_check
  + sha256, keeps the ten most recent, warns and continues on failure) — the §4
  operational discipline, now enforced by the script instead of remembered by the
  operator.
- **URI-page watch baseline measured** on the biggest scan (live, read-only):
  worst cold 0.33 s, warm 15–70 ms across default/verified/q/group/sort queries.
  No work warranted at this scale; re-measure past ~100k URLs.
- **Held — the DOM query-string/state canary feed**: AGENTS.md gates it on an
  explicit operator decision (it issues real second requests beyond the
  fragment). Not built; one sentence unblocks it.

### 3.108 The hypothesis loop, iteration 1: the obfuscation hypothesis, tested and rejected (2026-10-24)

The improvement loop the operator asked for: implement one hypothesis, test it
against real data, keep it only if the number says so. First iteration — H5,
"obfuscated bundles hide keys the decode pass cannot see".

- **The instrument** (`harness/tools/obfuscation-yield.py`): every distinct
  stored secret value from a store copy, base64-decoded one and two levels,
  counted against a tight provider-prefix + assignment-shape list. Read-only,
  values verbatim, reusable against the next estate in one command.
- **The measurement** (58 scans, 27,083 distinct (type,value) rows): 22,156
  values are base64-shaped (the entropy family matches base64's alphabet by
  construction), 285 decode to printable text — **zero decode into
  credentials**, and the nested level is empty. The five credential-looking
  decodes were SAML AuthnRequest XML, a WordPress script-loader config and a
  Rails identifier: heuristic false positives, each visibly not a key.
- **The verdict: no detector ships.** The scan-time `atob("…")` unwrap (one
  level, labelled base64-decoded) already covers the real config-blob case, and
  a nested-base64 tier would add exactly the noise the discipline exists to
  prevent. The negative result is recorded in the tool header so the next
  estate re-tests instead of re-assuming.
- The loop's next candidates all need operator input or a new target: H1
  archived bundles (toggle + scan), H3 GitHub code search (PAT), H4 staging
  scope (decision), H6 monitor cadence (days), H2 the .git miner (0 exposures
  on this estate; next target).

### 3.109 The write path: one transaction per flush, larger batches, an ext4 lever (2026-10-26)

Diagnosed live during the multi-hour upstox crawl: 7 crawl workers blocked on the
BatchWriter mutex while the flusher wrote WAL frames — every flush opened FIVE
separate transactions (urls, routes, params, secrets, findings), each paying a
9p-grade WAL lock round-trip on the /mnt/d store, and the mutex held across all of
it serialised the crawl's persistence behind the writer. Liveness was never in
question (progress_at fresh, WAL mtime current, ~691 URL rows/min measured).

- **One transaction per flush.** The insert bodies moved to `insert*Tx` sharing
  the caller's transaction; `flushLocked` begins ONE tx for all five kinds. On
  failure it retries kind-by-kind through the old per-kind paths — a failing kind
  keeps its rows buffered (the §3.67 semantics, pinned again by
  `TestFlushFallbackKeepsTheFailingKind` with a dropped table), the healthy kinds
  clear and persist. `TestSharedFlushPersistsAllKinds` pins the happy path;
  `TestBatchWriterPersistsSecrets` still green.
- **Batch size 100 → 500** (runner.go): fewer, larger flushes.
- **`JSSCAN_DATA`** in `_start_serve.sh`: set it to a WSL-native path to put the
  store on ext4 — the single biggest lever, since 9p fsync/fcntl is the slow
  layer itself. Default stays `./data`; migrate with `sqlite3 .backup` while
  stopped.
- Flush-count effect at the measured scale: a flush that used to hold the mutex
  across 5 Begin/Commits now holds it across 1 — the mutex hold is dominated by
  bytes written, not lock round-trips.

### 3.110 The dashboard becomes a platform; the scanner is its first module (2026-10-27)

The dashboard was one product: 90 route literals in one function, a 4241-line SPA
whose router had no notion of anything but a scan, and docs that had never
contemplated a second tool. Hosting another scanner would have meant a second
website. This adds the seam that makes the scanner a *registered tool* — without
moving one handler, one table or one existing URL.

- **`internal/module` (new, stdlib only).** `Descriptor` (id, name, summary,
  default, home hash), `Module` (`Descriptor()` + `Register(mux, base)`) and
  `Registry` (`Add`, `Default`, `Descriptors`, `Base`, `Mount`). The default
  module owns the root paths; every other module is mounted at `/api/m/<id>` and
  prefixes its own patterns with the `base` it is handed, so there is no
  `StripPrefix` and no double-`/api` path. `Add` rejects duplicate ids, a second
  default, and ids outside `[a-z0-9_-]`. Pins:
  `TestRegistryMountsDefaultAtRoot`, `TestRegistryMountsPrefixedModule`,
  `TestRegistryRejectsDuplicateID`, `TestRegistryRejectsSecondDefault`,
  `TestRegistryRejectsInvalidID`, `TestRegistryOrderIsStable`,
  `TestRegistryBase`, `TestDescriptorsNeverNil` (the last one pins `[]`, not
  `null`, over the wire).
- **`routes` split into `routesHost` + `routesJSScan` (`cmd/serve/server.go`).**
  `routes` now mounts the platform's four endpoints, then the registry, then the
  UI. `routesJSScan` is the old body, byte-identical apart from the four host
  routes it no longer owns. The single test entry point (`srv.routes(mux)`) is
  unchanged, so no test factory changed — which is also why the adapter cannot
  call back into `routes` (that would recurse).
- **`cmd/serve/modules.go` (new).** `jsscanModule` is the scanner's descriptor
  (`id: jsscan`, default, `home_href: "#/scan"`) plus `routesJSScan`;
  `newRegistry` is the one place a tool is added; `handleModules` serves
  `GET /api/modules` as `{"brand", "modules"}` for the shell. `--brand` (default
  `Attack Surface Platform`) names the platform — renaming it is a flag, not a
  patch, and the startup log line now uses it too.
- **The shell is module-neutral (`index.html`, `app.js`, `styles.css`).** `#/` is
  now the **tool picker** (cards from `/api/modules`), the scanner's launch form
  moved to `#/scan`, and `#/scan/{id}`, `#/history`, `#/agent` are untouched —
  including the SSE guard, which still keys on `parts[0] === "scan"`. The header
  brand is filled from the payload via `[data-brand]`; the nav is contextual
  (the scanner's three links only inside the scanner); the switcher stays hidden
  while only one tool is registered. All inert `#/` links were retargeted (the
  `N` shortcut guard, the empty-history "New scan" button, the palette's New
  scan, plus a new "Open tools" action). CSS is appended, not rewritten,
  including `.top nav[hidden]` — without it the header's `display:flex` would
  beat the `hidden` attribute.
- **Two pins retargeted, deliberately.** `TestAPIContract` gained the
  `/api/modules` case; `TestDashboardExportsAndParams`' `GET /` assertion now
  checks `id="app"` + `id="tool-switcher"` instead of the string "JS Scanner",
  because the shell no longer names a tool. `harness/tests/dashboard-smoke.mjs`
  now drives `#/` → `tool-picker` and `#/scan` → `start-form`.
  `TestUnknownScanIsAlwaysNotFound` passes untouched — all 18 id-scoped routes
  still 404 at their old paths, which is the point of keeping the scanner as the
  default module.
- **Docs.** New `docs/PLATFORM.md` (the contract: route ownership, data
  ownership, the browser payload, the "add the next tool" recipe) and
  `docs/PLATFORM_MODULES_PLAN.md` (the plan, with an *As implemented* section
  recording seven deviations).

Deliberately **not** done, and why: per-module migration hooks and a table
registry (the store is unchanged in this batch), moving the four stage-summary
blobs off the `scans` row (`scan_stage_state` needs its own before/after
measurement), parameterising `piSupervisor` (one agent exists), moving
`#/history` and `#/agent` under `#/m/jsscan/...` (churn until a second tool), a
prefixed `/api/m/jsscan` alias (double-`/api` for no consumer), and auth/public
binding (loopback-only is the standing safety property). One known bug is now
listed rather than fixed: `DeleteScan` does not cascade to `scan_params`,
`scan_findings`, `scan_authdiff`, `scan_module_exports`, `scan_source_names` or
`scan_evidence_runs` (`store_scans.go:175-183`) — it needs the table registry
above to be fixed properly.

### 3.111 Deleting a scan now cascades to every table that carries a `scan_id` (2026-10-27)

`DeleteScan` maintained a hand-written list of eight tables and had fallen six
behind the schema: `scan_params`, `scan_authdiff`, `scan_findings`,
`scan_module_exports`, `scan_source_names` and `scan_evidence_runs` were added
after it was written and never joined the list. Deleting a scan removed its hosts,
URLs, secrets, names, exclusions, nuclei rows and evidence, then left every
parameter, finding, auth-diff verdict and evidence-run counter behind —
permanently, because the parent row was gone and nothing else could reach or
re-delete them. The store grew monotonically with use no matter how often runs
were deleted, and `scan_params` is the largest per-scan table, so it was the worst
one to leak.

- The list is now `scanScopedTables` (`store_scans.go:164`): fourteen tables,
  every table whose rows belong to exactly one scan, and the delete loops over it
  inside the existing transaction. No table registry was needed — the schema is
  the registry.
- Two pins, red before the fix and green after.
  `TestDeleteScanRemovesRowsFromEveryScanScopedTable` seeds all six previously
  missed tables for two scans, deletes one, and asserts the deleted scan has zero
  rows everywhere while the surviving scan keeps its row — which also fails if a
  `DELETE` ever loses its `WHERE`. `TestDeleteScanCoversEveryScanScopedTable`
  reads `pragma_table_info` through a single `sqlite_master` join (the store holds
  one connection, so a nested query would deadlock) and fails when the schema
  grows a `scan_id` column missing from the list.
- The first draft of the behavioural test derived its check set from
  `scanScopedTables`, so it passed with the bug still present; it now carries its
  own seeded table list.
- Not changed: the crawl-reset path (`store_urls.go:192-198`) still clears only
  URLs, exclusions and secrets. That is a deliberate partial reset, not a scan
  delete, and is out of scope here. `scan_stage_state` remains deferred (§3.110).

Verified: `CGO_ENABLED=0 go test ./internal/platform/ ./cmd/serve/` pass and
`gofmt -l` is clean on both changed files. The full `go test -race ./...` and the
dashboard smoke rig remain the operator's run.

### 3.112 Network VAPT: LAN device discovery as the platform's second module (2026-10-27)

The first Network VAPT tool answers a different question from the scanner: not
"what does this website expose" but "what is on this wire". Given an
operator-declared private CIDR it discovers devices and fingerprints each one —
MAC and OUI vendor, reverse-DNS names, TTL-derived OS hint, TCP ports — quietly,
because the ordering does the work rather than a stealth trick.

- **Rust owns the wire, Go owns the rest.** `netprobe/` (pnet + serde_json, no
  libpcap) does passive capture (ARP, mDNS, SSDP, NBNS, LLMNR, DHCP), then one
  ARP request per silent address, then one SYN per port to hosts that answered
  ARP only, paced at a global pps with jitter. It streams JSONL protocol v1
  (`netprobe/src/proto.rs`). Go (`internal/netvapt`) validates the target, runs
  the helper under `configureExecProcGroup`, merges events by IP and persists
  three run-scoped tables (`net_runs`, `net_hosts`, `net_ports`).
- **Two constraints decided the shape.** `netguard` refuses private and loopback
  addresses by design (`internal/netguard/dial.go:79`), so a LAN tool cannot use
  it; `internal/netvapt` carries its own allowlist instead — private IPv4 only,
  `/22`../`30`, and the prefix must be configured on the chosen interface. And
  because the repo guarantees `CGO_ENABLED=0` builds, Rust could not be a
  `cdylib`: it is a subprocess, like `nuclei` and `subfinder` already are.
- **Quiet, not evasive.** Passive first (zero packets), link-local ARP before
  TCP, one packet per question, no retries, jittered pacing, bounded pps. Source
  spoofing, decoys, fragmentation and TTL games are explicitly out, matching the
  line `internal/enum/http.go` already draws for HTTP.
- **Scope gate is the safety boundary.** `POST /api/m/netvapt/runs` returns 400
  unless `ValidateCIDR` accepts the network *and* `PrefixOnInterface` finds it on
  the named interface; a network you are not attached to is not one you may
  enumerate. One in-flight run per network.
- **Category grouping.** `module.Descriptor` gained `Category` (required at
  `Registry.Add`); the picker groups by it and the header switcher uses
  `<optgroup>`. The scanner is `Web / AppSec`, this tool is `Network VAPT`.
- **Pins.** Go: `TestValidateCIDR` (public, `/21`, loopback, `/30`), the
  interface gate failing closed, `TestDecodeEventsMergesByIP` (including the
  truncated-tail and wrong-version cases), permission-error mapping, the
  end-to-end fake-helper exec test, store round-trip plus cascade with a
  surviving run, and `TestNetTablesAreNotScanScoped`. Serve: mount at the module
  base, the three refusal paths, interfaces and 404s, plus a contract case.
  Rust: unit tests for CIDR bounds, event serialisation, TTL and OUI parsing,
  frame interpretation and SYN/ARP construction, and a `1 pps` pacer floor.

**Rust compiled, and it caught one real mistake.** The crate was written without
a toolchain available; `cargo build --release` now completes and `cargo test`
passes **17/17**. Compiling the test target for the first time found a genuine
error the binary build could not see — in pnet 0.35 `EtherTypes` is a constants
module, not a type, so the test frame helper takes `EtherType` — plus two
warnings, both removed: an unused `MutablePacket` import (the generated setters
are inherent) and `os_hint_from_ttl`, dead because the TTL hint is computed in Go.
`netprobe/Cargo.lock` now exists (7.4 KB, pnet + serde + serde_json) and is
committed. `cargo clippy` is not installed in this WSL image, so that lint pass
has not run.

The Go side is green: `CGO_ENABLED=0 go build ./...`, `go vet`, the full
`go test ./...` (31 packages) and `-race` on the three changed packages; the two
exec-path tests skip on Windows by design.

**A pre-existing race surfaced while verifying, and was fixed.** The first
`-race` run failed `TestCreateScanAutoPolicyHeader` intermittently: `Store.Close`
set `s.reader = nil` (`store.go:221`) while a runner goroutine started by the
scan-create handler was inside `readDB` (`runner.go:51` → `GetScanSummary` →
`loadSecrets`). The nil is unnecessary — a closed `*sql.DB` answers "database is
closed" — so `Close` now closes the pool without clearing the field
(`store.go:218`). Twenty consecutive `-race` runs of that test, and the three
changed packages under `-race`, pass.

**First-run fix: the interface picklist was empty.** `Interfaces()` only offered
prefixes it could scan directly (`/22`../`/30`), and a real interface is usually
coarser — WSL's `eth0` is `172.25.219.16/20`, `docker0` is `172.17.0.1/16` — so
every interface was filtered out and the form rendered two empty selects. A
coarse prefix now yields the `/24` containing the address
(`scannablePrefixes`, pinned by `TestScannablePrefixes`), the interface label
shows the address it carries, and the run gate is unchanged: the chosen CIDR
must be private, `/22`../`/32` *and* attached to the interface. The field is now
an editable input with the candidates as a `datalist`, because a dropdown could
only offer what the interface already was; `/31` and `/32` are accepted so "this
one device" needs no invented subnet. Worth knowing when the numbers look thin:
in WSL those two networks are the VM's NAT and the Docker bridge, not the
physical LAN, so a run finds the gateway rather than the house.

Deliberately not done: IPv6 neighbour discovery, service/version banner
grabbing, nuclei network templates, scheduled or continuous discovery,
Windows-native capture (Npcap), an embedded OUI database, and anything evasive.
The Rust helper also writes no `done` event when killed: cancellation is the
process-group kill, and the server records the run as cancelled.

### 3.113 The pre-restart snapshot is opt-in (2026-10-27)

`_start_serve.sh` copied the whole store through `sqlite3 .backup`, ran
`integrity_check`, then hashed it. On the restored 856 MB store over `/mnt/d`
that measured ~3 min for the copy and ~4 min for the hash before the Go build
even started, and three of them had accumulated in one morning (2.6 GB).

- The block now requires `JSSCAN_SNAPSHOT=1`; a default launch goes straight to
  the build. The `.backup`, the integrity check, the sha256 and the
  warn-and-continue semantics are unchanged, so a snapshot before anything risky
  is still one flag away.
- Removed the named `pre-restart-20261027-124318.db` and its `.sha256`
  (2.6 GB → 1.7 GB). The 11:19 and 12:57 copies remain; both are snapshots of
  the same restored store, so they are redundant unless one predates a change you
  want to keep.
- The 204 KB `pre-restart-20261027-110540.db` is a snapshot of the *empty* store
  created before the data restore — safe to delete.

### 3.114 Routed SYN mode for netvapt (2026-10-27)

The LAN tool only worked on the segment it was attached to. Discovery is
ARP-first, and ARP is link-local: it never crosses a router. From WSL, which sits
behind a NAT gateway, scanning `192.168.1.0/24` was therefore impossible even
though `ping 192.168.1.3` worked — `ip route get` shows the traffic leaving via
`172.25.208.1`, and the neighbour table only ever holds the gateway.

- **Routed mode.** The helper reads `/proc/net/route` for the default gateway,
  ARP-resolves the gateway's MAC (that request is link-local, so it works), then
  sends every SYN to the gateway with the target's IP. A SYN-ACK or RST is what
  proves a host, so discovery becomes one probe per (address, port) instead of one
  ARP per address. The rx buffer is raised to 1 MiB because a routed /24 sends
  ~2.8k SYNs before the reply window opens.
- **On-link mode is unchanged and still preferred.** When the CIDR sits on the
  interface, ARP gives presence plus the MAC, which a routed scan cannot see.
- **The gate stayed explicit rather than got relaxed.** `PrefixOnInterface` now
  distinguishes "no such interface" (`ErrNoInterface`, always 400) from "the
  interface exists but does not carry that network" (`ErrNotOnInterface`, 400
  unless the request sets `routed: true`). The UI carries a checkbox, and
  `net_runs.routed` records the choice so a run without MAC data says why.
- **The budget is derived**, not fixed: hosts × ports ÷ rate + the passive window,
  capped at 25 minutes, because a routed /24 is ~2.8k probes rather than 254.
- **`scripts/build-netprobe.sh` now checks `getcap`.** `cp` replaces the inode, so
  a granted capability does not survive a rebuild; the script says the capability
  is missing instead of printing a hint that reads as optional.
- Pins: gateway parsing (byte order, other interfaces, device routes), host counts
  for `/22`../`/32`, both gate outcomes, `/31`+`/32` iteration, and the routed
  request path in the handler. Rust 21/21, Go green.
- **Verified live**, and the first attempt exposed a real bug: the helper
  required the interface address to sit inside the target CIDR, which is an
  on-link assumption that cannot hold for a routed target — it refused
  `192.168.1.3/32` with "not configured on eth0". Routed mode now takes any IPv4
  address on the interface, since the packet is routed anyway. After the fix, a
  `/32` run reported `192.168.1.3` with `445 open` and every other probed port
  closed, in 11 packets and 11 seconds — found by RST, with no MAC or vendor, as
  routed discovery must.
- **Timing is stored and shown.** `net_runs.duration_ms` carries the helper's own
  runtime from its `done` event, which is deliberately not
  `created_at`→`finished_at`: that difference is queue time plus the Go-side
  reverse-DNS pass. The runs table gained a "Took" column (elapsed while a run is
  in flight, the probe time once it is done) and the run page prints it. Measured
  on the `/32`: **8,476 ms** probe time against ~10 s wall for 11 packets — 5 s of
  that is the passive window, which is the knob to turn if a run feels slow.

### 3.115 Rust cutover, wave 1: the ledger, one gate, route parity (2026-10-29)

The port has an instrument now, so the remaining waves can be measured instead of
enumerated by hand. `scripts/port-ledger.sh` prints every Go package's size, the crate
that owns it and that crate's size, ending with `routes: go=65 registered`;
`scripts/rust-gate.sh` runs fmt, clippy (`-D warnings`), the workspace tests and (given
two stores) the store parity gate, printing one PASS/FAIL line per stage; and
`scripts/parity-routes.sh` sends the same GET to the Go oracle and the Rust server, each
on its own store copy, printing `ok`/`DIFF`/`missing` per route.

Adopting the workspace under version control exposed what the lints had been missing:
`members` was a glob plus five duplicate entries, and `jsscan-server` never inherited
`[lints] workspace = true`, so it escaped clippy entirely. Both are fixed; clippy is
clean workspace-wide, including the pre-existing items in `jsscan-jsparse`,
`jsscan-policy`, `jsscan-runner` and `jsscan-server`.

The route gate's first run (fixture store, 38 GET routes) measured 0 identical / 38
missing, and flagged two divergences that are not missing routes: Rust's `/api/health`
adds a `version` key Go does not send, and its 404 envelope adds `path`. Both are wave 3
work; the gate stays exact on purpose. `JSSCAN_ADDR` lets the Rust server listen off
8080 so the gate can run beside the operator's dashboard, and the gate kills the
`cargo run` child as well as cargo — a server that outlives its gate holds the port and
makes the next run lie.

### 3.116 Rust cutover, wave 2: the store is complete (2026-10-29)

The Rust store now covers every table the platform already writes: the agent-activity log
(insert with the 5,000-row prune, newest window returned oldest-first, clear by session),
VDP records (byte-identical round-trip, upsert by domain, list without bodies), netvapt
runs/hosts/ports with their own cascade and terminal stamping, and scheduling (the
`scheduled_at` stamp, the options-preserving monitor rewrite, and the 50k-capped crawl
frontier). `FrontierItem` gained serde derives so a captured queue round-trips in the Go
wire shape.

Two existing pins were checked rather than reinvented — the schema-derived
`every_table_with_a_scan_id_is_in_the_cascade` (14 tables) and the delete-covers-every-
table test — and one gap was closed: a store reopened from a main file plus a leftover
`-wal`/`-shm` must find the newest commit, which is the state a SIGTERM stop leaves.

Migration parity was measured on the live estate (858 MB, 21 tables). The Go server and
the Rust store each opened a copy of the same backup and `store-diff` reported no
differences. The first run compared the live copy with the Rust-migrated copy and did
differ: the live file is one migration behind (no `net_runs.duration_ms`), so both
binaries add it on open. The check that means something compares the two migrations. The
suite is 541 tests; fmt, clippy and tests green.

### 3.117 Rust cutover, wave 3: the shell and the read surface (2026-10-29)

The Rust server serves the real dashboard now — the same `index.html`, `app.js` and
`styles.css`, embedded from `cmd/serve/ui`, with the same build stamp folded into
`{{BUILD}}`, `no-store` on the shell and assets, and `/scan/{id}` and `/history` answering
the shell. The route table mirrors Go's registered surface, and an unknown path answers
Go's plain-text 404 rather than a JSON envelope it invented.

Every store-backed read route is ported: scan list with `?domain=`, the scan shell, URLs
with host grouping and paging, params with the rendered request skeleton, secrets, hosts,
names, nuclei, authdiff, TLS, fingerprint, module exports, source names, the VDP list and
stored record, and the agent log. The gate reports 21/21 identical on a fixture and on a
copy of the live estate; fourteen routes stay deferred with a wave number each.

Two measurement faults were fixed before they could be mistaken for progress: the route
gate was giving Go an empty store while Rust read the fixture, and `cargo run` was
recompiling inside the gate's readiness window. A value-level comparison — keys are not
the whole contract — then found three real drifts: Go normalises null TLS arrays to `[]`
and folds the legacy `ja3`/`ja3s` keys, a nil nuclei slice marshals as `null`, and
`/params` sends a lean nine-field row rather than the stored one. All three are fixed;
the value comparison across the shell and the tab reads is clean.

### 3.118 Rust cutover, wave 4: the tool registry and three leaf crates (2026-10-29)

`jsscan-module` brings the platform's registry across — descriptor with Go's wire field
names, id/category/default validation, and the `/api/m/<id>` base — and the server now
serves `/api/modules` with a response that is value-identical to the Go server's, listing
jsscan and netvapt in Go's order. The route gate is 22/22 with 13 deferred.

Three leaf crates follow: `jsscan-astsink` (the five sink buckets, keeping an object
property's original case), `jsscan-correlate` (the layer-1B joins: funnel, bound
endpoints, blast radius, orphans, sink distribution) and `jsscan-brute` (permutator,
wordlist combiner, hostname validity, default list). The missing-package count falls from
twelve to eight.

Three crates did not move, for dependency reasons recorded rather than glossed:
`harnesspolicy` needs `vdp.Record` and its scope derivation, `pimodel` is consumed only by
the agent model route, and `brute`'s DNS collector needs a resolver client the Rust tree
does not have yet. Each moves with its dependency; the permutation behaviour, which is the
part with the logic, is pinned now.

### 3.119 Rust cutover, wave 5: findings and evidence (2026-10-29)

The last two store-only GET routes are ported. Findings answer with the per-host collapsed
rows — one row per (kind, host, param, evidence) for header/cookie/jwt/waf, annotated with
the URL count — plus the estate rollup: patterns on at least three hosts, ordered by blast
radius then score, with `delta` excluded. Both views are computed from the same raw read,
because collapsing first would under-count a rollup that spans hosts.

Evidence answers with Go's filters, page bounds, total and detail suppression, plus the
roll-up (source/kind maps, verified split, unique path/operation/spec counts, collection
history) and `auth_configured` from the stored options. The route gate is 24/24 with 11
deferred, and a value comparison on the live estate matched Go exactly for `/findings`,
`/evidence` and `/evidence?detail=1&limit=5`.

### 3.120 Rust cutover, wave 6: the signals analyzers (2026-10-29)

`jsscan-signals` brings the passive analyzer layer across: header, cookie, JWT,
JavaScript (DOM, jQuery, attribute and navigation sinks; origin-unchecked message
listeners; prototype-pollution shapes; runtime/HMR demotion), leak files, OpenAPI,
GraphQL, WAF fingerprinting and blast-radius notes, with the scorer, the sort, the
host-level dedupe and the canary generator. Every passive case in `signals_test.go` is a
Rust test now.

Headers are name/value pairs rather than a typed map, because that is what the crawler
produces and what Go hands the analyzers. OpenAPI and GraphQL iterate deterministically,
where Go's map iteration can truncate a different subset at its cap — the finding set is
the same. The active confirmers and browser transport stay out until the runner exists,
because they need a client whose caps and redirect policy the caller owns. The ledger's
missing-package count drops from eight to seven.

### 3.121 Rust cutover, wave 7: the agent's model choice (2026-10-29)

`jsscan-pimodel` reads and writes the Pi agent's settings, models and auth files with the
same atomic temporary-and-rename discipline and the same split of secrets: the key lives in
`auth.json` at 0600 and never in the world-readable `models.json`. It carries Go's provider
table and notes — remote providers send verbatim credentials off the machine — and all six
Go tests, including the one that keeps a local provider's existing `models.json` entry,
because Pi's built-in ollama points at localhost and inside WSL that is WSL.

`ListModels` and the ollama discovery wait for the agent model route: they need an HTTP
client and a live endpoint, and nothing calls them yet. The ledger is down to six missing
packages.

### 3.122 Rust cutover, wave 8: render and the canary search (2026-10-29)

`jsscan-render` brings the browser pass across: discovery through `JSSCAN_BROWSER`, PATH and
the WSL-reachable Windows installs; headless Chrome with `--dump-dom`, a temporary profile,
an 8 MiB output cap and a per-URL deadline that returns the partial DOM (a page that never
answered is not a page with nothing in it). The canary search reports up to twenty hits with
a ±100-byte snippet and a structural context, never an execution claim.

The Go kill signals the process group with `syscall.Kill`; the workspace forbids `unsafe`, so
the group is signalled through `kill -KILL -<pid>` instead, and the timeout test proves a
hanging stub browser is preempted. All canary tests and the portable render tests are
transcribed.

### 3.123 Rust cutover, wave 9: vdp and the derived host scope (2026-10-29)

`jsscan-vdp` brings the disclosure-programme record model and the machine-readable host
scope across. Derivation is ordered — operator link, structured platform assets, mined
policy text — and monotonic by construction: every pattern it produces can only remove hosts
from a scan, while a missed out-of-scope entry can only add exclusions. The miner reads host
tokens from code spans and line heads under scope headings, flips polarity on label lines,
never on prose, and turns an out-of-scope environment category into the standard
non-production label set.

The tests pin the safety properties: the target is never excluded, out-of-scope beats
in-scope, environment labels are whole-token (`devops` is not `dev`), prose outside a scope
section is not scope, and an operator link that derives nothing falls back to nothing rather
than to another document. `htmlToText` uses the `html-escape` crate for entities where Go
uses its full table. The fetchers and `Lookup` land with the VDP route, where a client with
the crawl's caps exists. The ledger is down to four missing packages.

### 3.124 Rust cutover, wave 10: the harness policy draft (2026-10-29)

`jsscan-harnesspolicy` drafts the file the Pi gate loads: the same four standing
restrictions, the 25-line cap with its omission note, and the same scope derivation the
runner applies. The draft keeps the scanned domain out of `scope.out`, because an out entry
covering the target would make the gate refuse the very scan the policy describes, and it
names the provenance of every line it adds.

Twelve Go tests are transcribed, including the upstox probe-page case: a served bug-bounty
page yields exactly seven out-of-scope domains, which is the vdp miner and the draft
agreeing end to end. `validate` mirrors the extension's field checks and `write` keeps one
`.prev` generation without ever clobbering a file on a failed validation. The ledger is down
to three missing packages: auth, live, netvapt.

### 3.125 Rust cutover, wave 11: the session config and cookie state (2026-10-29)

`jsscan-auth` brings the operator's session credentials across: the config types with Go's
wire names, and a cookie jar that upserts on (name, domain, path), matches domains with the
leading dot stripped, honours path prefixes, and never sends a Secure cookie over plain
HTTP. It also carries `header_pairs`, `cookie_header`, CSRF resolution (jar first, regex
second, unquoted) and JSON-path token extraction.

Go keeps a `cookiejar.Jar` and a flat configured-cookie list side by side; the port keeps
one store with the same matching rules, which is exactly what the flat list was for. The
transport half — `ApplyToClient`, the 401 round-tripper, form login and the refresher —
waits for the runner, which owns the client's caps and redirect policy. The ledger is down
to two missing packages: live and netvapt.

### 3.126 Rust cutover, wave 12: the LAN scope and event protocol (2026-10-29)

`jsscan-netvapt` brings the LAN tool's bounds and its protocol: RFC1918 only, /22../32,
masked, with /31 and /32 allowed and counted truthfully; a coarse interface prefix narrows
to the /24 that contains the address. Decoding folds the helper's JSONL into one record per
device — merged by IP, ports and hosts sorted numerically, unknown events skipped, a
truncated final line treated as a cancelled run's tail, and a raw-socket refusal surfaced
as a typed permission error the route can explain.

Every pure Go test is transcribed. The process spawn, interface enumeration and reverse DNS
wait for the routes: `std` cannot enumerate interfaces without `unsafe`, and those are the
run lifecycle the routes own. The ledger is down to one missing package: live.

### 3.127 Rust cutover, wave 13: liveness and takeover decisions (2026-10-29)

`jsscan-live` brings the liveness vocabulary across — the eight statuses, the host and
result shapes, host normalisation that refuses a wildcard pattern, the wildcard-clone rules
and the typed failure classes with their exact reason strings — plus the takeover check.

The 32 provider signatures are generated from the Go literal by a script rather than
retyped, and the file says so. Claimability is derived from the non-claimable list, never
read from a fingerprint file; a reload is atomic, and a failed reload leaves the previous
set armed. `check_takeover` takes the target's state from the caller instead of resolving,
so the DNS opinion and its quorum stay where the client lives. The test run itself caught a
flake worth fixing: a reload test was replacing signatures under a check running beside it,
so the global set is now locked in the tests too.

With that, the port ledger reports zero missing packages. What remains is integration: the
runner lifecycle, the twenty-three mutating routes and two streams, and the cutover.

### 3.128 Rust cutover, wave 14: the progress hub (2026-10-29)

`jsscan-runner::hub` ports the platform hub: per-scan SSE and JSONL subscribers, drop guards
that unsubscribe, and a publisher that writes a non-terminal frame at most once a second
while always writing the terminal one. The pipeline emits an opening frame before the crawl
and a summary before the terminal; the queue publishes the terminal on failure, because only
it knows the run was a job.

Two differences are deliberate and recorded: Go evicts the oldest frame for a slow
subscriber, while the Rust channel is unbounded because losing the newest frame is the worse
failure for a dashboard; and exactly one layer publishes the terminal frame so a subscriber
is not closed twice. The server now shares its hub with the queue, so a scan started through
the API is the one a reader is watching. The SSE and JSONL routes need a streaming listener,
which is the next unit.

### 3.129 Rust cutover, wave 15: the streaming routes (2026-10-29)

The Rust listener writes streams: a chunked head, frames chunk-encoded as they are produced,
and the terminating chunk even when the body errored, so a client can tell a finished stream
from a truncated one. `/events` subscribes before reading the snapshot — the reverse order
loses the frame in between, and a lost terminal frame looks like a hung scan — replays the
persisted progress or a synthetic terminal frame, pings every ten seconds, and stops if the
scan row is deleted. `/stream` replays the start, names and alive hosts, then follows the
hub and stays open after the terminal frame, as Go does.

Three socket tests pin it: terminal SSE with its terminating chunk, 404 instead of an opened
stream for an unknown scan, and the JSONL replay. The route gate still excludes the two
streams because it compares complete bodies. Twenty-three mutating routes remain, then the
cutover.

### 3.130 Rust cutover, wave 16: scope and schedule mutations (2026-10-29)

The first mutating routes answer as Go does: `POST`/`DELETE` on `/exclude` and
`/exclude-urls`, plus `PATCH /schedule`. The paste parsers take numbered lists, bullets,
bare hosts and full URLs; a lone integer or dotless word is dropped rather than guessed at,
and URL patterns keep their path and lose their query. The writers replace the list in one
transaction — the endpoint is "set", and merging belongs to scope import.

A new instrument, `scripts/parity-mutations.sh`, sends the same requests to both servers on
identical fresh stores and compares bodies by value. It immediately found two shape drifts
no status-code check could see: empty `sources`/`tools` must serialise as `null`, and the
shell must decode stored options through the model — a row written as `{}` reads back as
Go's full default shape. Both are fixed; all five mutations are identical and the GET gate
stays 24/24.

### 3.131 Rust cutover, wave 17: delete and bulk delete (2026-10-29)

`DELETE /api/scans/{id}` runs the existing fourteen-table cascade, and a running scan is a
409 rather than a delete: the worker still owns rows the cascade would pull out from under
it. The queue tracks its running scans for that check, which cancel and resume will use too.
`POST /api/scans/delete` answers with deleted ids and a skipped map carrying each reason, so
one missing scan cannot fail the batch.

The mutation gate is up to seven requests and stays value-identical; the GET gate is
unchanged at 24/24 with 11 deferred.

### 3.132 Rust cutover, wave 18: the policy pen (2026-10-29)

`GET /api/policy/proposal` drafts from the stored authorisation record through the
harnesspolicy crate, with the estate scan count as context and the domain normalised through
vdp so the queried spelling matches the stored key. `POST /api/policy/approve` validates the
edited draft, refuses a domain that does not match, writes atomically with one `.prev`
generation, and answers the byte count and full sha256; a failed validation never clobbers
the file. The policy path defaults to Go's and is settable, so a test cannot write into the
repository.

The route gate is 25/25 with 10 deferred.

### 3.133 Rust cutover, waves 19–20: export, report and scope import (2026-10-29)

`GET /export` answers every format Go does: the full-scan JSON, eighteen text views, the
evidence bundle, and OpenAPI 3.0.3 plus Postman v2.1 built from verified routes and parameter
rows — off a new full-scan composite with empty row arrays omitted exactly where Go's
`omitempty` drops them. Value comparison on a real scan caught two drifts the key gate could
not: the export path must normalise hosts' TLS records like the tab routes, and the nuclei
row's field is `template`, not `template_name`.

`GET /report` renders the findings as markdown with numbered sections and a proof-of-concept
line per finding, replacing backticks so evidence cannot break its own fence. `POST /scope`
folds a published scope file onto the exclusions, merging rather than replacing so a one-line
import cannot erase what an operator typed.

Route gate 27/27 with 8 deferred; mutation gate eight requests, identical.

### 3.134 Rust cutover, waves 21–22: agent routes and the diff (2026-10-29)

The supervision surface answers: the state snapshot derives freshness and the armed countdown
on the server clock; a heartbeat is trimmed like Go trims it and an unparsable armed time
reads as disarmed; the model routes read and write the pimodel files; the event log validates
the kind, the 16 KiB data bound and the 4000-rune message cap. Two gaps are stated in the
response instead of faked: asking for a model list answers `models_error`, and `restarted` is
always false because no supervisor exists.

`GET /diff` compares summaries as Go does — which is why its URL, parameter and secret arrays
are `null`, not invented lists: the summary read never loads those tables. Hosts, tech hints
and nuclei rows are compared, with TLS reported as valid/invalid/unknown.

Route gate 30/30 with 5 deferred; mutation gate eleven requests, identical.

### 3.135 Rust cutover, wave 23: the liveness stage (2026-10-29)

The runner now probes names before crawling and writes the host rows. Alive means it resolves
and either scheme answers; a name that resolves but never answers is `no_http` with the
transport reason rather than `dead`; a name that does not resolve is `dead`. One random
subdomain probe builds the catch-all fingerprint first, and a matching response is a
`wildcard_clone` — without it every name behind a catch-all vhost looks live.

Probes are charged to the request cap, the crawl is seeded from the alive names with a
fallback to the given seeds, and the resolver is injectable so a test never depends on the
machine's DNS. TTL, CNAME chains, the port sweep, TLS validity and tech hints are omitted
rather than guessed: they need a DNS client that reports record data and a certificate
verifier.

### 3.169 P2: version leads, retest/resolution, diff and TLS/HTTP details (2026-11-01)

A local, deterministic version-intelligence table now turns exposed service
fingerprints into CVE leads: OpenSSH 8.5p1–9.7p1 (CVE-2024-6387), Apache 2.4.49/2.4.50
(CVE-2021-41773/42013), vsftpd 2.3.4 (CVE-2011-2523), Exim 4.87–4.91 (CVE-2019-10149)
and nginx 0.6.18–1.20.0 (CVE-2021-23017). Leads carry a CPE, severity and remediation,
are cached by fingerprint, and are marked `version lead` — they are hypotheses to
verify, never auto-confirmed.

Findings can be retested or manually resolved. A retest reruns the underlying safe
check; if it no longer reproduces, the finding is marked `resolved`, and reopening is
one click. The API accepts a status transition and the report prints the finding state.

The engagement page compares the two most recent completed runs: hosts added/removed and
open ports added/removed, with both runs' profiles shown so a probe-vs-advanced comparison
is explicit. TLS and HTTP check results now carry structured details (subject, issuer,
expiry; server, title), displayed with the verdict.

Verified on the lab engagement: the advanced run added `902` and `912` against the
discovery run; a temporary finding was retested from `open` to `resolved` through the
browser; TLS/HTTP parsers, CVE range matching and the check/finding store tests pass.
Scheduled re-runs remain the next P2 item.

### 3.168 P1: authorized safe checks, findings and report (2026-11-01)

Hypotheses now carry a target port/service, a safe-check action and a check status.
An engagement must have a non-empty authorization before any check runs; the target
must be an in-scope host in the linked evidence; only `safe` actions are accepted.
Intrusive actions are refused by the server, not merely hidden in the UI.

The first safe-check library is read-only: SMB signing/protocols/OS discovery, RDP
NTLM info, WinRM HTTP, Telnet/printer/database banner reads, anonymous FTP, Redis
PING/INFO, MongoDB info, Elasticsearch root, Memcached stats, TLS certificate, HTTP
headers/title, NFS exports, VNC info and SSH auth methods. Every execution is stored
in `engagement_checks` with command, output, parsed verdict and timestamps.

A confirmed check writes `engagement_findings` (severity, evidence, remediation),
sets the hypothesis to `confirmed`, and shows a finding badge; a negative result
dismisses the hypothesis; inconclusive output leaves it open. The engagement page
now has an authorization form and check-locked warning, a Run safe check action,
a findings section, a check audit and an Export report link. The Markdown report
contains scope/authorization, devices, findings with evidence, hypotheses and the
check audit.

Verified on the lab segment: SMB signing was correctly required on `.97` and `.1`
(negative, hypotheses dismissed); SMBv1 dialect parsing now dismisses when only
SMB2/3 respond; the API refuses checks without authorization and the report renders.
Unit tests cover confirmed SMB-signing and Redis outputs, negative signing, and the
SMBv1 dialect case; the store test covers check and finding round-trips.

### 3.167 Dashboard: the VAPT Assistant becomes a first-class tool (2026-11-01)

The module registry now calls the network tool **VAPT Assistant** and points its home at
`#/m/netvapt/engagements`. That page is the new overview: engagements, active count,
hypotheses, tokens used and cache hits; the four-step flow; unlinked finished runs with a
**Create engagement** action; and the engagement table. The discovery form is now
**Network discovery**, step one, with a back link; the run and engagement pages link back
to the assistant. The header nav, switcher, breadcrumb and page title follow the new name,
and the Go descriptor is kept in parity.

### 3.166 The VAPT assistant, P0: engagement, context compiler, hypotheses, budget (2026-11-01)

Engagements are now a first-class object. A discovery run creates one
(`POST /api/m/netvapt/engagements`); the run is linked, and every deep scan started
from it carries `engagement_id`, so the assistant sees discovery and advanced-recon
evidence together. The Network Recon page lists engagements; the run page links to
its engagement. The one-click **Advanced recon** creates the engagement first when
the discovery run has none.

The **context compiler** merges linked runs into one compact digest: host, names,
MAC/vendor/OS, open services and risk tags. In the lab run that is 154 tokens for the
discovery evidence and 223 once the advanced run is linked — compiled locally, with no
model call. The digest is what an LLM layer will receive; raw nmap/nuclei output never
is.

A deterministic rule set turns services into hypotheses: SMB signing/SMBv1/OS
disclosure, RDP, WinRM, Telnet, FTP, Redis/Mongo/Elasticsearch/Memcached, exposed
SQL databases, TLS, HTTP surfaces, printers, NFS, VNC, SSH and unmanaged devices.
Each hypothesis carries a claim, rationale, confidence, severity and a concrete check
command. Templates are cached by a service/rule fingerprint; re-analysing the lab host
created 0 new hypotheses and produced 3 cache hits.

The assistant ledger records `model=rules`, `0/0` tokens, cache hits and the compiled
context size. The engagement page shows the budget meter, device table, hypotheses
with Confirm/Dismiss/Reopen, the compiled context and the ledger. The default budget is
20,000 tokens and rules mode spends none of it.

Verified: engagement create → 3 hypotheses / 154 context tokens; advanced recon linked
→ 2 runs / 223 context tokens, services `135/msrpc`, `445/microsoft-ds`,
`902/iss-realsecure`, `912/apex-mesh`; re-analyse → 0 new, 3 cache hits; confirm →
persisted; browser panel and dashboard smoke pass.

### 3.165 One-click Advanced recon after scope (2026-10-31)

The deep-scan bar now has an **Advanced recon** action. It uses the checked hosts, or every
in-scope host when nothing is checked, and starts a run with the new `advanced` profile:
top-1000 TCP plus full `nmap -sV` version detection (no `--version-light`) on every open
port. The profile is external-only and forces service detection; the server's catalog
exposes it, so it is also selectable manually.

This is the automated identify → scope → information-gathering path: discover, uncheck
out-of-scope devices, press Advanced recon. The result carries ports, service/version
labels, hostnames, MAC/vendor and OS hints, plus the risk badges. The next passes
(web/database/CTF, TLS and credential validation) can build on the same in-scope set.

### 3.164 Recon-first VAPT: identify, exclude, then scan (2026-10-31)

The network module now follows the assessment order instead of jumping straight to a
scan. A discovery run's device table has an **In scope** checkbox per host; unchecking
one persists `net_hosts.excluded` through `POST /api/m/netvapt/runs/{id}/exclude`. An
excluded device stays in the row set as evidence, dimmed, but is skipped by the header
select-all, the new **Select in-scope** action, and the deep-scan selection. **Exclude
selected** applies the same flag to every checked host in one call. Scope is per run, so
the discovery run is the record of what the operator chose to assess.

The run header now reports `N in scope · M excluded · K high-signal service(s)`, and each
device's ports carry risk badges derived from the open set: SMB, RDP, WinRM, Telnet, FTP,
database ports, printers, admin UIs, NFS and VNC. That is the recon finding — services
that should not be reachable from the assessed segment — before any deep scan or exploit
work starts. The intended flow is: discover → mark exclusions → Select in-scope → choose
profile/engine → Scan selected (multiple hosts automatically use an external engine).

### 3.163 Scan options stop being dropped; nuclei gets a real opt-out (2026-10-31)

`POST /api/scans` used to rebuild the stored options from a two-field subset
(`domain`, `archived_bundles`), so `unlimited`, the nuclei config and the crawl
flags were silently discarded. The whole request body is now parsed as `Options`
and stored, and the URI page's toggles are merged into the stored row before the
crawl is queued. That makes "Unlimited nuclei + enum" real on both the start form
and the URI page, and fixes every other toggle the URI page already exposed.

Nuclei can now be opted out per scan (`skip_nuclei`, start-form checkbox and URI
page "Run nuclei" toggle). The runner reads the stored flag and skips only the
post-crawl vulnerability pass; the crawl, URLs, parameters and secrets are
unaffected. The Nuclei tab says it was skipped instead of looking empty.

The source/tool picker is gone: the start form caches `/api/tools` and sends every
available passive source and installed tool. A scan with a non-empty source/tool
list now enumerates even without `JSSCAN_ENUM`, so "use every tool" is the actual
behaviour rather than a UI-only claim.

Network Recon's runs list gained `Prev`/`Next` paging over the 200 fetched runs
(the old "Show N" control only truncated the list), and the Started column now
renders a local, human time with the raw ISO value in `title`.

### 3.162 Network VAPT: Naabu, service labels, and discovery → select → deep scan (2026-10-31)

The LAN module now treats discovery and targeted scanning as two steps. A finished run's
device table carries a checkbox per host and a deep-scan bar (engine + profile + "Scan
selected"); the selection becomes a comma-separated set of `/32` targets and starts a new run,
so a `/24` sweep no longer has to be repeated with every wide profile. Multiple selected hosts
and external-only profiles move the engine off the built-in helper automatically.

`nmap -sV` runs once after a scan over the open ports (bounded to 256 hosts / 512 ports,
cancellable, 150 s cap) and stores a service label per port; the UI folds it into the
"Ports / services" column (`135/open · msrpc`). The pass is opt-out per run
(`service_detection: false`) and silently no-ops when nmap is absent.

Naabu joins nmap and RustScan as an external engine (`-host … -silent -json`, top-1000, full,
rate), with a JSON-line parser; `~/go/bin` is searched so a `go install`ed binary is found.
The profile catalog stays server-owned; top-1000 and full still require an external engine.

Verified on 192.168.29.97: Naabu probe → 445, top-1000 → 135,445,902,912; built-in windows
profile → `135/open · msrpc`, `445/open · microsoft-ds`; nmap deep scan over two selected hosts
→ both rows; dashboard smoke and a browser check of the selection bar pass.

### 3.161 Rust cutover, wave 46 follow-up 3: routed runs fill MAC and vendor (2026-10-31)

A routed discovery probes through the gateway and cannot see ARP — the netvapt run worker
now enriches its outcome through WSL interop: the Windows host's ARP cache (populated by the
SYN sweep itself) fills the MAC (source `win-arp`), and the IEEE OUI table (`data/oui.txt`,
40,426 vendors) fills the vendor. Multicast group memberships filtered. Verified on the
operator's LAN: 18 of 19 MACs, 17 of 19 vendors. Interop-gated — a plain Linux deployment
stays honestly empty.

### 3.160 Rust cutover, wave 46 follow-up: the LAN module made whole (2026-10-31)

Live use of the Network Recon page surfaced and fixed: the helper resolver hiding the
deployed `bin/netprobe` (path-carrying candidates were PATH-joined instead of checked
directly); delete-while-running leaving the per-network in-flight slot claimed (the probe
now takes a cancellation switch — watchdog kills the helper, the run is stamped
`cancelled · stopped by operator`, and DELETE waits for the unwind before removing rows);
batch deletion in the runs list (checkboxes, select-all, Delete selected with per-run
failures named); `os_hint` derived from each SYN reply's TTL — routed runs now classify
every device (17/17 on the operator's LAN: Linux/Unix at TTL 63, Windows at 127); a
routed-mode note in the run view explaining why MAC/vendor/names stay empty; and the
navigation wiring — "Scan again" on the run detail, "← Network Recon" back link, the header
switcher tracking the open module, and the header's Network Recon link hiding on the Tools
landing where the tool cards are the navigation.

### 3.159 Rust cutover, wave 46 retested; improvements (2026-10-31)

The full battery re-ran after the wave: 844 workspace tests, clippy and fmt clean, the
mutation gate identical, the route gate 33/34 with 0 differing, the stress API suite 115/115,
the dashboard smoke green, and the CDP clicker 214/214 — on both servers. Three things came
out of it:

- **The export "slowness" was the debug build.** Release Rust serves the largest scan's
  113 MB export in 3.3 s; Go takes 7.4 s — the port is more than twice as fast where it was
  reported twice as slow.
- **`jsscan-policy`'s test gap is closed** (`go_suite.rs`): the Go tier-0/tier-A suite
  transcribed, passing unchanged.
- **The clicker instrument was repaired three ways** and now runs green on both servers:
  its flows target the current routes (`#/scan`, not the Tools landing at `#/`), wait for
  controls instead of sleeping fixed intervals, and skip the destructive lifecycle controls
  (Crawl start, Scan again, Clear crawl, Proxy replay, Render DOM, Verify secrets) whose
  walk-clicks queued real runs that rewrote the seeded fixture — the root cause of the
  URI-search flow finding an empty in-scope list on both servers.

### 3.158 Rust cutover, wave 46: every button on the dashboard (2026-10-31)

The stress API suite runs 115/115 against the Rust server: header names are canonical on
the wire, HEAD is answered like Go's mux, a finished scan refuses a resume with 409, the
server honours `--policy`/`--addr`, `POST /api/scans/{id}/replay` sends the scan's verified
routes and replayable parameter rows through a loopback proxy (absolute-URI for http,
CONNECT for https, 200-request cap, skips explained), and `GET /api/vdp/{domain}` runs the
full authorisation lookup — security.txt, the five platform scope dumps, policy documents
with markdown twins, the bounded own-site probe — storing the record and answering on the
first click of a domain nobody scanned before. The dashboard smoke renders every view; the
browser clicker sits at parity with the Go oracle in this environment.

### 3.157 Rust cutover, wave 45: the live probe pipeline (2026-10-30)

The Rust scan now runs the full liveness stage Go runs: DoH resolution (A/AAAA, CNAME chains,
MX/TXT/NS records) with the system resolver as the outage fallback; one guarded socket per
probe — no redirect followed, HTTP/1.1 only, the body capped at the wildcard's 4 KiB window;
TLS validity from the presented chain against the webpki roots; the full TLS analyzer
(version, cipher, ALPN, certificates, JA4S from the recorded server flight) on alive hosts
and open TLS ports; the alternative-port sweep; takeover detection with the DoH quorum; and
the ECH pass. Hosts classified `dangling`, `dns_only`, `alive_restricted` and
`wildcard_clone` reach the store, the passive header/cookie/WAF observations from probe
responses persist as findings, and stage warnings merge into `scans.warnings_json`.

Armed by the same process-level switch as the nuclei pass; the runner's tests inject fake
transports and run the same `check` orchestration with the optional halves absent. Known
divergences are recorded in the module docs: DoH-first resolution (no `/etc/hosts` on the
primary path), the quorum folded into the DoH resolver, no TLS 1.0/1.1 handshakes, and a
`client_config_sha256` that identifies the Rust client. The first live scan from the Rust
server is the value gate for the probe path.

### 3.156 Rust cutover, wave 44: the archived-bundle pass (2026-10-29)

An opted-in scan now asks the public archive for the bundles the site used to serve, fetches a
bounded number of captures, and analyses them like any other code: URL row, secrets,
parameters, routes, body-shape findings. The option travels with the scan and survives a
resume. Rows are sourced `wayback-archive` so a capture is never mistaken for a live page.


### 3.155 Rust cutover, wave 43: inline scripts on a page (2026-10-29)

Inline script blocks are now read for routes, parameters and module bindings, attributed to the
page that served them, capped at fifty blocks. Secrets were already covered by the body scan;
this is the code-shaped half.


### 3.154 Rust cutover, wave 42: WebAssembly string tables (2026-10-29)

WASM modules are scanned through their printable string runs: endpoint paths become unverified
route candidates, and provider-prefixed credentials are found by the typed detectors alone —
the entropy family over binary strings is pure noise. Budgets are per module, 2,000 strings
and 200 routes.


### 3.153 Rust cutover, wave 41: path parameters from route templates (2026-10-29)

Route templates now yield `path` parameters with their containing template as the endpoint and
the verb a router-style declaration gives them; an undeclared template stays verb-less rather
than guessed. The reference boundary rule is preserved: a `:id` at the end of a literal is not
a path parameter.


### 3.152 Rust cutover, wave 40: GraphQL operations as parameters (2026-10-29)

GraphQL operations found in a bundle are stored as parameters with their declared variables,
the endpoint the same file names, POST as the transport and JSON as the content type. An
operation without an endpoint stays unbound rather than being attached to a guess. The active
introspection probe remains unported.


### 3.151 Rust cutover, wave 39: the chunks a bundle loads lazily (2026-10-29)

Webpack manifests, chunk maps and Vite dynamic imports are read from every bundle, and the
chunk files are fetched and analysed after the crawl — URL row, secrets, signals, routes and
parameters. A chunk id with no resolvable path is counted, never guessed into a URL. One
level only, bounded at 200 chunks per scan.


### 3.150 Rust cutover, wave 38: the original code a source map carries (2026-10-29)

A source map's embedded original sources are now read for secrets, routes, parameters and
module bindings, and each finding cites the original file rather than the map. The map's
symbol names are persisted, so the source-names tab is populated by a Rust scan. Reachable
originals are fetched once after the crawl under the same host and robots checks.


### 3.149 Rust cutover, wave 37: module bindings (2026-10-29)

A Rust scan resolves one-hop export→import bindings from the modules it fetched, for both ESM
and CommonJS shapes, and stores them with the module's host and the referring URL. Only
same-host imports bind; an extension the import does not state is tried as `.js/.ts/.tsx/.jsx/
.mjs/.cjs` and `/index.*`. Extraction from source-map original sources remains unported.


### 3.148 Rust cutover, wave 36: the config-path probe (2026-10-29)

The scan asks each host for the config and secret files nothing links to, with the base list
plus a stack-specific set when the root page names the stack. Bounded per host and per scan.
Only a 200 is recorded: a 404 on `/.env` is not a finding, and recording misses would bury the
pages that matter. A served body is analysed exactly like a fetched page.


### 3.147 Rust cutover, wave 35: passive signals in the crawl (2026-10-29)

The crawl now analyses every response it holds — headers, cookies, WAF fingerprints, leaked
text, OpenAPI bodies and JWTs — and stores the findings, so a Rust scan's findings table is
populated by the scan itself rather than only by auth-diff and the canary. Header findings are
per host, with a shared seen map across the crawl, and nothing here issues a request.


### 3.146 Rust cutover, wave 34: parameter binding (2026-10-29)

A Rust scan now stores the parameters its bundles send, bound to the call that names them:
query keys from the URL and from an axios `params` object, body keys from the request body
told apart from the options object, the verb from the callee or the options, and the
Content-Type when the call states one. The unbound pass is gated on a file with no bound
query, so minified one-letter variables do not dominate the list. Go's two binding tests were
transcribed and pass unchanged.


### 3.145 Rust cutover, wave 33: routes from the application's own code (2026-10-29)

The scan stores route candidates from every JavaScript body it fetches, including Next.js
manifests and hydration payloads. Each row is `unverified`: a bundle declares a route and the
server confirms it. The Next.js reader is gated on its manifest markers so an ordinary bundle
contributes nothing, and hydration blobs are bounded at three per page and 128 KiB each.

Parameter binding and chunk enqueueing remain unported.


### 3.144 Rust cutover, wave 32: the remaining passive sources (2026-10-29)

Enumeration now runs six passive sources: crt.sh and Cert Spotter join the four that existed,
and GitHub code search is available to scans that carry a token. crt.sh is the only source
that works against a wildcarded domain, and Cert Spotter is a genuine second CT reader rather
than a duplicate — crt.sh failed repeatedly during the Go measurements. GitHub search makes
no request at all without a token, and only hostnames under the scan domain leave it.


### 3.143 Rust cutover, wave 31: evidence collection (2026-10-29)

`POST /api/scans/{id}/evidence/collect` answers from the Rust server. OpenAPI runs against the
scan's responding in-scope hosts; the passive sources run against the domain. The target's
bearer token is never sent to a public source, and the archive pass only runs when asked for
or when the scan opted in. Wayback queries keep the archive's own backoff, because the CDX
API rate-limits wildcard queries. The attempt is recorded even when it found nothing.


### 3.142 Rust cutover, wave 30: starting a LAN run (2026-10-29)

`POST /api/m/netvapt/runs` answers from the Rust server: it validates the request before a
spawn, claims one in-flight slot per network, stores a queued row, and runs the helper under a
budget derived from the passive window, the host count, the port count and the rate. A probe
that outlives its budget is killed and recorded as cancelled rather than empty.

Reverse DNS is stated as a gap: the helper reports no hostnames and std has no resolver API,
so the inventory keeps the field empty rather than inventing names.


### 3.141 Rust cutover, wave 29: the LAN module's read surface (2026-10-29)

`/api/m/netvapt/interfaces`, `/runs`, `/runs/{id}` and `DELETE /runs/{id}` answer from the
Rust server. Interfaces come from the raw-socket helper, because the server cannot call
`getifaddrs` without libc and the port forbids `unsafe`; the scoping rules stay where they
already lived. Only private IPv4 becomes a target, a prefix wider than /22 is offered as its
/24, and the stored nanosecond timestamps are reported as whole seconds.

The route gate compares the full bodies on the estate: 32/34 identical, 1 deferred,
0 differing.


### 3.140 Rust cutover, wave 28: the tools report (2026-10-29)

`/api/tools` answers from the Rust server. Availability is measured, not assumed: the lookup
uses the binary rather than the label (`subfinder-json` is subfinder in JSON mode), a binary
installed but not on PATH is named as `found_elsewhere` instead of reported missing, and a
platform with no known install command says so. Reliability is read from the scans: a source
that returned nothing still ran, and one that errored counts as run and failed.

The route gate compares the full body on the same machine and estate: 30/31 identical,
4 deferred, 0 differing.


### 3.136 Rust cutover, wave 24: stop, resume, rescan and crawl start (2026-10-29)

The lifecycle answers. A stop flips the token the worker owns and the pipeline ends as
stopped with its partial data; a row that claims to be running with no token behind it is
force-stopped rather than reported as stopping. Resume, rescan and the crawl-only start queue
a fresh run from the stored scan, seeded from its alive hosts.

The pipeline now takes its cancellation token, and the queue keeps one per running scan; the
stop is checked at a stage boundary so the partial data is persisted first. The mutation gate
is twelve requests, identical, including the 409 text for a scan that is not running.


### 3.142 Token accounting for VAPT engagements (2026-11-01)

Every assistant call writes a ledger row with its purpose, model, input/output tokens, compiled
context and cache hits. Engagement reads aggregate that ledger instead of trusting the old
counters, and the budget reports input, output, compiled context, calls and remaining tokens.
The engagements overview, the per-engagement table, the ledger table and the exported report
all show the same numbers; the ledger adds purpose and context columns so the expensive call is
identifiable.

Rows written before the context column existed still carried the number in their note, so the
one-time `backfill_assistant_context` migration recovers it rather than reporting zero.

This build is rules-only: model input/output is zero by design, while compiled context is real
and estimated from the digest size (four characters per token; 770 tokens over four calls in
the lab engagement). The UI labels it "est." so it is not mistaken for billed model input.
When an LLM is wired, its exact usage lands in the same rows and views — no new accounting
path is needed to see where spend grows.


### 3.143 VAPT coverage is derived from nmap, not a port table (2026-11-01)

The assistant no longer depends on adding a rule every time a port appears. `vapt_catalog`
reads `nmap-services` for the canonical TCP service name and `scripts/script.db` for scripts
in nmap's `safe` category (both paths are env-overridable: `JSSCAN_NMAP_SERVICES`,
`JSSCAN_NMAP_SCRIPT_DB`). The version probe's label is merged with the catalog name, so the
same service is recognised on a non-standard port.

Every open service now gets at least one hypothesis. A service with no specific rule gets
`service-exposed`, whose check is `nmap -sV --script "safe and not broadcast and not external"`
with a 20 s per-script timeout; the rationale lists the matching safe scripts. The check's
evidence starts at the port report (pre-scan broadcast chatter is discarded) and a discovery
result is `inconclusive`, not a fabricated finding.

The high-value rules (SMB, RDP, WinRM, SSH, FTP, databases, etc.) now match **service names**
rather than port numbers, and their checks use the hypothesis's actual port. `902`/`912` are
named from nmap's database (`iss-realsecure`, `apex-mesh`) instead of the earlier wrong VMware
guess.

Measured on engagement `eng-d0658aaf`: 7 → 36 hypotheses, with 0 uncovered open ports across
14, 1 and 13 open services on the three hosts. Next gap: nmap XML parsing so product, version,
CPE and `extrainfo` are structured per service rather than living only in check evidence.


### 3.144 Run all safe checks from the engagement (2026-11-01)

The engagement now has **Run all safe checks**. It selects every hypothesis with a registered
`safe` check (currently 35 of 36 on the lab engagement; the unmanaged-device lead has none),
confirms the count, runs them sequentially with live `n/35` progress, and offers **Stop after
current**. The completion notice separates successes from failures, and the page refreshes
with scroll position preserved so findings and check results are visible.

Browser verification intercepted the run endpoints: 35 requests, zero page errors, and the
button returned to its idle label. Dashboard smoke passed. Generic service-discovery checks
can take about a minute each, which the confirmation warns about.


### 3.145 Structured nmap XML service metadata (2026-11-01)

The version pass now runs `nmap -sV -oX -` and reads the XML `<service>` element instead of
the greppable label. `product`, `version`, `extrainfo`, `cpe`, `tunnel` and `method` travel
through `jsscan-netvapt::Port`, `net_ports` (six new columns) and the run/engagement JSON.
The UI shows product/version beside the service and keeps CPE/extrainfo/method in the title;
the generic hypothesis rationale includes the same detail and the safe-script list.

This exposed and fixed a real gap: the old “version pass” never included `-sV`, so nmap only
returned table names (`method="table"`) and no product or CPE. A targeted `.97` advanced run
now reports `135/msrpc · Microsoft Windows RPC · cpe:/o:microsoft:windows` and
`902/912 · vmware-auth · VMware Authentication Daemon 1.10/1.0 · tunnel ssl`; the catalog's
less precise `iss-realsecure`/`apex-mesh` labels are superseded by the probe.

Measured: 38 hypotheses, still 0 uncovered open ports (14/1/13). Existing rows written before
the XML pass stay blank for the new fields; new scans populate them. Next: retire stale
generic hypotheses when a newer run refines a service name (the old catalog names currently
remain beside the new `vmware-auth` entries).


### 3.146 Device/port grouping and lab-mode engagement UX (2026-11-01)

Hypotheses are grouped by `host:port` in the engagement view: each group shows the device and
port, the service name(s), the hypothesis count and how many checks have completed. The four
hosts' 38 hypotheses render as 29 groups instead of an undifferentiated card wall; the group
is collapsible and every card still carries its own evidence and actions.

The authorization form is gone in lab mode. The UI stamps `Lab mode — authorized test network`
on new engagements and on any empty existing engagement; the server-side authorization guard
remains for API callers, and the stamp is visible in the engagement header/report.

“Refresh analysis” is now **Recompile hypotheses**, with a tooltip and inline explanation:
it rebuilds the rule evidence from linked runs, does not scan the network and does not execute
checks. The client-side batch button remains until the server-side automatic check queue
lands. Deferred to the next loop: file-driven approach catalog, automatic checks, multi-tool
fallback, firewall-aware probing and mobile-device fingerprinting.


### 3.147 Runtime approach catalog (2026-11-01)

The 18 high-value rule definitions moved out of Rust into `data/vapt/approaches.json`
(overridable with `JSSCAN_VAPT_APPROACHES`). `vapt_approaches` loads the file on every
analysis; malformed or incomplete entries are dropped instead of guessed, and a missing or
invalid file leaves the generic `service-exposed` fallback active. The rules no longer live in
a compiled `RULES` table.

The catalog matches on nmap service names and drives the existing safe-check IDs, so
behavior is unchanged while edits are now data-only. Verification without a new scan:
recompiling the lab engagement returns the same 38 hypotheses — 9 specific and 28 generic —
with the SMB catalog entry still producing its check. Catalog tests cover the shipped file and
malformed-entry rejection. Next: richer match conditions (product/version/CPE/state/prior
result) and ordered tool/fallback chains, then the server-side automatic check queue.


### 3.148 Catalog matching on port/state/product/version/CPE (2026-11-01)

Approaches can now match any combination of service name, port, state, product, version and
CPE, all supplied by the structured nmap XML fields. An entry is valid only when at least one
match field is present; malformed or match-less entries are skipped. Services/products/
versions/CPE are normalised to lowercase and matched as substrings.

A data-only VMware entry demonstrates the richer shape:
`services: ["vmware-auth"]` + `products: ["vmware authentication daemon"]`, with the
`vmware-version` safe check. Recompiling the lab engagement (no scan) grew it from 38 to
**40 hypotheses**: the two new high-severity VMware hypotheses on `.97:902` and `.97:912`,
with 0 uncovered open ports. Catalog tests and clippy pass. Next: ordered tool/fallback
chains in the same file, then the server-side automatic check queue.


### 3.149 Server-side safe-check queue foundation (2026-11-01)

Added `vapt_queue`, a per-engagement in-memory worker that runs pending registered safe
checks sequentially off the request thread. It skips already-done/running hypotheses, records
done/failed/remaining/current, and supports a cooperative stop after the in-flight check.

Routes:
- `POST /api/m/netvapt/engagements/{id}/checks/queue` — start (202), 409 if already running,
  400 when nothing is pending.
- `GET` on the same path — progress/status.
- `POST .../checks/queue/stop` — stop after current.

The idle `GET` was verified against the live engagement; queue unit tests cover idle status
and the no-store error. No scan was started. The browser still uses its batch button until
the next tick wires automatic start/polling and removes that button.


### 3.150 Automatic queue in the engagement view (2026-11-01)

The engagement page now starts the server queue itself for unchecked (`check_status=none`)
safe hypotheses, polls progress every two seconds, shows `done/total · current`, exposes
**Stop after current**, and refreshes once when the queue finishes so check results and
findings appear. The old client-side “Run all safe checks” button is gone.

The server selector changed to only `none` checks so a failed check is not auto-retried in a
loop; individual hypothesis buttons remain for deliberate retries. Browser verification with
mocked queue responses: one automatic POST, zero batch buttons, stop visible, progress text
`Safe checks 1/3 · 192.168.29.1:445`, no page errors. Dashboard smoke passes. No network scan
was started. Coverage remains 40 hypotheses and 0 uncovered open ports.


### 3.151 Mobile-device fingerprint without a new probe (2026-11-01)

The engagement host evidence now carries `device_type`. It is derived from data already
collected: hostnames/vendor/OS hints containing phone/tablet words, and the iPhone
lockdownd port 62078. A plain Apple MacBook is not labelled mobile. The engagement device
table adds a `mobile` badge when matched.

The lab inventory remains correctly `unknown` for DAITO and the silent host; the unit test
covers an iPhone hostname, lockdownd and the MacBook negative case. No scan was started;
coverage remains 40 hypotheses and 0 uncovered open ports.


### 3.152 Filtered/firewall posture from existing evidence (2026-11-01)

Engagement hosts now expose `firewall` (`filtered` when nothing answered, `partially-filtered`
when some services answered) and `filtered_ports`. The computation uses the port states
already merged from linked runs; it does not perform an active firewall probe or start a scan.
The device table shows the badge with the filtered count in its tooltip.

The lab has zero filtered ports, so all three hosts remain blank; the unit test covers a
mixed open/filtered host, an all-filtered host and an empty host. This is the signal the next
adaptive step will use to choose a compatible probe/tool instead of repeating the same nmap
command on a filtered target.


### 3.153 Adaptive generic probe on filtered segments (2026-11-01)

When the host has filtered ports, generic service hypotheses now use `service-connect`:
a direct, read-only TCP banner probe from the Rust helper (`tcp connect {ip}:{port}`) instead
of the nmap safe-script pass. The rationale says so explicitly. Hosts without filtered ports
keep `service-exposed` and the nmap path; specific approach checks are unchanged.

The lab has no filtered hosts, so recompiling it stays at 40 hypotheses and 28
`service-exposed` generics — the adaptive branch is covered by the firewall-state unit test
and the service-connect action/interpretation compile path. No scan was started.


### 3.154 Ordered tool/fallback chains in the catalog (2026-11-01)

Approaches may now define `tools`, an ordered list of read-only adapters. `run_action` loads
the catalog entry and tries each tool until one produces output; a failed or empty primary
falls through to the next. Supported adapters: `nmap-script`, `nmap-service`, `tcp-banner`,
`http-get` and `showmount`.

Initial chains: VMware (nmap version probe → TCP banner), HTTP (nmap title/headers → curl),
TLS (nmap cert scripts → TCP banner), SSH (nmap version → TCP banner). The remaining
approaches keep their existing built-in dispatch until migrated.

Catalog tests verify the VMware chain parses; clippy and dashboard smoke pass. No scan was
started; the lab remains at 40 hypotheses with two VMware checks and full open-port coverage.


### 3.155 SMB/Redis/Memcached fallback chains (2026-11-01)

Added a read-only `tcp-probe` tool adapter with an optional payload, and migrated SMB, Redis
and Memcached approaches to catalog tool chains. SMB tries its NSE script then a TCP banner;
Redis tries `redis-info` then `PING/INFO`; Memcached tries `memcached-info` then `stats`.
These are fallbacks for blocked/nmap-unavailable paths, not concurrent probes.

Catalog tests still pass; clippy/smoke pass; no scan was started. Coverage remains 40
hypotheses with 0 uncovered open ports. Next: add direct `smbclient`/`openssl` adapters and
migrate the remaining approaches to data-only tool lists.


### 3.156 Direct openssl and smbclient adapters (2026-11-01)

Added `openssl` (`s_client -brief`) and `smbclient -L -N` to the tool adapters. TLS now tries
nmap cert scripts, then OpenSSL, then a TCP banner; SMB discovery tries nmap, then an
anonymous share list, then a TCP banner. Child processes get a null stdin so `s_client` cannot
wait for interactive input.

No scan was started; the lab remains at 40 hypotheses and full coverage. Clippy/tests and
dashboard smoke pass. Next: migrate the remaining system checks (NFS/FTP/RDP/etc.) to catalog
tool lists and retire the built-in dispatch.


### 3.157 Remaining system approaches moved to catalog tools (2026-11-01)

Nine more approaches now carry data-only tool lists: RDP (nmap NTLM info → TCP banner), FTP
(nmap ftp-anon → banner), Telnet (banner), MongoDB (nmap mongodb-info → banner), Elastic
(HTTP GET), databases (nmap version → banner), printers (banner), VNC (nmap vnc-info → banner)
and NFS (showmount).

The catalog was reloaded by recompiling the engagement — 40 hypotheses, 11 specific and 28
generic, 0 uncovered open ports. No Rust code or network scan was needed for this migration.
Remaining built-in adapters: WinRM's scheme choice and a few older paths.


### 3.158 Catalog is authoritative for service checks (2026-11-01)

WinRM now uses `http-get` with an `auto` scheme (https on 5986/9443/10443, http otherwise), so
every approach has at least one catalog tool chain. The built-in `run_action` service branches
were removed; only the generic `service-exposed`/`service-connect` paths remain in Rust. If the
catalog is missing or malformed, a specific check reports that no catalog tools are registered
instead of silently falling back to an old command.

Catalog tests now enforce that every shipped approach has tools. Clippy/tests pass; the
recompiled engagement remains 40 hypotheses (11 specific, 28 generic) with 0 uncovered open
ports. No scan was started.


### 3.159 Superseded generic hypotheses hidden from the view (2026-11-01)

The engagement response now filters generic hypotheses that a specific approach covers on the
same host:port, or whose service name no longer matches current evidence. Checked rows and
their audit records are preserved, not deleted; the visible count is returned in the header.

The lab view went from 40 to **35 hypotheses**: `.97:902/912` show only the VMware approach,
`.1:139` shows only the three SMB approaches, and coverage remains 0 uncovered open ports.
No scan was started. Next: apply the same current-state filter to the exported report and run
list counts.


### 3.160 Current-state counts in list and report (2026-11-01)

The engagement list count, detail header and exported report now agree at **35 hypotheses**
(was 40). The store's count subquery excludes a generic hypothesis when a specific approach
covers the same host:port; the report reuses the same visibility filter as the API. Checked
rows and the audit remain intact.

No scan was started; coverage remains 0 uncovered open ports. Clippy and dashboard smoke
pass.


### 3.161 Report device/service inventory (2026-11-01)

The exported report now has a per-device section: name, device type, OS/vendor, firewall
posture, and a table of every open service with product, version and CPE. Markdown table cells
escape pipes/newlines. This makes the assessment read as a device inventory first and a
hypothesis list second.

Verified on the lab engagement: `.97` shows `vmware-auth` / VMware Authentication Daemon and
the 135 CPE; the stale `.1` ports still show the names that run actually recorded. No scan was
started; the report hypothesis count remains 35 and coverage is complete.


### 3.162 Per-service hypothesis counts in the report (2026-11-01)

The device inventory now shows a hypothesis count per device and per open port alongside
product/version/CPE. On the lab, `.1` reads 18 hypotheses with counts like `139:3`, `445:3`
and the remaining single-service paths; the totals reconcile with the 35 visible hypotheses.

`.1` service names are left as the recorded evidence (`iss-realsecure`, `apex-mesh`) rather
than relabelled by guesswork; changing those requires a probe. No scan was started; clippy and
dashboard smoke pass.


### 3.163 Report opens with a per-device assessment (2026-11-01)

The report now has an Assessment table before findings/inventory: device, type, firewall,
open services, high+/medium/low hypothesis counts, finding count and risk labels. On the lab:
`.1` 14 open / 4 high+ / 2 medium / 1 finding / SMB; `.25` 1 open / unmanaged; `.97` 13 open /
4 high+ / SMB.

No scan was started; counts reconcile with the 35 visible hypotheses, clippy is clean and
dashboard smoke passes.


### 3.164 Assessment table on the engagement page (2026-11-01)

The engagement page now mirrors the report assessment above the grouped hypotheses: device,
type, firewall, open services, high+/medium/low counts, finding count and risk labels. The
table is derived from the already-loaded API arrays, so it does not add a request or a scan.

Browser verification (queue mocked so no checks ran) rendered three rows:
`.1 14 open / 4 high+ / 2 medium / 1 finding`, `.25 1 open / unmanaged`, `.97 13 open /
4 high+`. Dashboard smoke passes; no scan was started.


### 3.165 Machine-readable JSON assessment summary (2026-11-01)

Added `GET /api/m/netvapt/engagements/{id}/summary` and an **Export JSON summary** link. The
payload contains engagement identity, visible/current totals and a per-device assessment
(device type, firewall/filtered count, open services, high/medium/low hypotheses, findings,
risks). Totals include open/covered/uncovered service counts.

Verified: 3 devices, 28 open services, **28 covered / 0 uncovered**, 35 visible hypotheses,
1 finding, 39 checks. No scan was started; clippy and dashboard smoke pass.


### 3.166 CSV service export (2026-11-01)

Added `/summary.csv` and an **Export CSV** link. One row per open service with device identity,
type/firewall, names/vendor/OS, port/service/product/version/CPE/tunnel/method, and
per-service hypothesis/finding counts. Cells are quoted, pipes/newlines are neutralised, and
formula-leading values are prefixed with `'` to avoid spreadsheet injection.

Verified content type/disposition and rows on the lab (`139: 3 hypotheses / 1 finding`,
`445: 3 hypotheses`, etc.). No scan started; clippy and dashboard smoke pass.


### 3.167 Probe provenance for service names (2026-11-01)

Service rows now expose the nmap probe method. The report adds a **Method** column and labels
empty methods as `catalog`; the device table shows a `catalog N` badge when any service name
came from nmap's port table or an older run rather than a probe. This makes `.1`'s
`iss-realsecure`/`apex-mesh` names visibly unverified without inventing replacements.

Verified: `.1` shows `catalog 14`; `.97` shows probed VMware entries and only the table-sourced
SMB name flagged. No scan started; clippy and dashboard smoke pass.


### 3.168 Selected-device check queue (2026-11-01)

The assessment table now has a **Run** checkbox per device and a Select all toggle. The queue
starts only for ticked hosts: the POST body carries `{"hosts":[...]}`, and the server filters
pending safe checks to those devices. Selection is debounced 700 ms so ticking several devices
starts one queue, not several. No selection means no automatic checks.

The server keeps the old all-device behavior for an empty body. Browser verification with a
mocked queue/engagement: selecting `.1` posted `{"hosts":["192.168.29.1"]}` and rendered
`Safe checks 0/1 · 192.168.29.1:135`, with no page errors. No real checks or scans were
started; clippy passes.


### 3.169 Scoped recompile honors device selection (2026-11-01)

**Recompile hypotheses** now reads the assessment checkboxes and posts `{"hosts":[...]}`.
`analyze_engagement` filters evidence to those hosts and only prunes/updates within the
selection; an empty selection still recompiles everything. Verified with `.97`: created 0,
visible total 35, VMware hypotheses retained and no `.1` rows touched. No scan was started;
clippy and dashboard smoke pass.


### 3.170 Selection count and running-state lockout (2026-11-01)

The assessment header shows `N of M selected`; Select all toggles to Clear selection. While the
queue runs, per-device checkboxes, Recompile, Select all and individual Run buttons are
disabled; Stop remains available. Verified with a mocked queue: selecting two devices rendered
`2 of 3 selected`, posted `{"hosts":["192.168.29.1","192.168.29.25"]}`, and both Recompile and
Select all became disabled. No real checks or scans started.


### 3.171 Per-device queue progress (2026-11-01)

The queue tracks each selected device's `total/done/failed/state` (`queued`, `checking`,
`done`, `failed`, `stopped`) and returns it in the status payload. The assessment rows render
a badge such as `checking 1/3` or `queued 0/2`; devices outside the queue stay blank.

Verified with a mocked status: `.1` rendered `checking 1/3`, `.25` rendered `queued 0/2`, and
the third device stayed empty. Dashboard smoke passes; no real checks or scans started.


### 3.172 Retry failed checks (2026-11-01)

A **Retry failed** button appears beside Select all and enables only when a selected device has
an `error` hypothesis. It posts `{"hosts":[...],"retry_failed":true}`; the queue then includes
only error checks, never completed ones, and marks those hypotheses running again.

Verified with a mocked engagement: button disabled before selection, enabled after ticking
`.1`, posted `retry_failed: true`, and rendered progress. No real checks or scans started;
clippy and dashboard smoke pass.


### 3.173 Recover checks interrupted by a restart (2026-11-01)

The queue lives in server memory, so a crash or restart could leave hypotheses at `running`
forever. On startup the server now calls `recover_interrupted_checks()`, which marks those rows
`error` with `{"error":"interrupted by server restart"}` so **Retry failed** can pick them up.

Verified on a scratch copy of the store: one forced `running` row became `error` with that
message after startup. On the production store the first startup with this build recovered two
stale `running` rows; both are now error hypotheses available to Retry failed. No scan started;
clippy passes.


### 3.174 Catalog load failures are no longer silent (2026-11-01)

`vapt_approaches::load()` now logs once when the runtime catalog is missing or invalid, naming
the path and error, instead of silently falling back to generic `service-exposed` checks. A
valid catalog logs nothing.

The production catalog loaded cleanly after restart. Clippy, tests and dashboard smoke pass; no
scan started.


### 3.175 Partial catalog corruption is reported (2026-11-01)

A catalog that parses but drops malformed entries now logs once with the path and skipped
count. Clean catalogs stay silent. A new test pins `(kept=1, total=2)` for the existing
malformed-entry fixture. Production loaded 18 valid approaches with no skipped entries; clippy,
tests and dashboard smoke pass. No scan started.


### 3.176 Catalog tool-kind typos are caught at load (2026-11-01)

`load()` now checks every tool against the eight implemented kinds (`nmap-script`,
`nmap-service`, `tcp-banner`, `tcp-probe`, `http-get`, `openssl`, `smbclient`, `showmount`) and
logs once for the first unsupported kind. Tests pin the shipped catalog as fully supported and
detect a `nmap-scritp` typo. Production loaded no unsupported kinds; clippy and tests pass. No
scan started.


### 3.177 Interrupted scans recover; crawling scans can stop (2026-11-01)

A scan's worker lives in memory, so a server restart left `upstox.com` (`scan-1793…`) showing
`crawling` at 95% with no process behind it. `recover_interrupted_scans()` now runs at startup:
active statuses (`queued`, `enumerating`, `probing`, `crawling`) become `error` with
`interrupted by server restart; use Resume to continue`, while hosts and URLs are kept.

The scan page now treats an interrupted error as resumable, and `crawling` is included in the
running statuses so the Stop button is present. The stall banner no longer links to the
nonexistent `/api/debug/goroutines`; it explains the restart-lost worker and the Stop → Resume
recovery. Verified after restart: recovered 1 scan, the stuck row is `error`, Resume is present,
and a mocked `crawling` shell shows Stop. No scan was restarted; clippy and dashboard smoke pass.


### 3.178 Timestamps state their timezone (2026-11-01)

The host clock was correct (Google's Date header matched UTC). The confusion came from reporting
stored UTC times while the UI renders local time. `fmtTime` now includes the short timezone name,
so history and assessment timestamps read like `01 Nov 2026, 10:23 PM GMT+5:30` instead of an
unqualified local clock. No scan started.


### 3.179 Stop button feedback (2026-11-01)

The stop endpoint was verified directly: `POST /stop` returned `stopping` and the scan row was
`stopped` with `stopped_stage=crawling` within one second. The button path also worked in a
mocked browser run, but it could look inert while a crawl step finished. The button now disables
and reads **Stopping…**, the progress line says the stop is requested, and the UI polls up to
5×700 ms before repainting; if the worker is still inside a crawl call it shows a toast.

The real `upstox.com` scan was stopped with partial data kept. No new scan was started; dashboard
smoke passes.


### 3.180 JS scanner regression: enumerated names were never stored (2026-11-01)

Older Go scans of `upstox.com` stored 301 names; the new Rust run stored 0. The Rust runner
resolved names for counts but never wrote `scan_names`, so the UI had no names and every
source contribution disappeared. Added `Store::merge_names` (Go's `MergeEnum` semantics:
upsert, union sources, dedupe), wired enumeration to persist names attributed to their actual
source (`hackertarget`, `wayback`, `anubis`, `urlscan`, `ct`, `certspotter`, `github`,
`subfinder-json`, etc.), and resolve the unique name set instead of duplicate seeds.

Also deduped seeds before liveness: the new run carried 10,754 overlapping seeds and warned
`skipped 10449 duplicate host name(s)`, wasting probe work. The enumeration test now asserts
stored names and source attribution. No new network scan started; dashboard smoke passes.


### 3.181 Enum summary restored (2026-11-01)

`scan_names` alone left the scan page without `confirmed`, `sole`, and per-source quality
counts because those come from `enum_json`, which the Rust runner also never wrote. Added
`Store::set_enum_summary`; enumeration now derives `unique`, `confirmed`, `sole`, raw
`source_counts`, `source_name_counts`, `source_sole_counts`, `source_resolves` and
`source_totals` from the unique name set and the resolver report. The runner test asserts
`unique=4`, `sole=4`, and `hackertarget=1` on the fixture. Clippy, test and dashboard smoke pass;
no scan started.


### 3.182 Resume/stop no longer clobbers live results (2026-11-01)

The older done run had `urls=2498` and live `alive=57/dead=53`; the resumed-then-stopped Rust
run had live `not_checked=109` and `urls=0`. A cancelled live pass was still calling
`save_live`, replacing the previous alive/dead rows and counts with `not_checked` rows. The live
stage now returns before persistence when its token is set, and the pipeline stops immediately
after that stage as `stopped — partial live results kept` instead of starting a crawl with
unverified seeds.

Added a regression test that seeds a prior alive row, runs a cancelled pass, and asserts the
old row and `alive=1` count survive. Test and clippy pass; no scan started.


### 3.183 Crawl summary restored (2026-11-01)

The older done run carried `crawl_json` (`mode=mild`, `urls=641`, `route_rows=1964`,
`page=108`, `js=455`); the Rust runner only ever cleared it. Added
`Store::save_crawl_summary`, which derives the summary from stored URL kinds (page/js/other,
distinct and total routes) and writes it at normal completion and when a crawl is stopped.
The enumeration test now asserts the shell has a crawl summary with at least four URLs.

Clippy, test and dashboard smoke pass; no new network scan started.


### 3.184 Params/Secrets tabs no longer depend on crawl_json (2026-11-01)

A stopped scan with 2,594 parameter rows and 371 secret rows showed both tabs disabled because
the gate was `scan.crawl || scan.urls`: this run had no crawl summary. The gate now uses any
stored evidence (crawl summary, URL rows, host summary or host rows), so stored params/secrets
remain reachable on stopped/partial runs. The APIs already returned the rows under `params` and
`secrets`; no data was missing. Build and smoke verified; no scan started.


### 3.185 VAPT catalog health endpoint (2026-11-01)

`GET /api/m/netvapt/catalog` now reports the runtime catalog's path, presence, validity, loaded
approach count, skipped entries, first unsupported tool kind and first duplicate id. It uses the
same parser as `load()`, so the endpoint cannot disagree with analysis. Live response: 19 valid
approaches, 0 skipped, no duplicate id, no unsupported tool kind. The route was added to the
dispatch table; no scan or check started.

### 3.186 The knowledge pipeline: research → compiled artifact → runtime (2026-11-02)

`research/knowledge/` is now the only authoring surface; `data/knowledge/` is the tracked,
versioned artifact (`manifest.json` + one `catalog.json` per pack). The build is
`research/tools/knowledge/build.py`; the gate is `validate.py`, and `build.py --check` fails on
a stale artifact. The netvapt pack compiles 1,593 port scenarios, 19 executable rules, 5 CVE
leads, 9 scan profiles and 169 methods; the jsdetect pack records 15 detectors and the remaining
114 registry types as explicit unmigrated gaps. Every row carries
`safety`/`status`/`reviewed_at`/`gain`/`tools`; only implemented passive/safe rows are runnable,
and `state_changing` is never auto-run. Rust now reads the catalog through
`crates/jsscan-server/src/knowledge.rs`; `vapt_intel.rs`'s five CVE ranges and
`netvapt_module.rs`'s nine profiles moved into data, so no port table or CVE range is hardcoded.
`engagements.knowledge_version` pins a new engagement; `/api/m/netvapt/knowledge[/coverage|
/gaps|/methods]` exposes version, per-port coverage and ranked gap candidates. Go loads the
jsdetect pack for validation only (detection unchanged; bench stays 191/1.0000/1.0000) and
pins the pack version into a new scan's options. `data/knowledge/` is unignored by a precise
`.gitignore` negation; live scan data stays ignored.

### 3.187 Hypothesis automation: false-positive gate, assess, read-only SMB (2026-11-03)

`POST /api/m/netvapt/engagements/{id}/assess` applies the evidence gate first: a hypothesis
whose host, port or version evidence is gone is dismissed and any finding it produced is
resolved. Version leads must still match the observed product/version. Every remaining safe,
unchecked hypothesis then runs through the existing queue; `confirmed` creates an open
finding, `negative` dismisses the hypothesis and resolves its finding, and `inconclusive`
leaves it proposed. The engagement page exposes this as **Assess automatically**; the
authorization gate still applies.

Thirteen read-only SMB discovery/configuration rows in
`research/knowledge/netvapt/ports/445-smb.md` were promoted in place (`Status=implemented`,
`Tools=smb-evidence`, `Interpreter=smb-readonly`, `Reviewed=2026-11-02`). The netvapt pack is
now 37 runnable rows, up from 24. `smb-evidence` runs one nmap script block
(`smb-protocols,smb2-security-mode,smb2-capabilities,smb2-time,smb-enum-shares,smb-os-discovery,smb-security-mode`),
an anonymous `smbclient -L`, and an anonymous `IPC$` listing; `smb-readonly` maps the combined
output to the specific claim. `smbclient` is now a runtime dependency for the SMB batch.

Live run against `192.168.1.3:445`: 13 checks produced 1 confirmed (anonymous SMB session
accepted, high), 11 negative and 1 inconclusive (SMB1 signing; nmap returned no script output).
Three parser false positives — admin shares, anonymous share enumeration and share remarks —
were created by the first pass and resolved after the parser was restricted to real share
rows. The assess pass also dismissed 15 stale/unsupported hypotheses in the same engagement.
138 server tests pass; clippy is clean.

### 3.188 Anonymous MSRPC endpoint dump and per-port coverage (2026-11-03)

`netvapt.135.msrpc-exposed` now uses `impacket-rpcdump` instead of the silent nmap
`msrpc-enum` script. The `msrpc-rpcdump` interpreter counts endpoint UUIDs, extracts the host
name from `ncacn_np:\\HOST[...]`, and detects coercion-relevant interface names
(`spoolss`, `efsrpc`, `fsrvp`, `ms-rprn`). A live run against `192.168.1.3:135` returned 274
UUIDs, host name `DAITO`, and coercion-relevant interfaces, creating a high finding. Port 912
was added to the VMware rule.

The engagement response now includes `port_coverage`: one row per open service with
`safe`, `safe_ran`, `confirmed`, `negative`, `opaque`, `manual`, `version`, `state_changing`
and a status of `confirmed`, `tested`, `opaque` or `untested`. The Assessment tab renders it,
so every port shows what the anonymous probes proved instead of being silently untested.
Live status: 135 confirmed, 445 confirmed, 902 opaque, 912 opaque. Open findings are
anonymous SMB session and coercion-relevant MSRPC interfaces, both high.

### 3.189 Three report modes (2026-11-03)

`GET /api/m/netvapt/engagements/{id}/report` accepts `mode=findings|full|tests`. `findings`
contains the scope/inventory and confirmed findings only; `full` adds the assessment,
per-port coverage, devices, hypotheses/test cases, check audit and method chain; `tests`
contains the technical sections without the findings section. The report always lists the
engagement's IP range, linked runs, authorization, hosts and open ports, so the document
states what was in scope and what was observed before it states conclusions. The UI exposes
three links. Live check: findings 8 KB, full 57 KB, tests 49 KB; tests mode has no
`## Findings`, findings mode has no hypotheses/coverage/audit. 141 server tests pass.

### 3.190 Chain planner and dynamic RPC endpoints (2026-11-03)

`assess` is now a best-first safe-method loop: it applies the false-positive gate, seeds
follow-ups advertised by completed checks, then repeatedly reloads the hypotheses, picks the
highest-scoring safe unchecked method and runs it. `msrpc-rpcdump` now extracts every
`ncacn_ip_tcp` port into `details.dynamic_ports`; the planner creates a `dynamic-service`
hypothesis for each and a built-in nmap version probe identifies it. Live chain: 49664,
49665, 49666, 49667, 49668 and 49682 were advertised, tested and added to per-port coverage
and findings (six info findings). The loop stops when no safe unchecked method remains; the
report’s method-chain section shows the result. The next structural step is a full
`requires/produces/unlocks` method schema and full TCP/UDP discovery as an explicit profile.

### 3.191 Method metadata and fact-gated planner (2026-11-03)

Implemented rules now carry `requires`, `produces`, `unlocks`, `reliability` and `cost`
columns (compiled into the catalog). The planner builds a fact set from host evidence and
check details (`port:*`, `service:*`, `hostname:*`, `rpcdump:endpoints`,
`rpcdump:coercion`, `dynamic_port:*`), skips candidates whose required facts are absent,
and ranks the rest by the existing confidence/severity plus reliability/cost. The rpcdump
row requires `port:135`, produces the endpoint/coercion/dynamic-port facts and declares
`dynamic-service` as its unlock; the planner seeds those follow-ups only through that
declaration. Live coverage remains 135 + 445 + six dynamic endpoints confirmed; 902/912
opaque. Full TCP 1–65535 exists as the `full` profile; UDP remains to be added.

### 3.192 SMB MS17-010 and VMware TLS follow-ups (2026-11-03)

Two safe methods were added and gated by facts from earlier checks: `smb-ms17` (nmap
`smb-vuln-ms17-010`) requires `checked:smb-readonly`, and `vmware-tls` (`openssl s_client
-brief`) requires `checked:vmware-auth-exposed`. The netvapt pack now has 40 runnable
methods. Live: all three ran; each was inconclusive because the NSE/TLS output was not
decisive, and coverage records them as such. Ports 902/912 remain opaque; 445 and 135 remain
confirmed. This is the intended behavior: a method that cannot prove anything stays
inconclusive instead of becoming a finding. Next: full TCP/UDP discovery and more
metadata-driven unlocks.

### 3.193 Deep assess: full TCP + top-100 UDP (2026-11-03)

`POST /api/m/netvapt/engagements/{id}/assess?deep=1` (the **Deep assess** button) runs
`nmap -p- -sV` and `nmap -sU --top-ports 100 -sV` against each host, parses TCP and UDP
endpoints with protocol, and feeds them into the chain. TCP endpoints get a visible
`deep-service` version check; UDP `open|filtered` endpoints are recorded as opaque instead of
probed repeatedly. Live on `192.168.1.3`: 20 endpoints; new TCP 5040, 22551, 58651 plus the
six dynamic RPC ports; six UDP services (67, 123, 500, 1900, 4500, 5353) recorded opaque.
Coverage now has 20 rows, including `tcp/...` and `udp/...` service labels. 142 server tests
pass; clippy clean. The next schema step is a real `proto` column on `net_ports` and
`engagement_hypotheses`, so TCP and UDP can never share a coverage key.

### 3.194 Protocol-aware ports and coverage (2026-11-03)

`net_ports` and `engagement_hypotheses` now carry a real `proto` column (`tcp`, `udp`, or
`host`). The helper event decoder accepts `proto` (older TCP-only events default to `tcp`),
the nmap/naabu parsers preserve UDP, and `NetPort` round-trips it through SQLite. The coverage
map and report/UI table use `(host, port, proto)`, so TCP and UDP on the same port are separate
rows. Existing deep rows whose service label starts `udp/` are backfilled to `proto='udp'`.
Live migration on `data/scans.db`: six UDP and fourteen TCP coverage rows; the six UDP
`open|filtered` endpoints remain opaque. New decoder test covers TCP and UDP on port 53;
netvapt and store test suites pass, clippy clean.

### 3.195 Safe NSE baseline for unnamed deep ports (2026-11-03)

Deep-discovered TCP ports with no service name now get a second safe check (`deep-vuln`) that
runs the non-broadcast, non-external NSE set, even when the `deep-service` version row already
exists. The false-positive gate exempts `deep-service`, `deep-vuln`, `udp-service` and
`dynamic-service` from the host-service lookup: deep discovery is their evidence, so they are
not dismissed merely because the original run did not list the port. Live: 57621, 5040 and
58651 ran; 22551 failed and stays retryable; the NSE output was inconclusive, not a false
vulnerability. The next iteration rebuilds with the gate exemption and retries the failed row.

### 3.196 UDP safe baseline is recorded as opaque (2026-11-03)

The six UDP endpoints from deep discovery now get a `udp-vuln` row as well as `udp-service`.
Because they are `open|filtered` and safe unicast scripts time out at 120s each, the UDP row is
recorded as inconclusive from the deep probe rather than launching six long scans. Coverage now
shows `safe=2`, `safe_ran=2`, `opaque=1` for 67, 123, 500, 1900, 4500 and 5353; none is called
clean. The remaining `deep-vuln` row for 22551 timed out and is recorded as opaque with the
timeout as evidence. No new vulnerability was fabricated.

### 3.197 Timeouts are inconclusive, not errors (2026-11-03)

A safe check whose command exceeds its budget now records `check_status=done` with verdict
`inconclusive`, the timeout as evidence and the hypothesis left proposed, instead of returning
HTTP 502 and `check_status=error`. This makes the desired state explicit: no response is
opaque, not a failed tool and not clean. Live retest: 22551 moved from `error` to `done` /
`inconclusive`; assess reports `failed=0`.

### 3.198 Findings page: actionables, observations, unidentified services (2026-11-03)

The engagement Findings tab no longer presents every info row as a finding. It now separates
**actionable findings** (non-info, excluding discovery titles) from **observations**, groups
observations by title with endpoint lists, and adds an **unidentified services** table for open
ports whose service name is still unknown (for example `5040`, `22551`, `57621`, `58651`).
Finding cards now show the endpoint, protocol, service, check id, confidence and check status;
raw evidence is behind a disclosure instead of being the main body. Live counts: 4 actionable,
22 observations, 20 endpoints covered. This is a UI-only split; the next step is persisting
`kind`, endpoint metadata and confidence on the finding row so the three report modes match.

### 3.199 Finding rows carry kind, endpoint and confidence (2026-11-03)

`engagement_findings` now stores `kind` (`finding`/`observation`), `port`, `proto`, `service`,
`check_id`, `confidence` and `summary`. Existing rows are migrated: info findings become
observations, and endpoint fields are backfilled from the linked hypothesis. The API finding
view exposes all fields; the UI classifies from `kind` and shows endpoint/check/confidence; the
Markdown `findings` mode lists only actionable findings, while `full` adds the Observations
section and `tests` omits the Findings section but keeps observations. Live API split: 4
findings, 22 observations.

### 3.200 Unidentified-service protocol probe (2026-11-03)

Unnamed TCP ports get a read-only identification sequence: direct banner, HTTP GET, HTTPS
GET and `openssl s_client`. The interpret step extracts a `service_hint`; the hypothesis and
coverage are updated when the protocol is recognized. Live: `58651` returned
`HTTP/1.1 400` with `{"responseSource":"Spotify"}`, so coverage now names it `spotify`; the
unidentified list dropped from four to three (`5040`, `22551`, `57621`). The probe is skipped
for ports that already have a `dynamic-service` row, avoiding seven redundant checks on the
RPC range.

### 3.201 Unresolved services show the probe and next action (2026-11-03)

Version-all plus HTTP/TLS did not name `5040`, `22551` or `57621`: they reset, time out, or
return an empty HTTP reply. The Findings tab's unidentified table now shows the last probe
summary and the next action ("Owner confirmation or a credentialed probe") alongside the
endpoint, service, safe-check count and unresolved state. Live: 3 unidentified services, 4
actionable findings, 23 observations.

### 3.202 Generic follow-up seeder: HTTP headers (2026-11-03)

The engine now converts a completed check's `details.service_hint` into a follow-up hypothesis
instead of relying on the single rpcdump → dynamic-service path. The first generic consumer is
`http-headers`, which inspects the common security headers. Live: `unidentified-probe` named
`58651` Spotify, which unlocked `http-headers`; the response was missing Strict-Transport-Security,
Content-Security-Policy, X-Frame-Options, X-Content-Type-Options and Referrer-Policy, producing
a low finding. Counts: 5 actionable findings, 23 observations, 3 unidentified services. The
seeder also accepts an explicit `details.followups` array for future method-specific chains.

### 3.203 Bulk port baselines: 44 runnable methods (2026-11-03)

None of the 1,580 manual rows had tools or an interpreter, so they cannot be promoted
mechanically as written. The safe bulk step was one generic `service-exposed` baseline for the
remaining uncovered TCP ports: 25 SMTP, 53 DNS, 111 rpcbind and 389 LDAP. All four are
`safe`, `implemented`, reviewed and use the existing `nmap-service;tcp-banner` runtime path.
The compiled catalog now has 44 implemented/runnable methods (was 40), 1,580 manual rows
unchanged; the four protocol-specific UDP ports (123 NTP, 161 SNMP) still need UDP parsers,
not a TCP baseline.

### 3.204 Knowledge routes were missing from the router (2026-11-03)

`/api/m/netvapt/knowledge`, `/coverage`, `/gaps` and `/methods` had match arms but were absent
from `ROUTES`, so they returned 404. They are registered now; live health reports
`valid: true`, `runnable: 44`, `manual: 1580`, `methods: 169` and
`knowledge_version=netvapt-20261103-97349d9210e7`.

### 3.205 UDP NTP and SNMP checks (2026-11-03)

Add read-only UDP probes and two catalog methods: `ntp-info` sends a single NTPv3 client
request and parses version/stratum/refid; `snmp-public` sends an SNMPv2c GET for `sysDescr.0`
with community `public`. Both are `safe`, reviewed, and use the new `udp-ntp`/`udp-snmp` tool
kinds. Catalog: 46 implemented/runnable, 1,580 manual. Live: `123/udp` was open|filtered, the
NTP probe timed out and is recorded inconclusive/opaque; `161/udp` is not open on this host.

### 3.206 Common-use hints for unresolved ports (2026-11-03)

Version-all, HTTP/TLS, and RPC probes still cannot name `5040`, `22551` or `57621`. The
unresolved table now shows an explicitly unconfirmed common-use hint: `5040` Windows Deployment
Services/CDPSvc, `57621` Spotify Connect, `22551` dynamic RPC range. These are hints for the
operator, not findings; the endpoints remain unresolved and not clean.

### 3.207 Deep-result reconciliation and a target-state change (2026-11-03)

Deep-derived hypotheses were exempt from the host-service gate, so a port that disappeared
could stay "confirmed" forever. A new deep result now reconciles deep-only hypotheses against
its non-empty `open_ports` set: absent ports are dismissed and their findings resolved. A
timed-out or empty deep scan is explicitly ignored so a failed scan cannot erase evidence.

Live state changed during this pass: all 14 previously open TCP ports on `192.168.1.3` now
return `filtered` in a direct `-sT` scan, and the full deep scan times out at 300s. The stale
coverage/findings were **not** silently marked resolved; the next step is a stale-state marker
plus a targeted freshness scan, so "target unreachable" is distinct from "vulnerability fixed".

### 3.208 Local listener attribution (2026-11-03)

Add `GET /api/m/netvapt/local-attribution`: a fixed read-only PowerShell query maps each
listening TCP port to process, PID, addresses and path when the server runs in WSL on the
assessed Windows host. The Findings tab renders it as local context with an exposure note.
Live on `192.168.29.97`: `5040` → svchost/CDPSvc, `22551` → **action1_agent** (bound on every
interface), `57621`/`58651` → Spotify, `902/912` → vmware-authd, RPC range → lsass/wininit/
spoolsv/services. This is how the unresolved ports are explained without pretending the
network probe identified them; Action1 exposure is highlighted for firewall/version review.

### 3.209 Why the Assessment tab shows dynamic-rpc (2026-11-03)

`rpcdump` advertised six dynamic TCP endpoints. The engine intentionally seeds each one with
the placeholder service label `dynamic-rpc` because the endpoint mapper exposes interface UUIDs,
not friendly service names. The host's nmap service table also leaves those ports blank, so
without local context they all looked identical.

The per-port coverage table now has a **Local owner** column fed by `local-attribution`, so
`49664` shows `lsass`, `49665` `wininit`, `49666` the Task Scheduler svchost, `49667` the Event
Log svchost, `49668` `spoolsv`, and `49682` `services`. The static unresolved-port hint map was
removed; the unresolved table now uses the runtime process owner instead of hardcoded guesses.

### 3.210 Netvapt one-pass close-out (2026-11-04)

The netvapt/VAPT module closed its remaining gaps in one pass. TLS identity travels end to
end: the helper's certificate read (subject, issuer, not-after as RFC3339 from the DER
timestamp) rides the optional protocol-v1 service event, both decoders merge it onto the
port, both stores persist it, and the run view shows it. Interrupted safe checks are now
requeued (`running → none`) instead of failed, so the resumed chain retries them; the spawn
result distinguishes started / already-running / failed. On-link runs skip the Windows
ARP/OUI pass and keep the bounded PTR batch. The Go module gained the same safety/TLS
parity: startup recovery, the prefix-overlap guard, `POST /runs/{id}/stop`, cancel-and-wait
delete (409 instead of orphan rows), identity/service/TLS fields and the full port view.
The VAPT assistant/engagement flow remains Rust-only by decision.

Startup resume no longer reads a 200-row list: `engagements_with_pending_checks()` selects
authorised engagements with an unrun safe check directly, and the Go descriptor now names
the routes that server actually serves (`Network Recon`, home `#/m/netvapt`). The smoke
rig covers the two triage endpoints (`/source-names`, `/module-exports`) on both the read
and 404 surfaces.

### 3.211 CLI parity, provider model listing and the headless Pi supervisor (2026-11-04)

`crates/jsscan-cli` adds the two operator binaries: `jsscan-enum` (discover/compare/tools,
`--out`, a 0600 `--names` file) and `jsscan-triage` (status/correlate/dossier/introspect/
record over a store copy). `GET /api/agent/model?models=1` now asks the live provider: ollama
via the recorded host / loopback / WSL nameserver / gateway probe, OpenRouter and Command Code
through the guarded session with the stored key; free is read from `pricing.prompt` as either
a string or a number.

The headless supervisor is ported: `--pi-autostart` keeps one `pi --mode rpc` session alive,
spawns only when no fresh heartbeat exists, drains stdout and logs a bounded summary that
never copies message content, backs off 5 s → 60 s, re-acks the policy file only after the
first heartbeat, and restarts the session when the model changes. Exercised against a fake
`pi` binary: `session_start` reached the log and the child exited with the parent.

### 3.212 Cross-host external scripts (2026-11-04)

Discovery still drops an off-host `<script src>`, but the candidates are now recorded and an
opt-in post-crawl pass fetches them after the crawl has drained: 200 per scan (lifted by
`unlimited`), filtered to `allowed_external_hosts` when the operator supplied one, deduped,
and paced like any host. Fetched bundles are scanned for secrets/routes/params and stored
with source `external-script`; with the option off the same candidates are stored unread
(status 0), so the URL list says what was seen. Six pure tests plus a runner test covering
off (never requested, candidate row) and on (token found, status 200).

### 3.213 Form login and token refresh (2026-11-04)

The auth crate's transport-free half now has its other half: `Transport` is one method, so the
runner supplies its guarded session and the tests supply a table. `FormLoginConfig::execute`
runs the optional pre-login (seeding cookies and resolving a dynamic CSRF from the jar or the
body), posts urlencoded or JSON, stores every `Set-Cookie`, extracts a token by JSON path, and
follows up to ten redirects. `AuthConfig::login` promotes that token to the bearer;
`identity_headers` supplies configured headers, bearer and the merged cookie header.

The runner reads `options.auth_config` before robots and the crawl: the login's identity rides
the robots fetch, every crawl request, and the auth-diff pair. `TokenRefreshConfig::refresh`
posts the grant and promotes `access_token`; a refresh thread fires immediately and then on the
configured interval (15 minutes by default), replacing only the Authorization header in the
shared identity so the crawl picks it up on the next page. The queue now carries headers on
GET (previously dropped in production) and exposes a POST seam; `main` shares one session for
both. Seven auth tests and an end-to-end runner test prove the cookie reaches the crawl.

### 3.214 GraphQL introspection (2026-11-04)

`jsscan-crawl/src/graphql.rs` ports the probe with the GET-first rule intact: a URL a script
merely names is not proof of an endpoint, so it sends `?query={__typename}` (or the one-request
APQ GET with the documented sha256) and only POSTs the full introspection query after one of
those confirms a GraphQL server. Endpoint matching is by path (`/graphql`, `/api/graphql`,
`/query`, …), so `/static/graphql-client.js` is not an endpoint; a generic JSON error is not
confirmation. Confirmed schemas yield query/mutation fields and arguments as `graphql` params.

The runner collects JS responses that name or answer like GraphQL and, only with
`confirm_signals`, probes up to five endpoints carrying the scan's identity headers. Introspected
fields are stored in `scan_params`, the raw schema is read by `signals::analyze_graphql` for
sensitive type/field findings, and the outcome (enabled / disabled / APQ / suggestions) lands in
the scan warnings. Seven probe tests and three stage tests cover the rules and the budget.

### 3.215 The three oversized files split (2026-11-04)

Move-only, with no behaviour change. `internal/platform/runner.go` went from 2,595 lines to
515: the crawl loop, resume path, nuclei pass, live stage, probes, findings, archive pass and
enumeration helpers now live in `runner_{crawl,resume,nuclei,live,probes,findings,archive,enum}.go`
inside the same package. A one-off AST mover kept every doc comment and filtered each file's
imports, so the package builds and its tests pass unchanged.

`crates/jsscan-runner/src/lib.rs` (3,339) keeps the public wrappers and tests; the pipeline
moved to `pipeline.rs`, the persistence/replay helpers to `stages.rs`, and the login transport
and refresh guard to `auth_stage.rs`. `crates/jsscan-server/src/app.rs` (3,254) keeps the
router and constructors; the scan, VDP, agent and verify handlers moved to
`app/routes_{scans,vdp,agent,verify}.rs` as `pub(super)` inherent methods, so the router calls
them exactly as before. 82 runner and 150 server tests stay green.

### 3.216 Secrets test port, first batch (2026-11-04)

Thirty-nine of Go's 128 detection test functions are now transcribed into
`crates/jsscan-secrets/src/tests_port.rs`, with the corpus helpers (`has_type`, `has_value`,
`types_for`) and a real base64 encoder. The batch covers `secrets_test.go`, the
feature/precision rules, base64 and the decode pass, the false-positive guards, the
note/filter helpers and the JSON/corpus claims. All 39 pass against the Rust engine on the
first run — the detector behaviour matches Go on these suites. Clippy is clean. The
catalogue/knowledge, context-label, tier1, self-bench, discipline and per-provider verify
suites remain.

### 3.217 Secrets test port, second batch — three engine bugs fixed (2026-11-04)

Sixteen more Go tests are ported (55/128 total, 94 secrets tests green). The batch covers the
catalogue positive/near-miss tables, the tier1 smoke, and the precision suite: OpenAI shape
strictness, SendGrid bounds, GitHub case sensitivity, PEM body rules, AWS presigned exclusion,
generic context noise, provider-label precedence and Supabase retagging.

The tests earned their keep by finding three real divergences:

1. **The 200-hit generic cap was declared but never applied.** A 500-key bundle returned all
   500; `extract` now partitions typed vs generic, sorts generic by entropy and keeps the
   highest 200, exactly as Go does.
2. **`ssh_private_key_pem` claimed RSA/EC keys first.** Its regex accepted every PEM header,
   so a real RSA key was reported under the SSH type. It is now restricted to the OpenSSH
   header, leaving RSA/EC/DSA and PGP to `private_key_pem`.
3. **The PEM body check saw only one line ahead.** PGP armor puts a blank line between the
   header and the base64, so a real PGP key was rejected. The body check now receives a
   four-line window.

### 3.218 The self-bench corpus gate is ported (2026-11-04)

The 193-row `bench_self.csv` corpus now lives under `crates/jsscan-secrets/testdata/` and runs
as a Rust test, with the same contexts, value-match rule and 77-row floor as Go. The result on
the port is **precision 1.0000, recall 1.0000** — TP 107, TN 86, zero false positives, zero
false negatives. The wiring smoke (`k83Kd…`) is ported too. That brings the secrets port to
57/128 tests with 96 tests green; the remaining suites are the context-label feature, the
discipline exemption lists, knowledge and the per-provider verify tables.

### 3.220 VAPT authorization scope and append-only audit (2026-11-05)

The VAPT engagement flow gated checks on a single free-text authorization string and
nothing else: an overwritten authorization lost its history, the scope was implicit (the
run's CIDR), `engagement_checks` was insert-only by convention, and a chain that had
already started kept running after the authorization was cleared.

- **Recorded scope** — an engagement now carries a normalized JSON scope
  (`{"cidrs":[],"hosts":[],"excluded":[]}`) in `engagements.scope_json`. Empty means
  "the engagement CIDR", so older engagements behave as before. `vapt_scope` validates
  CIDRs through the same private-only rule the run endpoint uses and rejects public
  ranges with the offending entry named. Membership is host-or-CIDR, exclusions win,
  and an unparseable IP fails closed.
- **Enforcement everywhere** — `run_check` refuses an out-of-scope target (403) and
  writes a `check_refused` audit event; `assess` skips hosts outside the scope for
  deep discovery; the chain worker re-reads the engagement each iteration and stops
  (audited) when authorization is cleared or the candidate falls out of scope; the
  safe-check queue filters and re-checks the same way, and now refuses to start
  without an authorization at all.
- **Append-only audit** — new `engagement_audit_events` table, plus `actor` and
  `authorization` snapshots on `engagement_checks`. SQLite triggers abort `UPDATE` and
  `DELETE` on both tables, so the history is enforced, not merely conventional. Every
  authorization/scope change is written with its previous value in the same
  transaction, every executed check is recorded with who authorized it and what the
  authorization text was, and chain starts/stops are events.
- **Surfaced** — `POST .../scope`, `GET .../audit`, `GET .../audit.csv` (same formula
  escaping as `summary.csv`); the engagement view, summary and report carry the scope
  and the audit trail; the engagement page shows the scope, an authorization+scope
  form, and the audit table.

Tests: scope parsing/membership (10), store audit history + trigger refusal + scope
versioning (3), run-check refusal, authorization/scope write, invalid-scope rejection,
chain parking, CSV escaping (5). Workspace clippy clean, all workspace tests pass.

### 3.221 The detector discipline lists are ported (2026-11-05)

`discipline.rs` now carries all three Go exemption lists, not just `noVerifier`:
`NO_BENCH_ROW` (47 types) and `NO_VALIDATOR` (58 types), with
`no_bench_row_reason`/`no_validator_reason` lookups and the `MAX_NO_BENCH_ROW = 49`
ceiling. The ported tests assert the same claims as Go's `discipline_test.go`:
every registry type states its verifier status, every type has a bench row or an
exemption (and the list does not exceed the ceiling), every type has a validator or
an exemption, and no exemption names an unknown type.

Porting the bench row surfaced two real divergences the new test caught:

1. **`ssh_private_key_pem` is exercised by the bench but was still exempted.** The
   Go corpus's `pemheader` row now produces it (an earlier engine fix — restricting
   that detector to the OpenSSH header) so the exemption was stale. Removed from
   `NO_BENCH_ROW`.
2. **`NO_VALIDATOR` has 58 entries, not the 56 the Go map has.** The two extra —
   `env_fallback_secret` and `supabase_service_role_jwt` — are documented as
   claimless-supplement and re-typed types, matching the Go comments.

The secrets suite is 109 tests; the port stands at 68/128.

### 3.219 The binding-name rule is ported (2026-11-04)

`crates/jsscan-secrets/src/contextlabel.rs` ports `ContextLabel` and
`ExtractSecretsWithLabels`. A binding name is split on separators and camel humps; a
credential word must be the last word, or the joined name must end with a compound
(`apiKey`, `clientSecret`, …), so `key` / `notAKey` / `secretKeyRotated` stay quiet. The
value then has to pass the same shape gate the byte-window detector uses, so a placeholder
under `apiKey` is still not a finding.

The extraction pass promotes a named `high_entropy_string` to `labelled_credential`
(medium), demotes a contradicted `credential_context_string` back to an unnamed string
(low) while keeping the label as evidence, and never re-types a provider finding. `Hit`
gained a `label` field. All seven Go tests pass unchanged; the secrets suite is 105 tests
and the port stands at 64/128. The AST producer that supplies labels during a scan is not
wired yet — only the tested entry point is in place.


### 3.222 The Pi agent is replaced by a direct Ollama loop (2026-12-06)

The harness no longer needs the Pi subprocess. Pi was only the agent loop and chat
surface: the model was already Ollama underneath (`jsscan-pimodel`), and every safety
rule — the policy hash gate, scope enforcement, the arming window — lived in our own
extension. The loop now runs in-process in the Rust server
(`crates/jsscan-server/src/agent_loop.rs`): a raw-socket `/api/chat` client with a
300 s read timeout (the crawl Session's 5–20 s profile timeouts cannot serve a local
model), `keep_alive` 30m so a 35B model is not reloaded between turns, a 12-turn cap,
and history trimmed to the system prompt plus the last 40 messages. Each chat runs on
a worker thread; the HTTP handler waits on a channel, never on the model.

The gate and tools moved to `jsscan-harnesspolicy` (`gate.rs`, `tools.rs`) and execute
against the store directly — no HTTP round-trip and no second policy parser (the TS
extension and the Rust crate each parsed the policy file; now there is one). Tool
digests keep the extension's caps and its verbatim-secret rule. The gate decision
classifies the outcome at the decision site (`dispatch_inner` returns the blocked
flag), so a refusal logs a `block` event and an execution failure a `tool_err` —
never guessed from error text afterwards, which was the fragile part of the first
draft.

New HTTP surface: `POST /api/agent/chat` (`{message, model?}` → `{reply}`),
`GET/POST /api/agent/policy` (status / load — the gate-open moment),
`POST /api/agent/arm` (`{minutes}`, 0 disarms). The Agent view gains a chat panel,
Load policy and Arm/Disarm controls; the heartbeat, event log, pill and model card
are unchanged. A model switch needs no restart — the loop reads the
`jsscan-pimodel` selection per turn (`restarted` is true only when a legacy Pi
supervisor is attached). `--pi-auto-policy` now defaults on and loads the policy
file at startup; `_start_serve.sh` no longer passes `--pi-autostart`. The Pi
extension, supervisor and `.pi-runtime/` remain in the tree as the legacy path.

Model battery on this machine (2026-12-06): `qwen35-optimized:latest` (34.7B IQ2_M,
11.45 GB) passes native tool calling with faithful arguments on both `/api/chat`
(100.1 s cold) and `/v1/chat/completions` (57.8 s); `llama3.2:3b` emits no tool calls
at all. The other installed Qwen3.5-35B aliases share the same weights. Judgement
accuracy was not re-measured (no `--scan` subjects passed); the known over-claiming
behaviour of tool-calling local models stands, which is why verdicts stay proposals.

Deliberately not adopted: a general coding-agent framework (LangGraph/OpenHands/
Goose class) — it would swap one external runtime for another and still need
fencing; MCP alone, which provides no loop; hosted providers, which break the
"secrets never leave the machine" rule. The closed nine-tool surface removes the
bash/policy-write fences the Pi extension needed regexes for.

Verification: `cargo test -p jsscan-harnesspolicy` (27 passed, incl. scope in four
directions, every scan-start refusal, freshness blocking, verbatim secrets) and
`cargo test -p jsscan-server` (191 passed; one pre-existing load-sensitive queue
test flakes under full-suite load and passes solo in 2.4 s). UI: vite build +
sync-ui (41 chunks), svelte-check 0 errors across 173 files. Live loop smoke
against the local Ollama is the remaining check before this is called done.


### 3.223 GUI sweep fixes, coverage defaults, stall-gate seed exemption (2026-12-07)

A full headed-browser sweep of every view found, and this batch fixes, the
following. The Agent pill said "Pi: offline" forever because the loop only
wrote a heartbeat on policy load/chat; the loop now ticks every 10 s while
the process lives (`start_heartbeat`), the copy is Agent throughout, and
`load_policy` records a heartbeat on failure too. The stored model selection
held a test value (`no/such/model-xyz`); it is a real battery-passed model
now. The live policy file was a stale `fixture.test` test draft shutting the
gate against every real scan; it is replaced by a record-backed upstox draft
(seven published out-of-scope hosts out, env-label categories in) and
reloaded. Read-time scope derivation: `get_scan_shell_json`/`get_scan_shell`/
`get_scan_full_json` and the URL page now union stored exclusions with
`derived_exclusions` from the stored VDP record, so older scans display the
published boundary (this estate: 161 hosts out, 56 alive in of 104) instead
of marking every host "in". The shell always emits `evidence_count` (0
included) so the Evidence badge can distinguish never-collected.

Chunk caching: stable-named chunks/fonts were served
`Cache-Control: private, max-age=31536000, immutable`, pinning yesterday's
chunks next to today's no-store shell after a rebuild — the Agent page threw
"Cannot read properties of undefined (reading 'length')" in a cached profile
while a fresh profile rendered fine. Cacheable assets now serve
`private, max-age=0, must-revalidate` with ETag revalidation (304 when
unchanged), pinned by `assets_are_typed_gzipped_and_unknown_ones_are_404`.
One hard refresh evicts a poisoned pre-fix entry.

Coverage defaults, measured on upstox.com: Launch form now starts unlimited,
fetch-third-party-scripts, archived bundles and verify-secrets **on**; stall
pages default **50** (`DEFAULT_STALL_PAGES` 10 → 50 in core, form and
fallback); nuclei starts **off** (form + agent-started scans set
`skip_nuclei`). A default scan went 40 → 302 pages, 165 → 486 secrets,
1,910 → 1,959 params. Nuclei is also hard-bounded: `STAGE_TIMEOUT` 15 → 10
minutes and applied even under unlimited (an uncapped 1,166-target pass at
rate-limit 50 froze a scan ~25 minutes with no progress frames; killed
pass saved nothing, scan stopped cooperatively).

Stall gate: seed-root visits no longer count toward the empty streak
(`note_visit` skips `source == "seed"`, like config probes). Frontier order
pops 55+ host roots first, most API-style 401/404/530 with no findings, so
the gate tripped before productive hosts' children were fetched — only 42
of 120 alive hosts produced a URL. A seed that produces findings still
resets the streak. Regression test `seed_roots_do_not_trip_the_stall_gate`;
the two existing stall tests now use discovered-page fixtures.

Verified honestly, not changed: upstox serves no sourcemaps
(`<bundle>.js.map` returns the SPA shell HTML — header/comment-only
extraction stays correct, and a guessed fetch would waste requests);
verify-secrets correctly verified 0 of 9 typed secrets on this estate (one
publishable Firebase key, seven code fragments); route verification still
does not exist as a stage (all mined routes remain `unverified` candidates);
external/archived JS contributed zero rows this run (CDX 503, same-origin
estate). Disk stayed healthy throughout (75G free on D:, DB 884MB) — no
scan deletions were needed.

Verification: `cargo test -p jsscan-crawl` stall tests 4/4 in WSL (incl. the
new exemption test), `cargo test -p jsscan-server` 192 passed,
`jsscan-store` 64 passed, svelte-check 0 errors / 173 files, vite build +
sync-ui (41 chunks), WSL release rebuilds, and a headed-browser whole-flow
re-check (all views render, zero console errors, chat send answers from
tools with gate blocks logged).

### 3.224 Resume is not a dead button; a subdomain target stops enumerating; the frontier survives a stop (2026-12-07)

Three flow bugs found while a user pressed Resume on a stopped DSCI scan.

**Resume showed no life.** `POST /api/scans/{id}/resume` queued the job
(`submit_existing`) but never touched the scan row. With the single-worker
queue, a resume submitted while another scan crawls waits its turn — and
because the row still read `stopped`, the page kept showing stopped, the
Resume button never changed and nothing advanced, so it looked broken when
it was merely queued. `submit_existing` now writes `Status::Queued` and a
"queued — waiting for the worker" progress frame (for resume and rescan)
before the job is sent; the worker flips the row to its real stage when it
starts. Verified live: while a uat-app crawl held the worker, a DSCI resume
answered `queued — waiting for the worker` instead of `stopped`.

**Subdomain targets enumerated anyway.** The dashboard promised "Subdomain
detected — discovery will be skipped" and the Go runner did it, but the Rust
create path only printed the hint: the UI sends every source, so `enumerate`
stayed true and `uat-app.kavayahcybersecurity.in` spent eight tools
rediscovering the one host already named. `create_scan` now clears
sources/tools when `looks_like_subdomain` matches (same `MULTI_LABEL_SUFFIXES`
table as the UI), so the scan seeds, probes and crawls the host directly. An
apex target is unchanged. Pins: `subdomain_target_skips_enumeration_even_when_the_ui_sends_sources`,
`apex_target_still_enumerates`, `resume_marks_the_scan_queued_so_the_button_shows_work`.

**The crawl frontier was never persisted.** §3.70 saves the pending queue on
stop and restores it on resume so a resume continues instead of restarting
from the seeds. The Rust port kept the store column (`crawl_frontier_json`)
but the runner never wrote it: `set_crawl_frontier` had no caller, so every
resume re-fetched from the host seeds. The pipeline now stores
`outcome.captured` when the cancel token is set, clears the frontier on a
clean finish, and re-seeds the frontier from the stored items on a resume
(scope-rechecked, deduped by `Frontier::push`). Pins:
`a_stop_captures_the_pending_frontier_for_the_resume`,
`a_clean_crawl_finish_clears_the_frontier`.

Verification: `cargo test -p jsscan-server --lib` 195 passed (3 new),
`jsscan-runner` 104 passed (2 new frontier tests), `jsscan-store` 65 passed,
release rebuild, server restarted on the new binary, and a live re-check —
fresh `uat-app` scan went straight to crawling (no enumeration) and a DSCI
resume reported `queued` behind the busy worker.

### 3.225 Hardening batch: no crash on replay, bounded bodies, honest counts, politeness restored (2026-12-08)

Ten small correctness fixes, each with its pin, plus three crawl-quality items.

**A route cannot abort the server.** `POST /api/scans/{id}/replay` matched
`self.store.as_ref().expect("store checked")` although the dispatch had not
checked it; with `panic = "abort"` that kills the dashboard instead of
answering. The arm now matches the store like its sibling routes and answers
404. Pin: `replay_without_a_store_answers_not_found_instead_of_panicking`.

**A request body is bounded.** `serve::read_request` capped the head at
64 KiB but allocated whatever `Content-Length` declared. It now refuses a
body over 4 MiB with `413` before reading it. Pin:
`an_oversized_body_is_refused_with_413`.

**A chunk boundary is a character boundary.** The secret engine split a long
line every 4,096 bytes and mapped an invalid UTF-8 piece to `""`, silently
dropping up to 4 KiB when the split landed inside a multi-byte character.
Pin: `chunks_split_on_character_boundaries_without_losing_bytes`.

**An unknown dump mtime is stale.** `vdp::ensure_dumps` treated a file whose
modification time could not be read as fresh forever; it now refreshes it.
Pin: `an_unknown_dump_mtime_is_not_fresh`.

**The live histogram names every status.** `alive_restricted` and
`wildcard_clone` rows were counted in `total` but in no bucket, in the struct
and in the persisted summary. Both are counted now.

**An expired cookie is not sent.** `StoredCookie` carries an expiry parsed
from `Max-Age` (which wins over `Expires`, per RFC 6265) or an RFC 1123 date,
including the operator's configured cookies. Pins: `an_expired_cookie_is_not_sent`,
`max_age_wins_over_expires_and_http_dates_parse`.

**A context host is pinned before it is dialled.** Okta must be
`https://<org>.okta.com`; Grafana's vendor host is never a stack host; a
PostHog host must be an http(s) stack, not the vendor site. Pin:
`a_context_host_outside_the_provider_is_not_probed`.

**The archive pass keeps its budget.** `MAX_BYTES` was declared but never
enforced, and the row pass fetched 40 bodies while the exported limit said 25.
Both passes now use one 25-body / 8 MiB budget. Pin:
`the_archive_body_pass_enforces_its_byte_budget`.

**The manifest pin is two-way.** The UI test asserted embedded → manifest but
not manifest → embedded, so a chunk listed by the build and missing from the
binary would 404 silently.

**The brute-force cap samples a random head.** The shuffle used a constant
seed, so every run over the cap checked the same candidates. The seed is now
the clock and process id, or `CollectOptions.seed` for a reproducible run.
Pin: `a_seeded_cap_is_reproducible`.

**`/api/tools` is cached.** PATH lookups and `nuclei -version` ran on every
panel load (149–569 ms measured); the payload is reused for ten minutes,
`?refresh=1` re-probes. Pin: `the_tools_report_is_cached_until_refreshed`.

**The config probe's budget covers its own sets.** The base list (47) plus
every fingerprint set (70) is 117, but the per-host cap was still 64, so a
matched host silently lost the tail of its set — `/.git-credentials` and
`CI/config.yml` among them. Cap is 128; the run cap stays 600. Pin:
`a_host_matching_every_set_keeps_every_conditional_path`.

**Crawl politeness is restored.** The Rust port had no per-host pacing at all.
`jsscan-crawl::pacing::Pacer` ports the Go throttle: 100 ms default (recovered
from the deleted tree), burst 1, FIFO waits, `429` penalty honouring
delta-seconds `Retry-After` (capped at 10 s), a first `403`-after-`200` penalty
that is also stored as one `waf` finding, and one edge-vendor halving per host.
The floor is one request every five seconds and penalties still record when a
sub-millisecond delay skips waiting.

**WebSocket discovery is back.** The parser classifies `WebSocket`,
`EventSource`, socket.io `io()` and bare `ws(s)://` literals, normalising
http(s) arguments to ws(s); the runner stores them as `ws-discovery` route
rows, unverified, and the route verifier already skips that source. The
upgrade-only handshake probe (`ws_status`) remains unshipped.

**The WAL is bounded.** `journal_size_limit = 64 MiB` is set beside the other WAL
pragmas; a 214 MB WAL was measured on a store whose live data was 30 MB. Pin:
`the_wal_has_a_size_limit`.

**One agent turn at a time.** Overlapping chats shared one history vector and
interleaved their messages; a turn lock now serialises them. Pin:
`a_second_chat_turn_waits_for_the_first`.

**More public-by-design values are gated.** Twilio Account SIDs, New Relic
browser keys, GA4 measurement ids and Google OAuth client ids are suppressed at
the sink (their actual secrets stay detectable), extending the existing
Stripe/Mapbox/PostHog/Clerk/Sentry/Supabase rules.

**Platform headers actually match.** Go looked up the exact names
`X-Goog-`, `X-Akamai-`, `X-Vercel-` and `X-Kong-`, which no server sends, so
Google Cloud, Akamai, Vercel and Kong hints never fired. They are prefix checks
now — an intentional post-cutover divergence, since there is no Go oracle left
to preserve a bug against.

**The WebSocket probe.** `jsscan-crawl::realtime` opens one guarded upgrade per
`ws-discovery` row (no frames ever sent), maps the answer to
`connected`/`auth_required`/`refused`/`tls_error`, and the runner writes it to
`scan_urls.ws_status` when the stored `probe_websockets` switch is on, capped at
100 endpoints. The switch is read back from the scan row, so a mid-scan toggle
wins. The real dial path cannot be unit-tested (netguard refuses loopback), so
the verdict mapping and URL construction are pinned and the dial is the
operator's live run.

**A leftover WAL is folded back at open.** After a SIGTERM stop the newest
commits live in the WAL. Recovery is mandatory and stays; the open now also runs
a bounded `wal_checkpoint(TRUNCATE)` (250 ms wait, `busy` logged rather than
forced) before the reader pool exists, so the next process does not carry a
224 MB WAL. The sidecars are still never deleted. The leftover-WAL recovery test
asserts the truncation.

**The ingest enrichment is back.** The Rust runner wrote `BARE_LITERAL` for
every secret: Go's `EnrichSecretRow` had no caller. `scan_and_store` and the
wasm stage now classify the literal's syntactic role (`jsscan-astsink`), store
it as `ast_sink_type`, and use the object-property path as the symbol path when
no source-map original name is nearer. Pin:
`the_ast_window_fills_the_sink_and_symbol_columns`.

**Tooling.** CI no longer runs the deleted Go tree or the missing parity
scripts; the knowledge job runs `build.py --all --check`; `rust.yml` pins 1.95.
The knowledge manifest was regenerated (the gate was red on a stale
`source_digest`). `_collect_logs.sh` was ported from Go to Rust commands, and
`model-battery.py` now defaults to port 8080.

Verification (scoped suites, all green): `jsscan-server` 199,
`jsscan-crawl` 236, `jsscan-runner` 108, `jsscan-jsparse` 17,
`jsscan-secrets` 219, `jsscan-store` 67, `jsscan-live` 29 (tech-hint 5/5),
`jsscan-vdp` 28, `jsscan-evidence` 46, `jsscan-brute` 8, `jsscan-auth` 20.
Every post-batch `cargo test --workspace` gate was exit 0.

### 3.226 Documentation truth: the Rust tree is the only tree (2026-12-08)

`AGENTS.md` opened by describing a Go 1.26 toolkit and a Go oracle that no longer
exists. It now opens with the current state: Rust-only since the 2026-12-05
cutover, 26 crates, `crates/jsscan-server` as the dashboard, `docs/RUST_PORT.md`
as the ledger, and `jsscan-triage registry` as the counts source. The Go-era
rules below stay: they are the behaviour the port preserves.

`README_UI.md` was half Svelte and half the old vanilla-JS IIFE shell
(`cmd/serve/ui/app.js`, `go:embed`, `paintX()`). It now documents the actual UI:
the Svelte 5 + Vite source tree, the router's route table, the stores and the one
`api()` seam, the read/write endpoint map, SSE refresh coalescing, the deliberate
omissions, and the Svelte change checklist. The old font claim is corrected too:
fonts are embedded local assets, not a Google Fonts request.

No behaviour changed.

### 3.227 An enum-only scan ends done, not crawling (2026-12-08)

`live=false` is the enum-only scan: names are stored and nothing is probed or
crawled. The pipeline returned early after publishing its final frame but never
wrote the terminal status. The supervisor writes `crawling` before the job and
leaves the terminal state to the pipeline, so the row stayed `crawling` forever
— the dashboard showed a run that never ended and the scan could not even be
deleted, because a delete of a running scan is refused. The early return now
writes `done` before it publishes the terminal frame. Pin:
`an_enum_only_scan_ends_done_not_crawling`.

Found by the ported stress rig, which now drives the Rust server and a Rust
seed (`crates/jsscan-store/examples/stress_seed.rs`) instead of the deleted Go
pair. The API suite is 119/119.

### 3.228 Nuclei is visible and cancellable, and a post-crawl resume does not re-crawl (2026-12-08)

**Nuclei progress.** The pass published nothing while it ran, so the dashboard
kept showing the last crawl message at 5% for the whole stage. The pipeline now
emits a start frame, a heartbeat every 15 s while the pass runs, and a finish
frame with the finding count (`with_heartbeat`, pinned by
`a_silent_stage_emits_heartbeat_frames`).

**Nuclei cancellation.** `run_nuclei_pass` built its own `RunControl` with a
fresh cancel flag, so the operator's Stop never reached the nuclei watchdog:
the page said `stopping` and template groups kept spawning. The pass now takes
the scan's own cancel token, so Stop kills the process group.

**Post-crawl resume.** A stop during nuclei (or any later pass) was stored as
`stopped_stage=crawling`, so Resume re-entered the crawl from the stored alive
hosts and re-fetched everything, even though the crawl had completed and its
frontier was deliberately cleared. The post-crawl passes now mark the row
`post-crawl` (and the last boundary cannot be overwritten by `done`); the resume
handler keeps that marker only for a resume and clears it for a rescan, and the
pipeline consumes it: robots and seeds are not requested, the crawl loop runs
empty, and the independent passes (nuclei, route verification, secret
verification, auth diff, WS probe, evidence) run over the stored rows. Pin:
`a_post_crawl_resume_does_not_crawl_again` (runner 113, server 199).



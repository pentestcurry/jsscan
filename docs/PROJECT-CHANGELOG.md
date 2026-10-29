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
bound query, and one-character names are never parameters (the r/e/t/n top of the old
list). The endpoint-aware key also exposed a real bug: the AST matched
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
  the rest of `data/`.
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

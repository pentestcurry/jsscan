# State of play — what is built, what is weak in it, and what is left

*Written 2026-10-22, after the gap-closing batch (changelog §3.63–§3.65).*

This file exists because the answers to "what does the scanner do?" and "what does it
still not do?" were spread across `AGENTS.md` (per-batch behaviours), `docs/PROJECT-CHANGELOG.md`
(history), `research/19-the-build-plan.md` (the sequence) and eighteen research notes. This
is the one page that holds all three answers in one place.

**Sources of truth, in order of precedence:**

| Question | Read |
| --- | --- |
| What is the code allowed to do / not regress? | `AGENTS.md` |
| When was it built and why that way? | `docs/PROJECT-CHANGELOG.md` |
| What was measured, and what did it cost? | `research/01`–`research/19` |
| What is the build sequence? | `research/19-the-build-plan.md` |
| What is true *now*? | this file |

Every claim below was checked against the code at the commit named at the bottom. Where a
number appears, it is a measurement from the research notes, not an estimate — and where
the research gives no number, this file says so.

---

## 1. What is implemented

23 internal packages, 3 commands (`cmd/enum`, `cmd/serve`, `cmd/triage`), plus the Pi
harness extension. The pipeline is **enumerate → live probe → crawl (which ends with the
nuclei pass) → done**, with three things that are *not* stages because they leave the
crawl's rate limiter behind: the differential replay, evidence collection, and the render
pass.

### 1.1 Enumeration — `internal/enum`, `brute`, `dns`

| Capability | State |
| --- | --- |
| Passive sources | crt.sh, certspotter, RapidDNS, urlscan, Common Crawl, Wayback (retired at enum level) |
| External tools | subfinder, findomain, amass, assetfinder, and the rest of the registry |
| Recommended default set | `RecommendedPassiveSources` + `RecommendedTools`; each exclusion in those lists is a measured failure rate |
| Bruteforce / permutations | `internal/brute`, with env/version tokens |
| Wildcard detection | fingerprint profile + live probe, both hashing `enum.WildcardBodyCap` (4 KiB) |
| Fabrication filter | resolves all-digit-label candidates and drops only on authoritative NXDOMAIN; every drop counted and named in a warning |
| Source health | `Store.SourceReliability` from the last 20 scans; a source contributing far less than its best earlier run is named |
| DNS record pivots | TXT/MX/NS/SOA/CAA record collection (`internal/dns`) |

### 1.2 Live probing — `internal/live`, `tls`, `netguard`

HTTP/HTTPS probe with tech hints, takeover detection against a fingerprint DB, TLS
inspection (JA3/JA3S, certificate), port sweep with a `deep` mode, and dangling-CNAME
verdicts. Every request goes through `netguard.DialContext`, which resolves and rejects
non-public addresses before dialling the resolved IP.

### 1.3 Crawl — `internal/crawl`

| Capability | State |
| --- | --- |
| Mode | **one mode: unlimited.** `crawl.ModeMax` with `Unlimited` — request, duration, depth, per-host, data-file, external-script, body-budget and route-candidate ceilings all lifted. Rate limit and per-host delay stay |
| Discovery | robots → sitemap → page links → scripts → webpack/vite chunks → Next chunks → source maps → original sources → hydration JSON → webpack chunk map |
| Route extraction | jsluice AST (cgo) or a regex fallback (no-cgo, warns at crawl start) |
| Route verification | soft-404 check in every mode, bounded by its own caps; `ws-discovery` rows excluded |
| Parameters | query, body (key tree), GraphQL, path — with verb and endpoint where the AST shows them |
| Source maps | provenance: a finding carries the original file, and an off-host name is refused |
| Config probe | 39 static paths per host, cap 40/host and 600/run, `config-probe` source |
| Secrets in the crawl | typed detectors on response headers (cookies excluded), full detectors on bodies, decode pass, AST labels |
| Re-crawl | re-traverses: URL→body-hash pairs, so entry points are re-fetched and only changed bodies re-analysed |
| Resume | refuses already-fetched URLs **and restores the pending frontier saved on stop** (`crawl_frontier_json`), so the discovered-but-unfetched URLs continue (§3.70); the progress bar is per-run because an unlimited crawl has no known total |
| Politeness | token-bucket rate limiter, per-host pacing that only ever slows, `Retry-After` honoured, 403-after-200 treated as a WAF engaging |

### 1.4 Secrets — `internal/secrets`

**120 detector types · 165 bench rows (93 true / 72 noise) · precision 1.0000 / recall 1.0000 · 43 read-only verifiers.**

Five tiers of detection: prefix-shaped provider keys, keyword-anchored families, generic
shapes, the unnamed entropy family, and the context tier. Plus a decode pass (`+` chains,
`String.fromCharCode`, `\x`/`\u`, `unescape`, `decodeURIComponent`), base64 unwrapping,
AST-derived value labels, and a discipline suite that fails the build when a detector ships
without a validator, a bench row, a pinned test and a stated verifier status.

### 1.5 Signals and findings — `internal/signals`

Missing security headers, cookie flags, WAF fingerprinting, leak-file classification,
OpenAPI parsing, JWT structure, and JS heuristics (DOM sinks, postMessage, prototype
pollution) with a runtime-plumbing demote. The estate rollup is computed server-side and
`delta` findings inherit the underlying secret's severity.

### 1.6 Active testing — `internal/crawl/authdiff.go`

Verified routes are replayed authenticated vs a second identity, `potential_bac` rows
persist, and the identifier is mutated (path first, body second) to distinguish a confirmed
`confirmed_idor` from an open endpoint. Body payloads are built from the extraction's own
key tree, so a validating endpoint answers instead of returning 400. Coverage and the
second identity are both reported.

### 1.7 Evidence — `internal/evidence`

OpenAPI discovery (root → Swagger UI → initializer → document, redirects only within the
host, every distinct spec per host), a Wayback **index** query, optional Cert Spotter /
RapidDNS / urlscan / Common Crawl adapters, and an explicit verifier (GET/HEAD/OPTIONS only,
1 req/s, netguard-pinned, scope-filtered, templates skipped). Collection is an operator
action, never a scan stage.

### 1.8 Authorization — `internal/vdp`, `harnesspolicy`

security.txt → policy pages (markdown twin preferred) → platform scope dumps + disclose.io
→ own-site probe, with the verdict `platform/own/none/unknown` — where `unknown` is never
phrased as "no programme found". `DeriveHostScope` turns the record into host scope and the
live stage **excludes out-of-scope hosts before any request**, additively, with no scan
option to switch it off. Out-of-scope environment categories (`uat`, `dev`, `staging`, …)
become DNS-label rules.

### 1.9 Render — `internal/render`

A headless Chrome/Chromium out of process (`--dump-dom`, no new dependency), with the host
pinned through `netguard.Resolve` + `--host-resolver-rules`, a process-group kill, an 8 MiB
output cap and a 20 s default deadline. `crawl.LinksFromHTML` is the crawler's own
extractor, so a rendered DOM's scripts and links become `source='render'` rows the normal
crawl reads.

### 1.10 Pipeline, storage and dashboard — `internal/platform`, `cmd/serve`

Runner state machine, SQLite store (WAL on DrvFS, sidecar recovery, expression indexes for
the scope joins), `BatchWriter`, SSE + JSONL hubs, scheduling with pause/resume, exports
(json/urls/js/routes/routes-verified/secrets-values/evidence), and the loopback dashboard
(`127.0.0.1:8080`) whose SPA is embedded at build time. The heavy readers take a context
(`GetScanContext`, `GetScanSummaryContext`, `GetURLPageByHostContext`).

### 1.11 Agent harness — `.pi/extensions/jsscan`, `harness/`

Nine tools: eight read-only (`scans_list`, `scans_get`, `findings`, `secrets`, `urls`,
`params`, `vdp`, `evidence`) and one write (`scan_start`). The write needs three
independent locks: `allow_scan_start` in the loaded policy, an operator-armed window, and
the domain inside the loaded scope. The policy file is re-hashed on every tool call, and the
agent cannot write it.

---

## 2. Gaps in what is implemented

This is the part the changelog under-reports: every shipped piece has a known edge. These
are the edges, not the roadmap.

### 2.1 Secrets

- **The entropy family is the noise floor.** 98% of the corpus is unnamed high-entropy
  strings. They are capped (200/body) and ranked low, but the Secrets tab still opens on a
  list that is mostly them.
- **Precision is measured only on the bench.** The corpus floors are 1.0000, but the bench
  is hand-built. The generic families (`generic_api_key`, `bearer_token`, `jwt`,
  `high_entropy_string`) have no measured field precision — research 15:129 asks for one.
- **43 of 120 types have a verifier.** The rest are reported unverified by design, and the
  reason is stated in code — but "unverified" and "dead" are one column apart in the UI.
- **Publishable keys are labelled, not gated.** `note.go` appends "designed for the
  browser, not a server secret" and still emits the finding. Research 01:93 wants a deny
  list matched *before* reporting.
- **Context findings carry no evidence.** The keyword that fired and the AST label that
  justified the rule are not stored; the row carries `confidence: medium` and nothing else
  (research 09:120).
- **Long credentials are invisible to the context rule** — its value window stops at 40
  characters, so a 43-char `CFPAT-`, a 66-char `SG.`, a 64-char Supabase `service_role` and
  every JWT never match it (research 09:50).
- **Labels improve precision, not recall** — 39% of candidates stay unlabelled because the
  bundle is minified (research 08:106).
- **`openai_api_key` is a documented exemption**: the shape has never been checked against a
  genuinely issued key.

### 2.2 Crawl

- **No JS execution in any stage.** The render pass is an operator action over ten hosts; it
  discovers URLs and hands them back. Nothing renders during a scan.
- **EXPR templates are discarded.** `jsroutes.go:129` rejects any candidate containing the
  concatenation placeholder, so every `/api/v1/${id}/orders` built from a variable is lost —
  and the route verifier's EXPR-hydration branch is dead code as a result.
- **Service workers and Workers are never followed** — no `serviceWorker`, `importScripts`
  or `new Worker` handling anywhere in the package.
- **A JS body fetched as a route is never analysed** — the service-worker file is fetched and
  verified but `scanJS` is not called on it.
- **`.wasm` is parsed by nothing** — a fetched module is treated as a non-text asset.
- **Source-map `names[]` is parsed and unused**, so the AST sees minified identifiers even
  when the map carries the originals.
- **Original sources are enqueued but yield nothing** — `webpack://` names are skipped and
  reachable ones 404 (research 11:338). The ~70% binding rate depends on this.
- **The config probe is 39 static paths**, all config-shaped: no `.git/`, no `.npmrc`, no
  `.aws/`, no `terraform.tfstate`, no backups, no CI files, no `swagger.json`.
- **The probe budget doesn't fit more paths** — 40/host and 600/run, and the list is already
  39.
- **Unlimited has no stopping condition.** An unlimited crawl ends when its frontier runs
  out; a site with an unbounded URL space needs the operator's Stop.
- **`fetch_external_scripts` is off by default**, so third-party bundles are only read when
  asked for.

### 2.3 Active testing

- **The two-real-roles IDOR case cannot run without a second identity.** With none supplied,
  the replay compares against an anonymous client — which finds a missing check, not one
  user reaching another's data. The coverage note now says so.
- **The verb is absent on almost every route** (`Method` is empty on 99.8% of route rows per
  research 13:193), so a POST-only endpoint is replayed as GET and reads as "not BAC".
- **One identifier mutation per route.** A 2xx on the mutated request is one bit of
  evidence; it is not a proof that another user's object leaked.
- **Body replay needs the extraction to have seen the body.** A shape that does not parse
  falls back to `{}`, and an endpoint with no extracted body gets the old behaviour.

### 2.4 Evidence

- **Archived bodies are never fetched.** `staticPrefixRe` (`wayback.go:174`) rejects exactly
  the paths that hold bundles — measured at 52% of index rows discarded and 16 bundle
  versions invisible on the reference host.
- **The index limit is spent before filtering**, and `collapse=urlkey` keeps the *oldest*
  capture — so a credential added later is invisible.
- **The mimetype is stored in `Title`**, and the dashboard renders `text/javascript` as a page
  title.
- **Scoped-out by construction**: the scan's scope filter refuses every archived URL, so
  archive reads would need their own client, budget and egress decision.
- **The archive host cap limits nothing** today, because archives are never read.

### 2.5 Render

- **No dashboard button.** The endpoint exists (`POST /api/scans/{id}/render`); an operator
  has to call it.
- **No scan auth is passed to the browser**, so an authenticated page renders as anonymous.
- **The browser fetches subresources** (images, fonts, third-party scripts) at a rate the
  crawl's limiter never sees. That is why it is capped at ten hosts and kept off the scan.
- **It discovers, it does not analyse** — the rendered code itself is not scanned in place;
  only the URLs it names go back through the crawl.

### 2.6 Platform, storage, dashboard

- **One database connection** (`SetMaxOpenConns(1)`). Reads are now cancellable, but a
  long read still queues every other reader and writer behind it. §3.68 removed the
  repeated work that made this bite during a crawl — progress writes are coalesced to
  1/s, the UI coalesces its SSE-driven refreshes to one per 4 s (and stops re-reading
  the scan on route-candidate frames), the SSE connect reads `ScanProgress` instead of
  the shell, the URI page reads host *status* rather than host rows, and the URL kind
  filters have an expression index. The connection itself is unchanged: a genuinely long
  read still head-of-line blocks, which is why the next structural step (WAL concurrent
  readers) is still an open decision, not a shipped change.
- **A running status is not liveness.** `progress_at` is written with every persisted
  progress frame; the dashboard says `no progress Nm` after 10 minutes and links
  `GET /api/debug/goroutines`. A crawl can wedge in a call the context cancel never
  reaches, so a stop can answer `stopping` and change nothing (measured on sprinto.com:
  ~25 min at `crawling 5%`, ~1 core, 3.5 GB RSS, no writes, no target traffic). The
  remedy is the goroutine dump plus a dashboard restart — startup reconciliation marks
  the scan `stopped` (§3.69). There is deliberately no auto-kill: unlimited route
  verification can legitimately emit nothing for a long time.
- **The public store methods stay context-free** and pass `context.Background()`, so a
  background read cannot be cancelled by anything but its own completion.
- **~~The scan payload still ships `secrets` and `params` arrays.~~ Fixed in §3.66** — the
  scan-open read is a shell now, and the rows travel through `/secrets` and `/params?all=1`.
- **~~Every crawl-stage secret insert failed at prepare time since the 2026-10-22 build.~~
  Fixed in §3.67 (2026-10-23).** The one-row-per-value rebuild reshaped `scan_secrets` to a
  3-column PK and missed the batch writer's `ON CONFLICT … source_url` clause (fits no
  unique constraint) — scans after that build stored zero crawl secrets, and the failure
  was silent end-to-end (flush error discarded, slices cleared before the error, Close
  closed before flushing). Fixed, pinned by `TestBatchWriterPersistsSecrets`; the streams
  also stopped opening on the heavy summary read (`GetScanSummary` fills the row tables —
  it hung a stream connect 10–30+ s, 0 bytes): they read the shell and tick with
  `ScanExists` now. The ~5,676 sprinto.com secrets held in crawler memory when the build
  was broken were lost with its stop — unrecoverable by design of that build; content on
  unchanged pages returns only in a fresh scan (§3.57's body-hash skip).
- **Header findings are per-URL** — 122,795 rows for 10,743 facts.
- **No per-file truncation warning** when the 8 MiB JS or 1 MiB response cap bites.
- **A merged summary describes one estate** only because the counters are recomputed; the
  underlying rows still accumulate across rescans.

### 2.7 Harness

- **Eight of the nine Pi tools are read-only; the one write is a scan start.** No tool can
  stop, delete or mutate a scan.
- **The local model cannot be trusted with verdicts** — `harness/tools/model-battery.py`
  measured every tool-calling model over-claiming "confirmed" for a placeholder. The default
  is the model that judged well and *cannot emit tool calls*, which is a deliberate trade.
- **A slow read looks like a wedge** — the heavy dashboard path is minutes-slow on a cold
  page cache, and the harness answers with a 120 s timeout and one retry.

---

## 3. What is left to do

Ordered by measured yield, not by novelty. Each item names the research note that priced it,
and "no number" means the research declined to invent one.

### Tier A — the two highest measured yields

**A1. Expand the config probe to credential-bearing paths.**
Today: 39 static config-shaped paths. Research 02 catalogues the missing classes, and the
`.git` one is externally measured at 3.5M hosts → **28,000 exposed repos → 400 AWS keys, 107
Stripe keys, 123 OpenAI keys** (`research/02:122`). Missing: `.git/config`, `.git/HEAD`,
`.git/logs/HEAD`, `packed-refs`, `.npmrc`, `.netrc`, `.pypirc`, `.htpasswd`, `.aws/credentials`,
`.kube/config`, `terraform.tfstate`, the `.env.bak/.old/.save` variants, `swagger.json`,
`/actuator/env` + `heapdump`, backup/sql/zip archives, `error_log`/`debug.log`, CI configs,
and the Next.js `.next/*` manifests.
*Prerequisite*: the budget. 30 more paths do not fit 40/host — research 02:462 asks for
framework-conditional sets rather than a longer flat list (`research/02:462`).

**A2. Fetch and scan archived bodies.**
Remove the `staticPrefixRe` discard at `wayback.go:174` for `text/javascript`,
`application/json` and `application/octet-stream`, then scan with the existing engine.
Measured on the reference host: **52% of index rows discarded, 16 distinct bundle versions
invisible, a 47% larger corpus** (`research/06:147`). It is the only source in the corpus
that still holds credentials the target has rotated. Needs: a split endpoint/bundle budget,
`collapse=digest` plus `timestamp,digest`, a `wayback-archive` source label, the mimetype in
its own column (a migration), and a public-archive client that is not the target client
(`research/06:148`–`06:152`).

### Tier B — precision infrastructure (every Tier E detector needs it)

**B1. A public-by-design deny list matched before reporting.** 26 named values — Stripe
`pk_`, Firebase config, Sentry DSN, Supabase publishable, Clerk `pk_`, Algolia search-only,
Mapbox `pk.`, Google OAuth client id, Twilio AC SID, Segment write key, GA4, PostHog `phc_`,
… (`research/03:171`). Today these are labelled, not gated.

**B2. An id-not-secret allowlist.** gitleaks' ~1,000-entry stopword list plus
detect-secrets' `is_likely_id_string` (`research/03:227`, `:287`) — research 03 calls this
"the single highest-leverage artefact for a bundle scanner".

**B3. Let the AST label drive the context rule.** Lift the 40-character value window,
require the label rather than the keyword, demote length to a scoring input, add
`passphrase`/`privateKey`, and allow member-expression adjacency
(`research/09:50`–`:99`). The label pass now exists, so the dependency is met. Cheap first
step: one histogram over the estate's 792 credential-shaped candidates to price the recall
(`research/09:101`).

### Tier C — parsed and thrown away

| # | Item | Cost the research gives |
| --- | --- | --- |
| C1 | Carry jsluice's `Headers` + `ContentType` onto the param row | ~20 lines (`research/10:53`) |
| C2 | Add `KindHash` and `KindDate` to the value classifier | two regexes (`research/16:75`) |
| C3 | Follow `serviceWorker.register()`, `new Worker()`, `importScripts()` | "two-line fix" (`research/10:62`) |
| C4 | Keep `EXPR` route templates instead of discarding them (`jsroutes.go:129`) | "one branch" (`research/05:657`) |
| C5 | Analyse a route response whose body is JavaScript | one `scanJS` call (`research/10:63`) |
| C6 | Scan `.wasm` bodies (magic bytes → strings → URL/host/IP) | "~50 lines, the cheapest unclaimed win" (`research/05:661`) |
| C7 | Use the source map's `names[]` for original identifiers | part of the source-map story (`research/05:638`) |
| C8 | Make original sources reachable (`webpack://`, 404 fallbacks) | precondition for ~70% binding (`research/11:338`) |
| C9 | Read jsluice's `match.Method` so replayed routes carry a real verb | 99.8% of route rows lack it (`research/13:193`) |
| C10 | Bind the method to the endpoint: `scan_params` key needs `endpoint` | a migration (`research/11:164`) |
| C11 | Recover `gql` operations + detect persisted-query hashes | one tree-sitter query (`research/10:58`) |

### Tier D — payload and report cost, fully measured

**~~D1. Page `secrets` and `params` out of the scan payload.~~ Resolved in §3.66 (2026-10-23).**
The scan-open read (`GetScanShellContext`) is a shell: summary, scope, names, hosts, nuclei
rows and the secret rollup (now with `by_severity` + `policy_known`) — no `Secrets`, no
`Params` arrays. Rows travel through `GET /api/scans/{id}/secrets` (values verbatim) and
`GET /api/scans/{id}/params?all=1` when the tab opens, and the UI lazy-loads both with a
loading line, keeping every client-side filter. Measured on the 44,363-param/2,142-secret
scan: payload 28.2 MB → 11.0 MB, warm open 3.6–4.7 s → 0.61 s; history 30 ms. What remains in
the payload is the next lever: `hosts` (4.4 MB) + `names` (3.1 MB) on a 38,040-name estate.

**D2. Store header findings per host, not per URL.** 122,795 rows → 10,743 facts, 91%
repetition (`research/12:118`), and the report reads "154 hosts missing a security header"
instead of "1,758 findings" (`research/12:122`).

### Tier E — catalogue growth

**E1. The AI long tail.** `deepseek_api_key` (keyword-anchored; 113,000 keys in the wild),
`cohere_api_key` (no public shape), `vercel_api_key` (must not match `prj_` ids), `mistral`,
plus `openai` `sk-admin-`/`sk-svcacct-`, the `AA` suffix on `anthropic`, and
`huggingface` `api_org_` (`research/17:50`–`:52`, `research/15:131`).

**E2. The browser-plausible provider subset.** 114 of gitleaks' 150 providers are uncovered
(846 from trufflehog). Research 01 splits them into Class A (client-side plausible — worth
adding), Class B (server-side/CI — a different scanner's job), Class C (publishable —
belongs in the B1 deny list) (`research/01:65`).

### Tier F — verifier coverage

**F1. 43 of 120 types are verified.** The named next candidates, each with a documented
endpoint: okta, auth0, clerk, firebase (`accounts:lookup`), pagerduty, grafana, posthog,
airtable, circleci, dockerhub, npm (`research/01:124`). The discipline rule already requires
every new detector to state its verifier status.

---

## 4. Not done — and why, honestly separated

The earlier version of this section put ten items in one bucket called "deliberately not
doing" and six in another called "blocked". Both were wrong: they mixed three different
kinds of thing, and two of the entries were simply incorrect. This is the honest split.

### 4a. Cannot be done safely (no version of these belongs in an authorised scanner)

| Item | Why |
| --- | --- |
| Firing a webhook to verify it | its only probe is a POST — a write into a third party's channel. Report the exposure instead (`research/03:376`) |
| Verifying passwords, session cookies, or anything whose only path is state-changing | `research/03:383` |
| Chaining a found credential into further credential hunting | `research/03:379` — and it is outside the authorisation the scan runs under |
| Running target code in-process to evaluate a rotation checksum | CVE-2026-76819 is the precedent; a ~60-line evaluator does the job (`research/05:390`) |

### 4b. Needs an input only the operator has

| Item | What unblocks it |
| --- | --- |
| The two-real-roles IDOR case | a second low-privilege identity in the panel's **Secondary / Low-Priv Auth** field. The scan now states when it is missing — it does not silently report "no BAC" |
| Archive.org bodies inside a scan | a scope/egress decision. An archive URL is outside the scan's scope by construction, so this needs the operator to say archive.org is in scope — or to accept a separate, clearly-labelled client (`research/06:109`) |
| A second passive-DNS source | a keyed provider; SecurityTrails' free tier closed ~2024, Censys allows 100 lookups/month (`research/04:297`) |
| Per-detector *field* precision | human triage labels. The bench measures the corpus, not the field (`research/03:278`). The Pi harness could label a sample to make a first estimate — that needs an operator-run session, not a code change |
| Validating `openai_api_key`'s shape | one genuinely issued key. **The format itself is not blocked** — see E1: `sk-admin-` and `sk-svcacct-` are in the public catalogue and can be added now |

### 4c. A judgement call the operator can overrule

These are research *recommendations*, not impossibilities. Each is a real piece of work;
none is scheduled because the research argued its value is low or its cost is high. Any of
them can be promoted into the Tier list above.

| Not scheduled | The argument against | Cost to overturn |
| --- | --- | --- |
| Control-flow-flattening / dead-code deobfuscation, JSFuck decoding | no measured yield; the deterministic four-step deobfuscation is the bounded alternative (`research/05:380`) | a subsystem, not a task |
| **DOM-XSS coverage** | *this entry was wrong in the earlier version.* The objection was to in-process JS (`happy-dom`, CVE-2025-61927); the **out-of-process render pass now removes that objection**. SWIPE measures 15% more DOM-XSS findings with a browser (`research/05:621`) | **openable now**: render a page, drive the sinks the JS heuristics already flag, observe. Unmeasured on our estate |
| A local LLM classifier tier | F1 0.9852 measured, but a 7B model is a large dependency for a Go scanner — and it would read every credential we find (`research/03:318`) | a dependency + a privacy decision for the operator |
| Server-side / CI credentials, internal repos, Docker registries | a different scanner's job (`research/01:84`, `research/15:133`) | a product-scope change |
| Leaks outside code (Slack, Jira, Confluence) | 28% of leaks, explicitly out of product scope (`research/15:127`) | a product-scope change |
| A headless browser *inside* a scan | a different attack surface, and it fetches subresources the limiter cannot see (CVE-2026-76819, CVE-2025-61927) | possible as an explicit scan flag; the operator action exists today instead |

**The correction this section owes:** DOM-XSS was listed as closed for a reason the render
stage has since removed, and `openai_api_key` was listed as blocked when only its *validation*
is blocked. Both are fixed above.

---

## 5. How to check this file is still true

```bash
# the registry and the bench floor
CGO_ENABLED=0 go test ./internal/secrets/ -run TestSelfBenchCorpus -v   # rows=165, precision=1.0000

# the detector count and verifier count
grep -ho 'typeName:[[:space:]]*"[a-z0-9_]*"' internal/secrets/*.go | sort -u | wc -l   # 120
awk '/verifiableTypes = map/,/^}/' internal/secrets/verify.go | grep -c ': *true'     # 43

# the config-probe list
grep -c '^\t"/' internal/crawl/config_probe.go                                        # 39
grep -n 'maxConfigProbesPerHost' internal/crawl/config_probe.go                       # 40

# the gaps this file calls open
grep -n 'staticPrefixRe' internal/evidence/wayback.go                                 # still rejects
grep -rn 'serviceWorker\|importScripts' internal/crawl/                               # no matches
grep -rn 'KindHash\|KindDate' internal/crawl/                                         # no matches
grep -rn 'deepseek_api_key\|cohere_api_key\|vercel_api_key' internal/secrets/         # no matches
grep -n 'Secrets \[\]SecretRow\|Params \[\]ParamRow' internal/platform/types.go        # in types, not in the shell read
curl -s http://127.0.0.1:8080/api/scans/<id> | grep -c '"secrets":\[' || true             # shell: 0 rows
curl -s http://127.0.0.1:8080/api/scans/<id>/secrets | head -c 300                        # rows verbatim
curl -s 'http://127.0.0.1:8080/api/scans/<id>/params?all=1' | head -c 300                 # whole set
go test ./internal/platform -run 'TestGetScanShellDropsDataRows|TestSecretVerdictCounts|TestGetAllParamsMatchesPayloadRows' -v
go test ./cmd/serve -run TestShellPayloadAndRowEndpoints -v

# both builds
CGO_ENABLED=0 go test ./... && go test ./...
```

**Last verified:** `043addb` (docs) on top of `9ae8401` (render) — both suites green, bench
1.0000/1.0000, dashboard live at `127.0.0.1:8080`.

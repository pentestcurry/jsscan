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
| What is true in the **Rust port**, wave by wave? | `docs/RUST_PORT.md` |

Every claim below was checked against the code at the commit named at the bottom. Where a
number appears, it is a measurement from the research notes, not an estimate — and where
the research gives no number, this file says so.

---

## The Rust port (2026-10-31)

The scanner is being converted to Rust crate-by-crate; **`docs/RUST_PORT.md` is the ledger**
and reads as the port's history, one wave per commit. The state as of this section:

- **62,656 lines of Rust across 25 crates, 844 tests** against 44,977 lines of Go. Every Go
  package has a Rust crate; 61 of 61 API routes are registered (one deliberate deferral:
  `/api/debug/goroutines`, a Go runtime dump).
- **Every operator instrument passes against the Rust server**: the stress API suite 115/115
  (every route, happy and error path), the dashboard smoke, the CDP clicker 214/214 — the
  same clicker, the same rig, also green against Go — the route and mutation parity gates,
  the store round-trip, and an end-to-end scan through the server's own queue.
- **Measured**: the largest scan's 113 MB export serves in 3.3 s on release Rust against
  Go's 7.4 s; the secrets engine reproduces Go's 191-row self-bench exactly; the store's
  schema and rows match byte-for-byte on the 897 MB estate copy.
- **Still Go-only**: the crawl extras (GraphQL introspection probe, cross-host external
  scripts), form login/token refresh, the two CLIs (`cmd/enum`, `cmd/triage`), the enum
  fabrication rules, Pi model listing, the unexercised store differential, and the cutover
  itself — the launch scripts still start the Go binary, and Go remains the oracle until
  the parity gates say otherwise.
- **The Network Recon module is fully usable from Rust**: helper deployed at `bin/netprobe`
  (discovery needs `sudo setcap cap_net_raw,cap_net_admin=eip bin/netprobe` — re-apply after
  every helper rebuild), interfaces/runs/batch-delete/scan-again wired, routed scans fill
  the OS hint from SYN-reply TTLs (MAC/vendor/names are link-local only and honestly empty
  in routed mode). An improvement roadmap with the remaining priorities is
  `docs/IMPROVEMENT-ROADMAP.md`.

## VAPT hypothesis automation (2026-11-03)

The engagement pipeline now runs the loop the operator asked for:

1. **False-positive gate.** `POST /api/m/netvapt/engagements/{id}/assess` dismisses a
   hypothesis whose host, port or version evidence is gone, and resolves any finding it
   produced. Version leads must still match the observed product/version.
2. **Automatic safe testing.** Every remaining `safe`/unchecked hypothesis runs through the
   queue; the result is `confirmed`, `negative` or `inconclusive`.
3. **Findings.** `confirmed` creates an open finding, `negative` dismisses the hypothesis
   and resolves its finding, and `inconclusive` leaves it proposed.

The UI exposes this as **Assess automatically** on the engagement page. The action does not
replace the engagement authorization check.

**SMB read-only batch.** Thirteen discovery/configuration rows for port 445 are now
implemented (the netvapt pack has **38 runnable rows**, up from 24) with the `smb-readonly`
interpreter and the `smb-evidence` tool. One run collects `smb-protocols`,
`smb2-security-mode`, `smb2-capabilities`, `smb2-time`, `smb-enum-shares`,
`smb-os-discovery`, `smb-security-mode`, an anonymous `smbclient -L`, and an anonymous
`IPC$` listing. The runtime needs `smbclient` (`sudo apt install smbclient`); without it the
share and null-session rows stay inconclusive.

Live check (2026-11-03, `192.168.1.3:445`): 13 SMB checks produced **1 confirmed**
(anonymous SMB session accepted, high), **11 negative**, and **1 inconclusive** (SMB1
signing; the nmap script returned no output). Three parser false positives — admin shares,
anonymous share enumeration and share remarks — were created by the first pass and resolved
after the share-row parser fix. The false-positive gate dismissed 15 rows in the same
engagement.

**MSRPC black-box check.** Port 135 now uses anonymous `impacket-rpcdump`; the live run
returned **274 endpoint UUIDs**, host name **DAITO**, and coercion-relevant interfaces,
producing a high finding. 912 joins the VMware check. The engagement now reports per-port
coverage: **135 confirmed, 445 confirmed, 902 opaque, 912 opaque** — “opaque” means the
service exists but the anonymous probe could not obtain evidence; it is not a clean result.

**Report modes.** `GET /api/m/netvapt/engagements/{id}/report?mode=…` now produces three
Markdown reports: `findings` (scope/inventory + confirmed findings), `full` (scope,
inventory, findings, per-port coverage, devices, test cases, check audit and method chain),
and `tests` (the same technical sections without the findings section). The engagement page
links all three.

**Chain planner (2026-11-03).** `assess` now seeds follow-ups from completed results and
runs a best-first safe-method loop until no candidate remains. The first live chain:
`msrpc-rpcdump` advertised dynamic ports **49664, 49665, 49666, 49667, 49668 and 49682**;
the planner created a `dynamic-service` hypothesis for each, tested all six, and added them
to coverage and findings. Implemented rows now carry `requires`, `produces`, `unlocks`,
`reliability` and `cost`; the planner gates candidates on observed facts and ranks them by
reliability/cost. SMB MS17-010 and VMware TLS are now 40 runnable methods; both are gated by
`checked:smb-readonly` / `checked:vmware-auth-exposed` facts. On this host they ran and were
inconclusive (the NSE/TLS probes returned no decisive output), which is recorded rather than
upgraded.

**Deep assess.** The engagement page has a **Deep assess** action that runs full TCP
1–65535 (`nmap -p- -sV`) plus the top 100 UDP services, then feeds every discovered
endpoint into the chain. Live on `192.168.1.3`: 20 endpoints found; TCP added 5040, 22551,
58651 and the six dynamic RPC ports; six UDP services were `open|filtered` and recorded as
opaque, not clean. `net_ports` and `engagement_hypotheses` now carry a real `proto` column
(`tcp`/`udp`/`host`), and the coverage key is `(host, port, proto)`, so TCP and UDP on the
same port cannot merge. Existing `udp/...` hypotheses were backfilled during the migration;
the live table shows six UDP rows and fourteen TCP rows. Unnamed deep TCP ports now get a
safe NSE baseline (`deep-vuln`), and deep-derived checks are exempt from the host-service
false-positive lookup; 57621, 5040 and 58651 ran, 22551 timed out and is recorded opaque.
The six `open|filtered` UDP ports now each have `udp-vuln` recorded as opaque; no UDP port is
called clean. Command timeouts are now recorded as `done` / `inconclusive` with the timeout as
evidence, so a silent service is opaque rather than an execution error. The Findings tab now
separates 4 actionable findings from 22 grouped observations and lists 4 unidentified TCP
services as unresolved; raw evidence is collapsed and each finding shows its endpoint/check.
Finding rows now persist `kind`, port/proto/service, check id, confidence and summary; the API,
UI and all three report modes use the same 4-finding / 22-observation split. Unnamed TCP ports
get a read-only banner/HTTP/HTTPS/TLS probe; `58651` is now identified as `spotify`, leaving
`5040`, `22551` and `57621` unresolved. The unresolved table now shows the last probe result
and the next action (owner confirmation or a credentialed probe). A completed check's
`service_hint` now seeds its own follow-up: the Spotify identification unlocked `http-headers`,
which found five missing security headers (low) on `58651`. The catalog now has 44
implemented/runnable methods after adding generic baselines for 25 SMTP, 53 DNS, 111 rpcbind
and 389 LDAP; the 1,580 manual scenario rows remain manual because none had tools/interpreter.
The knowledge routes are registered and report `valid: true`, now 46 runnable after adding
`ntp-info` and `snmp-public`. The NTP probe on `123/udp` timed out and is recorded opaque;
SNMP is not open on this host. Unresolved ports show unconfirmed common-use hints (5040
WDS/CDPSvc, 57621 Spotify Connect, 22551 dynamic RPC) without turning them into findings.
Deep scans now reconcile absent ports only when the new result is non-empty; a timed-out scan
does not erase evidence. Current caveat: `192.168.1.3` now filters all 14 TCP ports in a direct
scan, and the full deep scan times out, so the existing coverage is stale rather than resolved.
On the new `192.168.29.97` engagement, local listener attribution identifies `5040` CDPSvc,
`22551` Action1 Agent, `57621/58651` Spotify, `902/912` VMware Auth and the Windows RPC range;
Action1 is bound on every interface and is called out for firewall/version review. The six
`dynamic-rpc` coverage rows are the endpoint mapper's dynamic ports; the coverage table now
shows their local owners (lsass, wininit, Task Scheduler, Event Log, spoolsv, services) and the
unresolved table uses runtime owners instead of hardcoded port hints.

---

## Baseline (2026-10-23, Wave 0)

**Suites and smoke.** `CGO_ENABLED=0 go test ./...` (Windows) green; `CGO_ENABLED=1 go
test ./...` (WSL) green after the extractor tests were corrected; `go vet ./...` clean;
`node harness/tests/dashboard-smoke.mjs` passed (launch, history, agent, scan, TLS, Nuclei,
Parameters, Secrets; severity chip filters; no unhandled rejections).

**Store snapshot.** `data/backups/scans-baseline-20261023.db`, `PRAGMA integrity_check` =
`ok`, sha256 `427cd5c7d6cb06f4f4d0fd53836ecc56d1da54b7fb42a09bd6eb7865b38f900d`.

**Corpus metrics** (`python3 research/tools/corpus_metrics.py --top 10`), by typed values
per 1,000 URLs:

| scan | domain | urls | secret rows | distinct | typed | /1k | bound% | hdr rows | facts | repeat% |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| e0b7dc7ac5d7 | sketch.com | 476 | 276 | 276 | 261 | 548.32 | 13.6 | 784 | 231 | 70.5 |
| fed59ca8fade | nokia.com | 9,516 | 2,142 | 2,142 | 835 | 87.75 | 0.0 | 1,399 | 341 | 75.6 |
| 0739a587e263 | salesforce.com | 1,343 | 160 | 160 | 43 | 32.02 | 0.0 | 733 | 131 | 82.1 |
| 3eed9d930e8a | airship.com | 4,403 | 617 | 617 | 66 | 14.99 | 0.0 | 2,420 | 255 | 89.5 |
| 930b3246ddcd | freshworks.com | 8,781 | 957 | 957 | 115 | 13.10 | 0.9 | 3,219 | 725 | 77.5 |
| 9ea9461951d8 | auspost.com.au | 2,424 | 4,294 | 4,294 | 31 | 12.79 | 0.5 | 2,667 | 804 | 69.9 |
| ae6d903408c0 | sprinto.com | 5,277 | 2,099 | 2,099 | 65 | 12.32 | 5.8 | 5,184 | 96 | 98.1 |
| add7be2b9d2b | upstox.com | 5,258 | 586 | 585 | 59 | 11.22 | 0.0 | 0 | 0 | 0.0 |
| 8ff018912865 | einride.tech | 2,937 | 594 | 594 | 30 | 10.21 | 4.6 | 4,874 | 115 | 97.6 |
| 289d53768e2d | razorpay.com | 3,303 | 562 | 560 | 29 | 8.78 | 2.8 | 1,754 | 459 | 73.8 |

**How to read it.** `repeat%` is the share of header rows that say the same fact again:
sprinto 98.1% and einride 97.6% are the counting problem the §3.73 sink fix addresses for
new crawls; the existing rows are not merged yet. `bound%` is low on minified estates —
the AST binding plus source-map originals are the lever. Typed values per 1,000 URLs is the
yield metric the plan watches.

**Not done at the baseline:** Wave 0.1 (the commit split — the tree still mixes earlier
sessions), and Waves 4–7.

---

## 1. What is implemented

Rust since the cutover (`crates/`, §0 above): the server binary is `jsscan-server`, the
agent is the in-process direct-Ollama loop (`harness/README.md`), and the Go tree is
history. The pipeline is **enumerate → live probe → crawl → done**, with the nuclei pass
parked by default (off in the Launch form and for agent-started scans; when enabled it
is hard-bounded to a 10-minute stage timeout even under unlimited), plus three things
that are *not* stages because they leave the crawl's rate limiter behind: the
differential replay, evidence collection, and the render pass.

Coverage defaults measured on upstox.com (2026-12-06, changelog §3.222–§3.223):
unlimited, third-party JS, archived bundles and verify-secrets start on; stall pages
default 50 and seed-root visits never count toward the stall streak (bare API roots
were tripping the gate before productive hosts were fetched — only 42 of 120 alive
hosts produced URLs). Route verification still does not exist as a stage: all mined
routes remain `unverified` candidates. Hosts whose roots are bare (401/404/530) are
seeded but yield nothing; distinct-host URL coverage is the known remaining gap.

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

HTTP/HTTPS probe with tech hints, takeover detection against a revisioned fingerprint DB
(a system-resolver NXDOMAIN is confirmed by a two-resolver DoH quorum; unknown is never
dangling), TLS
inspection (wire JA4S, honest client-config and ServerHello hashes, certificate, ECH
presence from the HTTPS RR), port
sweep with a `deep` mode, and dangling-CNAME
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
| GraphQL | GET `{__typename}` → one-request APQ → full `__schema` only after the endpoint is fingerprinted; bounded typo suggestions |
| Source maps | provenance: a finding carries the original file, and an off-host name is refused |
| Config probe | 47 base paths (39 config + `/graphql`/`/graphiql` + 6 agentic files) at seed time + fingerprint-selected git/spring/frontend/devserver/graphql sets after the root response; 64/host, 600/run, `config-probe` source |
| Module binding | one-hop export→import rows in `scan_module_exports`; same-host, `.js/.ts/.tsx/.jsx/.mjs/.cjs` and `/index.*` candidates |
| Secrets in the crawl | typed detectors on response headers (cookies excluded), full detectors on bodies, decode pass, AST labels |
| Re-crawl | re-traverses: URL→body-hash pairs, so entry points are re-fetched and only changed bodies re-analysed |
| Resume | refuses already-fetched URLs **and restores the pending frontier saved on stop** (`crawl_frontier_json`), so the discovered-but-unfetched URLs continue (§3.70); the progress bar is per-run because an unlimited crawl has no known total |
| Politeness | token-bucket rate limiter, per-host pacing that only ever slows, `Retry-After` honoured, 403-after-200 treated as a WAF engaging |

### 1.4 Secrets — `internal/secrets`

**139 detector types · 222 bench rows · precision 1.0000 / recall 1.0000 · 63 read-only verifiers.** `jsscan-triage registry` prints these from the code.

Five tiers of detection: prefix-shaped provider keys, keyword-anchored families, generic
shapes, the unnamed entropy family, and the context tier. Plus a decode pass (`+` chains,
`String.fromCharCode`, `\x`/`\u`, `unescape`, `decodeURIComponent`), base64 unwrapping,
AST-derived value labels, and a discipline suite that fails the build when a detector ships
without a validator, a bench row, a pinned test and a stated verifier status.

### 1.5 Signals and findings — `internal/signals`

Missing security headers, cookie flags, WAF fingerprinting, leak-file classification,
OpenAPI parsing, JWT structure, and JS heuristics (DOM sinks — innerHTML/eval plus
jQuery markup, attribute and navigation classes, all runtime-demoted — postMessage, prototype
pollution) with a runtime-plumbing demote. The estate rollup is computed server-side and
`delta` findings inherit the underlying secret's severity.

### 1.6 Active testing — `internal/crawl/authdiff.go`

The `confirm_signals` pass also probes CVE-2025-29927 on Next.js-fingerprinted hosts
(baseline vs `x-middleware-subrequest: middleware`, only a 401/403→2xx change is a
finding, 10 routes/run) and classifies a matched 2xx pair whose bodies are both status
pages as a status-page match rather than `potential_bac` (§3.97).

Verified routes are replayed authenticated vs a second identity, `potential_bac` rows
persist, and the identifier is mutated (path first, body second) to distinguish a confirmed
`confirmed_idor` from an open endpoint. Body payloads are built from the extraction's own
key tree, so a validating endpoint answers instead of returning 400. Coverage and the
second identity are both reported.

### 1.7 Evidence — `internal/evidence`

The off-by-default `archived-bundles` source lists JS/JSON captures through CDX and
fetches replay bodies with the dedicated `jsscan-archive/1.0` client under body/byte
budgets (§3.100). With the scan option `archived_bundles`, the crawl feeds each body
through `crawl.AnalyzeJSBody` — the extracted scanJS core — so routes, parameters,
secrets and findings use the same extractors and sinks as a fetched script, and the URL
rows are saved with source `wayback-archive` (§3.101).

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

The operator render action is reachable from the scan page's **Render DOM** button
(confirm first) or the API; its `canary` flag feeds an inert `#jsscan=<token>`
fragment, requires two distinct tokens in the same structural DOM context, and stores
a `dom_flow` row (info in inert contexts); it is not an execution claim and runs no
payload (§3.103–§3.104).

A headless Chrome/Chromium out of process (`--dump-dom`, no new dependency), with the host
pinned through `netguard.Resolve` + `--host-resolver-rules`, a process-group kill, an 8 MiB
output cap and a 20 s default deadline. `crawl.LinksFromHTML` is the crawler's own
extractor, so a rendered DOM's scripts and links become `source='render'` rows the normal
crawl reads.

### 1.10 Pipeline, storage and dashboard — `internal/platform`, `cmd/serve`

The selectable enum source `github-code` reads `JSSCAN_GITHUB_TOKEN`, makes no request
without it, and emits only hostnames under the scan domain (one query per scan, §3.97).

Runner state machine, SQLite store (WAL on DrvFS, sidecar recovery, expression indexes for
the scope joins), `BatchWriter`, SSE + JSONL hubs, scheduling with pause/resume, exports
(json/urls/js/routes/routes-verified/secrets-values/evidence), and the loopback dashboard
(`127.0.0.1:8080`) whose SPA is embedded at build time. The heavy readers take a context
(`GetScanContext`, `GetScanSummaryContext`, `GetURLPageByHostContext`). The heavy reads
use the WAL reader pool (§3.94); the Params tab filters client-side on bound/unbound and
`value_kind` and shows Bound/Kind/Places (§3.96).

The dashboard is a **platform host** since §3.110: `internal/module` keeps a registry of
tools, the scanner is the default module (it owns the root `/api/...` paths), and any
further tool mounts at `/api/m/<id>` and is listed by `GET /api/modules`. The shell is
module-neutral — `#/` is the tool picker, `#/scan` is the scanner's launch form — and
`--brand` names the platform. Contract and recipe: `docs/PLATFORM.md`. **The store did not
become modular**: `scans` still carries the stage-summary blobs, listed as deferred in
§3.110. The `DeleteScan` cascade was fixed separately in §3.111 — it now clears every table
that carries a `scan_id`, and a schema-derived test fails if a new one is forgotten.

**Network VAPT (§3.112).** The platform's second module is LAN device discovery. A Rust
helper (`netprobe/`) owns the wire — passive capture (ARP, mDNS, SSDP, NBNS, LLMNR, DHCP),
then one ARP request per silent address, then one SYN per port to hosts that answered ARP —
and streams JSONL (protocol v1) to `internal/netvapt`, which validates the CIDR (private,
`/22`..`/32`, and configured on the chosen interface) and persists `net_runs`/`net_hosts`/
`net_ports`. It is the **one** place in the repo that dials private space: `netguard` refuses
it by design, so this package carries its own allowlist. Quiet means passive-first, paced and
jittered; it does not do evasion — no source spoofing, decoys, fragmentation or TTL games.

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
- **53 of 131 types have a verifier; the table covers 43 of them** (`Check` + one
  runner, §3.86–§3.99), and the switch keeps the ten special shapes. Every
  `FailureBody` has a fixture and a doc URL; PostHog's body is unpinned, so its 401 stays
  inconclusive. The
  rest are reported unverified by design, and the
  reason is stated in code — but "unverified" and "dead" are one column apart in the UI.
- **Public-by-design values are gated at the sink** (publishable Stripe/Mapbox/GA4 are
  suppressed and counted in a warning, §3.73); Google/Firebase/Sentry keep the advisory
  note because an open API restriction can authenticate. Research 01:93 wanted a deny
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
- **Source-map `names[]` is persisted but not consumed by the AST yet** — it lives in
  `scan_source_names` for the binding/triage work; the crawl still labels values from the
  code it has in hand.
- **Source-map originals are attempted now** — a `webpack://`/`vite://` path is rooted at
  the map's host and a source whose `sourcesContent` is embedded is not re-fetched — but a
  production host usually 404s the originals; the ~70% binding rate depends on them being
  served (research 11:338).
- **The config probe's new credential classes are fingerprint-gated** — a host that does
  not name a stack gets only the 39 base paths (no `.git/`, no `.aws/`, no
  `terraform.tfstate`, no CI files, no `swagger.json`). That is deliberate: a non-matching
  host's cost stays 39, and the matching sets spend up to 64.
- **A host matching several probe sets shares 25 spare slots** — the per-host cap is 64
  (39 base + up to 25 conditional), so the last set in the priority order can be truncated
  on a host that matches everything.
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

- **~~Archived bodies are never fetched.~~ Fixed in §3.100–§3.101** — the archived-bundle
  pass (`internal/evidence/archived.go`, scan option `archived_bundles`, **off by default**)
  lists JS/JSON captures via CDX `collapse=digest`, fetches replay bodies through the
  dedicated `jsscan-archive/1.0` client under body/byte budgets (25 captures / 8 MiB), and
  scans them through the same `AnalyzeJSBody` sink as a fetched script; rows land as
  `wayback-archive` URLs, deduped against crawled ones.
- **The plain index pass still keeps one capture per URL** (`collapse=urlkey` first-seen)
  for endpoint rows — the digest-collapsed, every-version view is the archived-bundle
  pass's job, and it is off by default until the operator asks for it.
- **~~The mimetype is stored in `Title`.~~ Fixed in §3.104** — `Title` stays empty and the
  mimetype travels in the row's detail (`mimetype: …`).
- **The archive client is deliberately separate** (`ArchiveHTTPClient`, honest agent,
  never the target/auth client) — the "own client, budget and egress decision" the old
  entry asked for; the egress decision itself stays the operator's (`archived_bundles`).

### 2.5 Render

- **~~No dashboard button.~~ Fixed in §3.104** — the scan page carries a Render DOM
  action that confirms the traffic first and reports the server's warnings; the smoke
  asserts its presence without clicking it.
- **No scan auth is passed to the browser**, so an authenticated page renders as anonymous.
- **The browser fetches subresources** (images, fonts, third-party scripts) at a rate the
  crawl's limiter never sees. That is why it is capped at ten hosts and kept off the scan.
- **It discovers, it does not analyse** — the rendered code itself is not scanned in place;
  only the URLs it names go back through the crawl. The fragment-canary DOM-flow feed
  (§3.103) observes flow into flagged sinks without executing a payload; the
  query-string/state feeds and DOM Invader-class instrumentation remain unshipped.

### 2.6 Platform, storage, dashboard

- **One database connection** (`SetMaxOpenConns(1)`). Reads are now cancellable, but a
  long read still queues every other reader and writer behind it. §3.68 removed the
  repeated work that made this bite during a crawl — progress writes are coalesced to
  1/s, the UI coalesces its SSE-driven refreshes to one per 4 s (and stops re-reading
  the scan on route-candidate frames), the SSE connect reads `ScanProgress` instead of
  the shell, the URI page reads host *status* rather than host rows, and the URL kind
  filters have an expression index. Writes still use the single writer connection; the
  heavy reads now go through a WAL reader pool (below), so a long read no longer queues
  every reader behind it.
- **Wave 6 (WAL concurrent readers) — shipped.** When `PRAGMA journal_mode` is `wal`,
  the store opens a separate `mode=ro`/`query_only` handle with four connections and a
  10 s `busy_timeout`; `readDB()` serves the heavy read paths (history, scan shell,
  URL/parameter pages, secrets list). Writes, migrations and the delete pre-check stay
  on the writer. The TRUNCATE fallback sets `locking_mode=EXCLUSIVE`, so the reader is
  nil there and `readDB()` falls back; the startup log names the state. A read may see
  the pre-commit snapshot, which the SSE refresh tolerates. Pins in
  `store_wal_test.go`: uncommitted-write snapshot + no blocking, commit visibility, a
  checkpoint with an open reader, read-only enforcement, reader-close independence, and
  the scan-shell/history reads behind an uncommitted write.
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

**~~D1. Page `secrets` and `params` out of the scan payload.~~ Resolved in §3.66 (2026-10-23),
finished in §3.106 (2026-10-24).**
The scan-open read (`GetScanShellContext`) is a shell: summary, scope, nuclei rows and the
secret rollup (with `by_severity` + `policy_known`) — no `Secrets`, no `Params`, and since
§3.106 no `Hosts` and no `Names` arrays either (they were the named "next lever": 4.4 MB +
3.1 MB on a 38,040-name estate). The shell carries `host_summary` (total/alive/scope counts,
same exclusion semantics) and `name_count`; the rows travel through
`GET /api/scans/{id}/hosts` (exclusion-applied full rows, once per scan visit on the WAL
reader pool) and `GET /api/scans/{id}/names` (filtered, paged) when their tabs open.
Measured after §3.106 on the live store copy: worst scan-open across all 58 scans is
**27 KB re-read in 33 ms** (every scan-open payload on the estate sums to 0.31 MB) — the
shell is no longer size-bound, and the 4-second SSE refresh reads something small by
construction. The Hosts/Parameters/Secrets tabs also render-cap at 500 rows with a
"Show all" button (the diff page's own pattern), so a 44k-param scan no longer puts 44k
rows in the DOM.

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

**F1. 53 of 131 types are verified; 43 are table-driven now** (`Check` + runner,
§3.86–§3.99). The named next candidates, each with a documented
endpoint: auth0, firebase (`accounts:lookup`), dockerhub, buildkite and bitrise
(`research/26`; the last three need pinned detector shapes). The discipline
rule already requires every new detector to state its verifier status.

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
| Per-detector *field* precision | human triage labels. The bench measures the corpus, not the field (`research/03:278`). The direct-Ollama harness could label a sample to make a first estimate — that needs an operator-loaded policy, not a code change |
| Validating `openai_api_key`'s shape | one genuinely issued key. **The format itself is not blocked** — see E1: `sk-admin-` and `sk-svcacct-` are in the public catalogue and can be added now |

### 4c. A judgement call the operator can overrule

These are research *recommendations*, not impossibilities. Each is a real piece of work;
none is scheduled because the research argued its value is low or its cost is high. Any of
them can be promoted into the Tier list above.

| Not scheduled | The argument against | Cost to overturn |
| --- | --- | --- |
| Control-flow-flattening / dead-code deobfuscation, JSFuck decoding | no measured yield; the deterministic four-step deobfuscation is the bounded alternative (`research/05:380`) | a subsystem, not a task |
| **DOM-XSS coverage** | *this entry was wrong in the earlier version.* The objection was to in-process JS (`happy-dom`, CVE-2025-61927); the **out-of-process render pass now removes that objection**. SWIPE measures 15% more DOM-XSS findings with a browser (`research/05:621`). The static sink list now covers jQuery markup, attribute and navigation sinks as well as innerHTML/eval, all with the runtime demotion | **openable now**: render a page, drive the sinks the JS heuristics already flag, observe. The render feed is an operator action and is unmeasured on our estate |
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

**Last verified:** the §3.79–§3.104 working tree (uncommitted) on top of `86b4959` (tls
honesty) — Windows CGO-free suite green (23 packages), `go vet` clean, dashboard smoke
green against the live build at `127.0.0.1:8080`, bench 191 rows with the 0.85/0.90
floors holding. The WSL cgo/`-tags integration` suites are the operator's to run.

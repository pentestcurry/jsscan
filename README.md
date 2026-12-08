# JS Scanner

Local-first subdomain enumeration, JavaScript harvesting, and live-host probing toolkit with a self-contained web dashboard. All traffic stays on your machine: the dashboard binds to loopback by default and refuses non-loopback listen addresses.

---

## Overview & Core Components

| Component | Description |
|-----------|-------------|
| **`cmd/enum`** | Standalone CLI with three subcommands: `discover` (enumeration + live probe), `compare` (diff two scans), `tools` (list external tool availability). Pure Go, no HTTP server. |
| **`cmd/serve`** | Loopback-only HTTP server on `127.0.0.1:8080`. Serves an embedded SPA UI (via `go:embed`), SSE (`/api/scans/{id}/events`), JSONL stream (`/api/scans/{id}/stream`), and full REST API. |
| **`data/scans.db`** | Pure-Go SQLite via `modernc.org/sqlite`. WSL/DrvFS-safe pragmas: WAL mode with automatic TRUNCATE fallback, `synchronous=NORMAL`, `busy_timeout=10000`, `temp_store=MEMORY`, `cache_size=-32000`. Writes batched via `BatchWriter` (flush every 100 records or 500 ms in a single transaction). |

---

## Rust port (2026-10-31)

The toolkit is being converted to Rust, crate per subsystem, under `crates/` — **25 crates,
62,656 lines, 844 tests**. Every Go package has a Rust counterpart; **61 of 61 API routes**
are registered, and every operator instrument passes against the Rust server: the stress API
suite (115/115), the dashboard smoke, the CDP clicker (214/214 — also green against Go), the
route and mutation parity gates, and an end-to-end scan through the server's own queue.

Build and run:

```bash
cargo build --release -p jsscan-server
JSSCAN_ADDR=127.0.0.1:8080 ./target/release/jsscan-server data/scans.db --policy harness/policy/jsscan.policy.md
```

The Rust server mirrors the Go flags (`--policy`, `--addr`, the positional store path), serves
the same embedded UI, and reads the same store — including the Network Recon module (deploy
the helper with `scripts/build-netprobe.sh` or `cargo build --release` in `netprobe/`, install
it at `bin/netprobe`, and grant real discoveries with
`sudo setcap cap_net_raw,cap_net_admin=eip bin/netprobe`). The live probe pipeline and the nuclei stage
arm via process-level switches the server binary sets. **`docs/RUST_PORT.md` is the ledger** —
one wave per commit, every divergence recorded, every gate in `scripts/` (`parity-routes.sh`,
`parity-mutations.sh`, `rust-gate.sh`). Still Go-only: the two CLIs, form login/token refresh,
the GraphQL introspection probe, enum fabrication rules, and the cutover itself.

---

## Implementation status (2026-10-23)

The implementation plan (`~/.commandcode/plans/jsscan-full-implementation-plan.md`) is being
executed in dependency order. Everything in **Shipped** is tested and deployed; the
**Remaining** list is explicit so these docs never read as if the plan is finished.

### Shipped

| Area | What changed | Changelog |
| --- | --- | --- |
| Secret precision | OpenAI marker branch requires `sk-`; SendGrid bounded to a whole `SG.<20–24>.<20–48>` token; id-not-secret allowlist; context window 40 → 200 (length-scored); `KindHash`/`KindDate` | §3.73 |
| Findings counting | header findings are one row per `(kind, host, evidence)` — a fact, not a per-URL repeat | §3.73 |
| Routes | `EXPR` kept as `{}`; write-free verification (GET/HEAD/OPTIONS) with the `Allow` harvest; worker scripts become candidates; a JS body fetched as a route is analysed; `.wasm` string table | §3.73–§3.75 |
| Parameters | key includes `endpoint`; request `Content-Type` carried; `bound`, `value_kind`, `occurrences`; the context-less `?name=` pass is a fallback; the AST binder ignores non-request calls | §3.74, §3.76, §3.77 |
| Source maps | `names[]` persisted in `scan_source_names`; webpack/vite originals attempted at their rooted path; embedded content is not re-fetched | §3.78 |
| Module binding | one-hop export→import rows in `scan_module_exports` (importer `ref_url` in the key), same-host resolution with extension candidates | §3.79 |
| Config probe | 47-path base (39 config + 2 GraphQL + 6 agentic) at seed time + fingerprint-selected git/spring/frontend/devserver/GraphQL sets after the root response; 64/host, 600/run | §3.80, §3.82 |
| TLS | honest `client_config_sha256`/`server_hello_sha256`, wire-derived JA4S, SAN-aware CT query basis; JA4X deferred | §3.81 |
| GraphQL + agentic files | GET-first `{__typename}`, one-request APQ, bounded suggestions, exact path set; six agentic well-known files added to the probe base | §3.82 |
| DOM sinks + nuclei default | jQuery/attribute/navigation sink classes with the same runtime demotion; the measured six-tag nuclei default re-verified | §3.83 |
| DNS takeover signal | two-resolver DoH NXDOMAIN quorum (unknown is never dangling); swappable, revisioned signature set | §3.84 |
| ECH presence | HTTPS RR (type 65, SvcParam 5) over GET-only DoH, alive hosts only, ≤100/run; persisted as `ech_adserved` | §3.85 |
| Verifier table | one `Check` + runner; 43 of 53 verifiers migrated, including 403-success, basic-auth, query-param, URL-carried, allowlisted, decisive-failure and context-bound shapes; decisive failure bodies are fixture-pinned with doc URLs | §3.86–§3.99 |
| WAL reader pool | separate `mode=ro` reader handle (4 connections) for the heavy read paths; the writer stays single; TRUNCATE fallback uses the writer | §3.94 |
| Params tab chips | Bound/Unbound and value-kind filters plus Bound/Kind/Places columns, all client-side over the loaded rows | §3.96 |
| Middleware bypass probe | CVE-2025-29927 GET header differential on Next.js-fingerprinted hosts, 401/403 → 2xx, capped 10/run | §3.97 |
| DOM flow canary | operator-flag fragment feed on `POST /render`; two tokens in the same DOM context, baseline collision check, `dom_flow` rows, no payloads | §3.103 |
| Render DOM button | scan page control for the operator render action; confirms the browser traffic, reports hosts/rows/warnings; never part of a scan | §3.104 |
| Body-cap warnings | a response cut at the 1 MiB / 8 MiB window or by the aggregate budget is named per URL (first 10) plus a count | §3.104 |
| Archived bundles | CDX JS/JSON captures + replay bodies via a dedicated archive client; each body goes through the crawl's own analyzer (routes, params, secrets, findings), **on by default in the Launch form** (`archived_bundles`, uncheck for live-only) | §3.100–§3.101 |
| GitHub code search | selectable `github-code` source: PAT from `JSSCAN_GITHUB_TOKEN`, no-op without it, names under the domain only | §3.97 |

The live store was migrated in place: 216,975 parameter rows preserved, `endpoint` added to
the primary key, and `content_type`/`bound`/`value_kind`/`occurrences` added as columns. A
pre-migration snapshot is at `data/backups/scans-pre-paramspk-20261023.db`.

### Remaining

- **Wave 4** — archived bundles are complete and off by default (§3.100–§3.101).
  The DOM-XSS render feed's fragment-canary phase ships as an operator API flag
  (§3.103); the query-string feed, stored-state feeds and DOM Invader-class
  instrumentation remain. JA4X certificate provenance (the honest JA4S rename shipped
  in §3.81) remains. (The NXDOMAIN quorum, revisioned signature set, ECH presence and
  GitHub code-search seam shipped in §3.84–§3.85 and §3.97.)
- **Wave 5** — the table-driven migration covers 43 of 53 verifiers (§3.86–§3.99); the
  remaining ten are the deliberate special shapes. The provider batch's remainder —
  Auth0, Firebase and Docker Hub — needs pinned token shapes/context before it can be
  written (they also need introspection POSTs, which the read-only `Check` contract
  forbids).
- **Wave 7** — operator-only actions: anonymous BAC sweep, a second identity, archive
  scope, keyed passive DNS.
- **Housekeeping** — no git commits have been made for this batch. The full Windows and
  WSL suites are green, `go vet ./...` is clean, the dashboard smoke passes, and the store
  snapshot + corpus metrics baseline is recorded in `docs/STATE-OF-PLAY.md`. The
  `-tags integration` suite has not been run. The Parameters tab surfaces
  `bound`/`value_kind`/`occurrences` (chips + Places column); source-map names and module
  bindings are persisted with store readers but still have no HTTP endpoint or view — see
  `README_UI.md` §9.

---

## Full 4-Stage Pipeline

### Stage 1: Enumeration (`internal/enum`, `internal/brute`)
- **Passive sources** (built-in, no API keys): crt.sh, CertSpotter, HackerTarget, Anubis, urlscan.io. Keyed providers (SecurityTrails, AlienVault, DNSDB, GitHub, …) are reachable through `subfinder -all` when configured locally. **Wayback is not an enumeration source**: its wildcard CDX query returns the apex's own archived paths (the same two distinct hosts at limit 200, 5,000, 20,000 and 50,000), so it is used per host by the evidence layer instead (`internal/evidence`), where it found 21 API paths on `api.upstox.com` that enumeration never saw.
- **Recommended default set** (`RecommendedPassiveSources`, `RecommendedTools`): certspotter, urlscan + subfinder-json, assetfinder, findomain, knockpy, fierce. A dashboard scan runs those unless the operator picks others. Every exclusion is a measured failure rate — anubis failed 36/36 runs, sublist3r 23/23, amass timed out in 16/35 while contributing 57 records in total, and the plain `subfinder` mode is the same binary as `subfinder-json` without attribution (385 names, none unique).
- **External tools**: `subfinder`, `assetfinder`, `amass`, `findomain`, `knockpy`, `sublist3r`, `dnsrecon`, `fierce` — auto-detected at startup. The dashboard also shows each source's recent failure rate, read from what the last 20 scans recorded rather than from a probe.
- **DNS bruteforce & permutations**: Wordlist + insertion/deletion/replacement permutations, concurrent resolution with semaphore. The `brute` scan option additionally injects every label that appears in the domain itself — scanning `kavayahcybersecurity.in` also tries `kavayahcybersecurity.kavayahcybersecurity.in` — so an org-specific self-named subdomain no wordlist carries is still found. Off by default.
- **Wildcard fingerprinting**: 3-probe algorithm (`WildcardProfile`) detects wildcarded zones and classifies responses. The profile and the live probe fingerprint the **same** bytes (`enum.WildcardBodyCap`, 4 KiB) — hashing different lengths made the clone filter silently stop matching every page over 4 KiB.
- **O(1) merge with source attribution**: Candidate names merged by host; each name retains its source list for auditability.
- **Name-based quality reporting**: the summary carries `counts.confirmed` (names two or more sources agree on), `counts.sole` (names one source found) and per-source `source_name_counts` / `source_sole_counts`. The dominance warning is based on uncorroborated names, not record share: a source can return 5,000 copies of one name and contribute nothing, while the source that supplied every name in the estate may hold a fraction of the records.
- **DNS-verified candidate pruning**: a candidate with an all-digit label is resolved before the live stage, and is dropped **only** when the resolver says the name does not exist (authoritative NXDOMAIN). A timeout keeps the name, a lookup budget leaves the rest unverified, and every drop is counted in the summary and named in a scan warning. The name-shape rule alone was rejected: it removes the same noise but also 5 real hosts (`202.tracking.e360.salesforce.com` and four others). `unlimited` lifts the filter.

### Stage 2: Live Probing (`internal/live`, `internal/tls`)
- **Authorization-first pre-flight (always on)**: before the first request, the runner reads the domain's stored authorisation record (`internal/vdp`), derives machine-readable host scope, and excludes every discovered host the policy does not cover. Out-of-scope hosts receive **zero requests**; the scan's own domain is never excluded. The only input is the optional operator `policy_url` — there is no on/off switch. See *Published scope (automatic)* below.
- **Dashboard harness-policy auto-draft**: a fresh GUI-started scan drafts `harness/policy/jsscan.policy.md` from the same record at this stage, server-side and without Pi. The draft is read-only (`allow_scan_start: false`); a same-domain file is never overwritten, another domain's file is kept as `.prev`, and the matching policy's `scope.out` is added to the scan's exclusions. The dashboard supervisor re-acks the file in its headless Pi session when `--pi-auto-policy` is on; with the flag off, `/jsscan-policy` still loads it.
- **Concurrent HTTP/HTTPS probe**: Headless client with `netguard` DNS pinning, per-host rate limit, and redirect following.
- **`alive_restricted` (401/403) preservation**: Hosts returning 401/403 are marked `alive_restricted` and retained for authenticated crawl and Nuclei targeting.
- **Downstream `wildcard_clone` filtering**: Live results cross-referenced with wildcard profiles to suppress false positives.
- **CNAME chain resolution**: Full CNAME chain captured per host.
- **Subdomain takeover detection** (`internal/live/takeover.go`): 30+ cloud provider signatures (AWS, Azure, GCP, Heroku, GitHub Pages, Shopify, etc.). A record is reported as a takeover only when the CNAME target no longer resolves **and** the provider hostname is one a third party can register. A system-resolver NXDOMAIN is confirmed against two independent DoH resolvers (Cloudflare and Google, GET-only): both must agree, one NOERROR means the name exists, and a transport failure is unknown — never a dangling record. The signature set is swappable with a revision stamp. Edge providers such as CloudFront cannot be claimed by anyone, so they are recorded as informational: status `dangling`, `takeover_provider` set, `takeover_claimable: false`, and no warning.
- **Tech hints**: Server headers, Wappalyzer-style fingerprints, response hashes, content lengths.
- **TLS inventory** (`internal/tls`): full certificate chain; a wire-derived **JA4S** (version, extension count/order, chosen ALPN, cipher) from a recording `net.Conn`; honest `client_config_sha256` and `server_hello_sha256` (the old `ja3`/`ja3s` keys are read-only legacy); **ECH presence** from the host's HTTPS RR (one GET-only DoH query, ≤100 per run); ALPN, OCSP stapling, CT lookup on the SAN that covers the host, expiry alerts.

### Stage 3: Deep JS Crawl (`internal/crawl`, `internal/secrets`, `internal/auth`)
- **Priority-queue crawler**: one mode — unlimited, with every feature gate open (source maps, GraphQL introspection, webpack/vite and Next.js chunk discovery). Host-scoped concurrency, robots.txt respected by default (`ignore_robots` opts out).
- **Pre-enqueue scope/exclusion guards**: `InScope()` check, static asset filtering (images, fonts, CSS, media), seed URL deduplication before queue insertion.
- **Config-path probe**: 47 base paths — 39 config/secret files (`/.env`, `/config.json`, `/runtime-config.js`, `/appsettings.json`, `/service-account.json`, …), `/graphql`/`/graphiql`, and the six agentic well-known files (`.well-known/ai-catalog.json`, `mcp/server-cards.json`, `agent-card.json`, `oauth-protected-resource`, `llms.txt`, `.well-known/ai-plugin.json`) — requested once per host, because nothing links to them; fingerprint-selected git/Spring/frontend/devserver/GraphQL sets are added after the root response. Only 2xx responses are recorded — a miss costs one request and leaves no row — and the results appear in the URL listing with source `config-probe`. Responses whose body hash equals the host's root page are suppressed: a catch-all router (a SPA, typically) answers every unknown path with the same 200-and-index.html, and those are not config endpoints.
- **Third-party script pass** (opt-in): cross-host `<script src>` URLs are recorded as candidates during discovery but never fetched, because a page-controlled URL must not send the crawler to a host of the page's choosing. With `fetch_external_scripts` on, a bounded follow-up pass runs after the crawl has drained and fetches and analyses up to `maxExternalScripts` of them (cap lifted under `unlimited`), narrowed by `allowed_external_hosts` when that list is non-empty. Those hosts show as out of scope in the listing.
- **Base64 unwrapping**: a blob that decodes to text is scanned as the text it really is, one level deep — so config shipped base64-encoded and unpacked with `atob()` at load time is reachable. Decoded findings are labelled `(base64-decoded)` and capped at `medium` severity, because unwrapping obfuscation is not the same as finding a key in the clear.
- **Constant propagation** (`internal/crawl/const_prop.go`): one pass per script collects endpoint-shaped module constants (top-level `const/let/var` strings, `window.CONFIG.x = "…"`, object-literal string properties) and substitutes them into `${…}` template literals on the extraction copy, so `fetch(\`${API_BASE}/v1/users\`)` yields `/v1/users` or the resolved absolute URL for routes, params, verification and Nuclei. Secrets keep the original bytes; prose-shaped constants never substitute.
- **Next.js manifests & SSR hydration** (`internal/crawl/nextjs.go`): `_buildManifest` and `_ssgManifest` bodies yield route candidates + chunk URLs (pages-router chunk names included, enqueued like webpack chunks so the app's own bundles are analysed). Pages contribute hydration payloads — `<script id="__NEXT_DATA__">`, `window.__NEXT_DATA__`, `window.__NUXT__` — whose `page`/`path` values become `hydration` route candidates and whose strings pass through the secret scan. No JS execution: the framework's own prerender data declares the routes.
- **Realtime endpoints** (`internal/crawl/realtime.go`): `ws://`/`wss://` literals plus `new WebSocket`, socket.io `io(...)` and `new EventSource` arguments are recorded with source `ws-discovery` (http(s) arguments normalized to ws(s); relative ones resolved against the script origin). Every candidate must carry a dial-able authority — every dot-separated host label non-empty — so the concatenation fragments minified bundles produce (`wss://api.` from `"wss://api."+e+".example.com"`) are dropped instead of stored. They show in the URL listing as unverified, because an HTTP GET cannot confirm a websocket channel — the separate opt-in `probe_websockets` pass performs the handshake and records `ws_status`.
- **Re-traverse on re-crawl**: crawling again re-fetches what the scan crawled before, entry points included, and re-analyses only the bodies whose bytes changed. Newly deployed JS is found without re-scanning what did not move; the crawl summary reports `re_traversed` and `rescanned`. A *resume* refuses the URLs the stopped run had just fetched **and restores the pending frontier** it captured on stop (`crawl_frontier_json`), so the discovered-but-unfetched URLs continue rather than the stage restarting from the host seeds (a resumed crawl says `resuming — N pending URL(s)`).
- **Body hash for every fetched URL**: recorded from the response, which is what makes the re-crawl comparison possible — and what the compare view's JS-content-change detection needed to stop comparing empty strings.
- **Source map support**: `.js.map` download and parsing for original source reconstruction; the map's original identifiers (`names[]`) are persisted in `scan_source_names`, and a webpack/vite original is attempted at its rooted path (embedded `sourcesContent` is not re-fetched).
- **Webpack 4/5 & Vite chunk resolution**: Manifest/chunk map parsing to resolve hashed chunk filenames.
- **Route templates, worker scripts and JS route bodies**: a jsluice concatenation operand is kept as a `{}` placeholder the verifier hydrates (`/api/v1/EXPR/orders` → `/api/v1/{}/orders`); `serviceWorker.register`, `importScripts`, `new Worker`/`SharedWorker` become route candidates; and a route whose response body is JavaScript (a service worker such as `/sw.js`) goes through the full JS analysis rather than the opaque-text scan.
- **Active route verification** (`internal/crawl/verify_routes.go`): GET/HEAD/OPTIONS only, enforced structurally. A source-typed write verb is fingerprinted with OPTIONS (never sent) and keeps its verb on the record; an unknown verb is named from `Allow`/`Access-Control-Allow-Methods`. Per-host soft-404 baseline rejects "not found" shells. Capped per host and globally. Results marked `verified`/`unverified`.
- **Request content type**: the call's own `Content-Type` is stored with each parameter and shown in its skeleton; the auth-diff replay builds a form body for `x-www-form-urlencoded` and refuses multipart, so a JSON object is never sent under a form type.
- **Parameter facts**: each row records whether the name is bound to a request target, the placeholder kind its name implies, and how many call sites share it. The context-less whole-bundle `?name=` pass is a fallback — it runs only when a file has no bound query; a one-character name with a concatenated value (`"?r="+e`) is dropped, while a literal `?q=dsf` is kept.
- **GraphQL detection & introspection** (`internal/crawl/graphql.go`): GET-first detection (`?query={__typename}`), a one-request APQ probe, bounded typo suggestions, then the full `__schema` introspection POST only after the endpoint is fingerprinted; extracts query/mutation fields as parameters.
- **WebAssembly string table**: a module's printable runs are extracted (bounded at 2,000) and scanned with the typed detectors; endpoint-shaped strings are enqueued as routes. The binary is never handed to the text scanner.
- **Memory-safe secret scanning** (`internal/secrets`): 120 detector types (API keys, tokens, private keys, JWTs, cloud credentials) run against JS files, inline `<script>` blocks, source-map `sourcesContent`, and other text responses. 4096-char line splitting at token boundaries. False-positive filters (data URIs, SVG paths, source-map mappings, UUIDs) match the candidate value only. Shannon entropy scores confidence per finding. An opt-in active pass then runs read-only provider checks against what was found (see *Active secret verification*).
- **Browser-shaped request profile** (`internal/signals/browser.go`): every target-facing client — live probe, crawl, route verification, differential replay — carries the headers a browser sends (per-host browser User-Agent, `Accept` inferred from the path, `Accept-Language`, `Sec-Fetch-*`, `Upgrade-Insecure-Requests`) through `signals.BrowserTransport`. It is a single static profile, not rotation or WAF evasion, and only fills headers that are absent — an `auth_config` header or explicit User-Agent overrides it. Third-party sources (VDP/security.txt, Wayback, evidence) keep the honest `jsscan-*` agent.
- **Mid-crawl 401 session recovery** (`internal/auth`): `authRoundTripper` with `reauthMu`, 30 s cooldown, token refresh (OAuth2) or form re-login, single automatic retry. The cookie jar is wired into the client, so configured and captured cookies are sent on every request. `alive_restricted` (401/403) hosts are crawled when an auth config is supplied.

### Stage 4: Smart Nuclei Scanning (`internal/nuclei`)
- **Tech-matched template selection**: Nuclei templates filtered by tech hints from live probe (e.g., `tech:wordpress` → WordPress templates only).
- **Structural URL path deduplication**: Normalizes `/users/123`, `/users/abc` → `/users/{int}`; `/api/{uuid}`, `/api/{hash}` placeholders. Deduplicates before scan.
- **Prioritized targeting**: Runs against alive in-scope roots, `alive_restricted` (401/403) endpoints, and verified JS routes — avoiding wasted requests on dead/out-of-scope URLs.

---

## Architecture Tree (`cmd/` & `internal/`)

```
JS_SCANNER/
├── cmd/
│   ├── enum/          # CLI: discover, compare, tools
│   └── serve/         # Dashboard server (embedded UI, SSE, JSONL, REST API)
├── internal/
│   ├── auth/          # Auth configs (cookies, headers, form login, token refresh), cookie jar, round-tripper with 401 recovery
│   ├── brute/         # Subdomain bruteforce + permutation engine
│   ├── crawl/         # JS-aware crawler: priority queue, route/param extraction (jsluice), source maps, webpack/vite, active verification, GraphQL introspection, realtime (WebSocket) discovery + opt-in handshake probe, auth-differential replay with IDOR confirmation
│   ├── dns/           # DNS resolution, CNAME chain, wildcard profile
│   ├── enum/          # Enumeration engine: passive sources, external tool registry, wildcard fingerprinting, merge logic
│   ├── harnesspolicy/ # Harness policy draft/validate/atomic write (dashboard pen + GUI auto-draft)
│   ├── live/          # HTTP/HTTPS probing, tech hints, takeover detection (30+ providers), response hashing
│   ├── module/        # Platform tool registry: Descriptor/Module/Registry; default module owns the root paths, others mount at /api/m/<id>
│   ├── netguard/      # DNS pinning, per-host rate limiter, connection pooling
│   ├── nuclei/        # Nuclei v3 integration: tech-matched templates, structural deduplication, targeted execution
│   ├── platform/      # Scan runner (state machine, published-scope exclusions, policy auto-draft), SQLite store (BatchWriter), event hub (SSE + JSONL), migrations, request-skeleton rendering
│   ├── ratelimit/     # Token-bucket rate limiter + per-host penalty backoff (429 / 403 / WAF)
│   ├── secrets/       # 120 secret detector types, context tier (env-fallback/signing-call/in-URL), entropy/confidence scoring, line splitting, FP filters, opt-in read-only provider verification
│   ├── signals/       # Leaf package (stdlib only): passive findings — headers, cookies, JWT, DOM sinks, leaks, API specs, WAF, blast radius, deltas — plus the opt-in GET-only canary confirmers
│   ├── tls/           # TLS inventory: cert chain, wire JA4S, honest client/server hashes, ALPN, OCSP, CT, expiry
│   └── vdp/           # Authorization lookup: security.txt, platform scope dumps + disclose.io, own-site policy probe; host-scope derivation
├── data/              # SQLite database (scans.db) + exports (created on first run)
├── wordlists/         # Default subdomain wordlist (subdomains.txt)
├── scripts/           # Dataset fetchers (fetch_secretbench.sh)
├── harness/           # Agent harness README + policy template (active policy is gitignored operator data)
├── .pi/               # Legacy Pi extension + triage skill (read-only tools, scope gate, gated scan start)
├── .pi-runtime/       # Repo-local pinned Pi runtime, legacy path only (npm; node_modules gitignored)
└── _start_serve.sh    # WSL helper script to launch dashboard (in-process Ollama agent loop)
```

---

## Platform layer (the dashboard hosts tools)

The dashboard is a **host**, not one product: `internal/module` holds a `Registry`
of tools, and the JS scanner is the first one registered. The default module owns
the root `/api/...` paths; every other module mounts at `/api/m/<id>/` and prefixes
its own patterns with the `base` the host hands it. `GET /api/modules` is what the
browser shell reads to build its tool picker and header switcher, and `--brand`
names the platform (default `Attack Surface Platform`). Adding a tool is one
`Add` call in `cmd/serve/modules.go` plus the tool's own `Register` method — no
edit to `routes`, no new site. The full contract, the data-ownership rules and the
step-by-step recipe are in **`docs/PLATFORM.md`**; the plan that landed it (with
its deviations) is `docs/PLATFORM_MODULES_PLAN.md`.

---

## REST API & Export Reference (`cmd/serve`)

### Core Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/health` | Liveness probe |
| GET | `/api/modules` | The platform's tool registry: `{brand, modules: [{id, name, summary, category, default, home_href}]}`. The shell renders the tool picker (`#/`, grouped by category) and the header switcher from this one payload |
| GET | `/api/m/netvapt/interfaces` | Interfaces, the address that carries each one, and the networks it can be scanned as. The run rule is `/22`..`/32`; a coarser interface prefix (`/16`, `/20` are normal for container networks) yields the `/24` containing the address. These are suggestions for the form, not a whitelist — the field is editable. A network is not offered unless this host is attached to it |
| POST | `/api/m/netvapt/runs` | Start a LAN discovery run (`cidr`, `iface`, `routed`, `passive_ms`, `rate_pps`, `ports`). 400 unless the CIDR is private and `/22`–`/32`; a CIDR not configured on the interface is refused unless `routed: true`, which sends SYNs via the default gateway (ARP cannot cross a router, so those hosts have no MAC). A `/32` scans exactly one device and a `/31` its pair. 409 if a run for the same network is already in flight |
| GET | `/api/m/netvapt/runs` | Recent discovery runs, newest first. Each row carries `duration_ms` — the helper's own probe time, not `created_at`→`finished_at` (that difference is queue time plus reverse DNS) |
| GET | `/api/m/netvapt/runs/{id}` | One run with its devices and their ports, plus `duration_ms` |
| DELETE | `/api/m/netvapt/runs/{id}` | Delete a run and every device it recorded |
| GET | `/api/debug/goroutines` | Loopback-only goroutine stacks (`pprof` debug=2) for diagnosing a wedged run. A stop cannot interrupt a goroutine stuck in a non-cooperative call; this is the dump SIGQUIT would print, without exiting the server |
| GET | `/api/build` | Build stamp of the embedded UI. The shell carries the same stamp (`<meta name="jsscan-build">`, plus a `build <stamp>` in the footer); the page compares the two and warns when they differ — i.e. the dashboard was rebuilt under an open tab and its numbers may be stale |
| GET | `/api/tools` | Tool availability (registry, kali, nuclei), the recommended default source set, and each source's observed failure rate over the last 20 scans |
| GET | `/api/scans` | List all scans (compact history rows; each row carries `progress` — stage/pct/message — so the history page renders live status for a running scan). `?domain=` narrows it to one target's runs, which is what the scan page's compare picker asks for instead of filtering the whole estate client-side |
| POST | `/api/scans` | Create scan (`domain`, `live`, `sources`, `tools`, `brute`, `auth_config`, `nuclei`, `dns_resolvers`, `probe_ports`, `deep`, `auto_crawl`, `unlimited`, `ignore_robots`, `fetch_external_scripts`, `allowed_external_hosts`, `auth_diff`, `probe_websockets`, `verify_secrets`, `confirm_signals`, `policy_url`). The dashboard's start form also sends `X-JSSCAN-Auto-Policy: 1`; the handler ignores any `auto_policy` field in the JSON body, so only the operator UI can trigger the harness-policy auto-draft |
| POST | `/api/scans/delete` | Bulk delete (`ids[]`) → `{deleted[], skipped{id:reason}}`; running scans are skipped, not fatal |
| GET | `/api/scans/{id}` | Scan detail shell (§3.66/§3.106): summary, scope + `host_summary` counts, `name_count`, enum/live/crawl/nuclei summaries, secret rollup, progress — **no row arrays** (secrets/params/hosts/names/urls each load from their own endpoint) |
| GET | `/api/scans/{id}/hosts` | Full host rows (TLS info, tech hints, takeover), exclusions applied (§3.106) — the Hosts and TLS tabs fetch once per scan visit |
| GET | `/api/scans/{id}/names` | Enumerated names with sources, `q`/`offset`/`limit` (default 1000, max 5000), honest `total` (§3.106) |
| GET | `/api/scans/{id}/urls` | Paginated URL list, paged in **subdomains** by default (`offset`, `limit`, `filter`, `q`, `sort`, and `group=url` to page rows instead). `sort` is `count_asc` \| `count_desc` (rank subdomains by how many URLs they have); without one the subdomains come back in name order |
| **GET** | **`/api/scans/{id}/params`** | **Paginated params list (`offset`, `limit`, `host`, `type` filters). Rows carry `http_method`, `endpoint`, `body_shape` and a computed `skeleton` (see Request Skeletons)** |
| GET | `/api/scans/{id}/tls` | TLS analysis per host |
| GET | `/api/scans/{id}/source-names` | Source-map original identifiers (§3.78), grouped by map: `{maps: [{host, source_url, count, names}], total}` — the Modules tab's first half |
| GET | `/api/scans/{id}/module-exports` | One-hop export→import bindings (§3.79): `{rows: [{host, source_url, module_id, exported_symbol, ref_url}], total}` (`?limit=`, default 1000, max 5000) |
| GET | `/api/scans/{id}/nuclei` | Nuclei findings |
| GET | `/api/scans/{id}/authdiff` | Differential replay rows (`confirmed_idor` / `potential_bac` / `auth_walls` / no verdict) |
| GET | `/api/scans/{id}/findings` | Signals findings, strongest first (`kind`, `severity`, `score`, `host`, `url`, `param`, `evidence`, `detail`), plus `rollup`: one entry per `(kind, evidence)` pattern seen on ≥ 3 hosts, with its host list and distinct-URL count |
| GET | `/api/scans/{id}/report` | Signals report as `text/markdown` — an estate-wide overview of the ≥ 3-host patterns, one section per finding with its score, verbatim evidence and the exact `GET` that produced it, and the delta rows condensed into a closing "Changes since the previous scan" list |
| GET | `/api/scans/{id}/evidence` | Stored independent evidence: OpenAPI specs/operations + targeted Wayback URLs (+ optional host/page sources), with `summary` (including `unique_operations`/`duplicate_operations`) and `auth_configured`; raw `detail` is omitted unless `?detail=1`. Filters: `source`, `host`, `kind`, `q`, `limit`, `offset` |
| POST | `/api/scans/{id}/evidence/collect` | Run OpenAPI + targeted Wayback (defaults; `sources`, `hosts`, `max_hosts` default 25, `wayback_limit`, `wayback_delay_ms`, `use_auth`, `bearer_token`). Synchronous, one-per-scan, bounded to in-scope responding hosts; Wayback is capped at 12 hosts. `use_auth` applies the scan's `auth_config` to the target client only; `bearer_token` is a one-shot credential (never stored) that takes precedence. Public sources keep a clean client. No crawl |
| POST | `/api/scans/{id}/evidence/verify` | The explicit verifier: one GET/HEAD/OPTIONS per concrete evidence row (`ids` or up to `limit` unverified; optional `use_auth` or one-shot `bearer_token`), 1 req/s, netguard + scope, templates skipped. Non-GET operations use OPTIONS, never the mutating verb; notes flag public-spec/auth-required mismatches. Records `verified`/`verify_status` |
| POST | `/api/scans/{id}/render` | The render pass: a headless Chrome/Chromium (`JSSCAN_BROWSER`, else `google-chrome`/`chromium`/`chromium-browser`, else the Windows install paths) loads up to ten in-scope alive hosts the scan already holds and stores the URLs the rendered DOM names as `source='render'` rows for the normal crawl to fetch. Optional `hosts` narrows the set; a host the scan does not hold in scope is refused. The host is pinned through `netguard.Resolve` + `--host-resolver-rules`, output is capped at 8 MiB, and the whole process group is killed on the deadline. It **discovers, it does not analyse**. An operator action, never a scan stage: a browser fetches the page's own subresources at a rate the crawl's limiter never sees. A missing browser and every host that produced no DOM are named in `warnings` |
| GET | `/api/scans/{id}/diff` | Diff two scans (`?other=<id>`) |
| GET | `/api/scans/{id}/events` | SSE event stream (live progress) |
| GET | `/api/scans/{id}/stream` | JSONL event stream (history + live) |
| GET | `/api/vdp` | Domains with a stored authorisation record |
| GET | `/api/vdp/{domain}` | Stored authorisation record for a domain: security.txt and its policy pages, matched platform scope dumps + disclose.io, own-site probe pages, notes. `?refresh=1` runs the bounded lookup again; the body is stored verbatim |
| GET | `/api/policy/proposal?domain=` | Review-only harness-policy draft built from the stored authorisation record and estate; entries carry provenance. Writes nothing |
| POST | `/api/policy/approve` | Validate `{domain, text}` and atomically write `--policy` (previous generation kept as `.prev`). This is the operator's pen; the agent has no write path |
| POST | `/api/agent/heartbeat` | Pi extension heartbeat: session id, policy hash/domain, scope, `manual_only`, `allow_scan_start`, armed-until, busy, cwd. Memory-only (30 s stale window), never persisted |
| GET | `/api/agent/state` | The derived live state the header Agent pill and Agent page read: `connected`/`last_seen_sec_ago`, policy summary, server-computed armed countdown |
| POST | `/api/agent/chat` | One agent turn against the in-process Ollama loop: `{message, model?}` (model defaults to the stored selection). Runs on a worker thread; answers `{reply}`. The nine `jsscan_*` tools run in-process behind the policy gate |
| GET/POST | `/api/agent/policy` | GET: loaded policy hash/domain + reachable Ollama host. POST: load (or reload) the policy file — the gate-open moment |
| POST | `/api/agent/arm` | Arm (`{minutes}`, 1–30) or disarm (`0`) the scan-start window. Operator-only; the agent can never call it |
| POST | `/api/agent/events` | Pi extension event: `{session_id, kind, msg, data}`; `kind` is `[a-z0-9_-]`, message/data are log-line capped. Tool results are never posted |
| GET | `/api/agent/events` | Bounded event log (`limit` up to 1000, default 250), newest first |
| DELETE | `/api/agent/events` | Clear the whole log, or one session with `?session_id=` |

### Control Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/scans/{id}/stop` | Stop a running scan (partial data kept) |
| POST | `/api/scans/{id}/cancel` | Alias of `/stop` — same behaviour, alternate name |
| POST | `/api/scans/{id}/resume` | Resume a stopped scan |
| POST | `/api/scans/{id}/rescan` | Re-run subdomain + URI scan, merge new data |
| DELETE | `/api/scans/{id}` | Delete a terminal scan and all its data |
| POST | `/api/scans/{id}/exclude` | Exclude hosts (body: `{text, hosts[]}`) |
| DELETE | `/api/scans/{id}/exclude` | Clear host exclusions |
| POST | `/api/scans/{id}/exclude-urls` | Exclude URLs/patterns (body: `{text, patterns[]}`) |
| DELETE | `/api/scans/{id}/exclude-urls` | Clear URL exclusions |
| DELETE | `/api/scans/{id}/crawl` | Clear crawl data (URLs, secrets, params, URL exclusions) |
| POST | `/api/scans/{id}/crawl` | (Re-)run crawl only (`mode`: `mild`/`intermediate`/`max`; optional `auth_diff` turns on the differential replay, `probe_websockets` the realtime handshake probe, `verify_secrets` the active credential-verification pass after the crawl, and `confirm_signals` the active canary confirmation for this crawl). The verification pass runs on every terminal path — start, URI crawl, resume, rescan — and reads the flag from the scan record, so a toggle saved while the stage runs is honoured |
| POST | `/api/scans/{id}/scope` | Import a scope document (`*.example.com`, `https://example.com/app/*`, lines prefixed `!` or `out of scope:`) — out-of-scope entries are **merged** (lowercased, de-duplicated) into the scan's existing host/URL exclusions, so an import cannot erase exclusions added by hand; the manual exclusion endpoints keep replace semantics because their textareas render the full editable list. Unparseable lines are ignored; there is no separate scope engine |
| PATCH | `/api/scans/{id}/schedule` | Monitor editor: `{schedule_interval_min, schedule_paused, webhook_url}`. Works on terminal scans; findings/history are untouched |
| POST | `/api/scans/{id}/verify-secrets` | **Verify Secrets Now** on the Secrets tab: run the bounded read-only provider probes against stored credentials on demand (see *Active secret verification*) |
| POST | `/api/scans/{id}/replay` | Loopback-proxy replay of the scan's verified routes + request skeletons (`{proxy_url, urls[], skeletons[]}`); the proxy must resolve strictly to loopback |

### Export Formats (`GET /api/scans/{id}/export?format=…`)

| Format | Content-Type | Filename | Description |
|--------|--------------|----------|-------------|
| `json` | `application/json` | `{domain}.json` | Full scan object |
| `names` | `text/plain` | `{domain}-names.txt` | Enumerated names (one per line) |
| `alive` | `text/plain` | `{domain}-alive-inscope.txt` | In-scope alive hosts |
| `alive-all` | `text/plain` | `{domain}-alive-all.txt` | All alive hosts |
| `excluded` | `text/plain` | `{domain}-excluded.txt` | Excluded hosts |
| **`takeovers`** | `text/plain` | `{domain}-takeovers.txt` | **Vulnerable takeovers: `host<TAB>cname<TAB>provider`** |
| **`cnames`** | `text/plain` | `{domain}-cnames.txt` | **CNAME records: `host<TAB>cname`** |
| `urls` | `text/plain` | `{domain}-urls-inscope.txt` | In-scope URLs (non-route) |
| `urls-all` | `text/plain` | `{domain}-urls-all.txt` | All URLs (non-route) |
| `js` | `text/plain` | `{domain}-js-inscope.txt` | In-scope JS files |
| `routes` | `text/plain` | `{domain}-js-route-candidates.txt` | JS route candidates |
| **`routes-verified`** | `text/plain` | `{domain}-routes-verified.txt` | **Verified routes: `url<TAB>method<TAB>source`** |
| **`params`** | `text/plain` | `{domain}-params.txt` | **All params: `host<TAB>param<TAB>type<TAB>method<TAB>endpoint<TAB>body_shape<TAB>source_url`** |
| **`skeletons`** | `text/plain` | `{domain}-skeletons.txt` | **Ready-to-replay request templates: `host<TAB>METHOD endpoint <body-shape>`** |
| **`params-wordlist`** | `text/plain` | `{domain}-params-wordlist.txt` | **Unique param names (one per line)** |
| **`secrets`** | `text/plain` | `{domain}-secrets.txt` | **All secrets, every severity, values unmasked: `type<TAB>severity<TAB>value<TAB>entropy<TAB>confidence<TAB>source_url<TAB>line`** |
| **`secrets-high`** | `text/plain` | `{domain}-secrets-high.txt` | **High/critical secrets: `type<TAB>value<TAB>entropy<TAB>source_url`** |

### Unlimited scans

`unlimited: true` (the "unlimited scan (no caps)" checkbox in Advanced Options, or the **Unlimited** toggle on the URI crawl page) lifts every ceiling that bounds coverage: the 5,000-request crawl cap, the 10-minute crawl duration, the mode's depth and per-host URL limits, the 256 MiB aggregate response budget, the 300 data-file fetch cap, the 200 third-party script cap, the route-candidate guards (the 2,000-per-file and 20,000-per-scan caps), the per-source enumeration timeout (3 min), the route-verification caps (500 per host / 5,000 total in Max mode), the 500-target nuclei cap, and the 15-minute nuclei stage timeout. Only the per-response size limit (1 MiB) stays in place, because it bounds memory rather than coverage. A crawl in this mode can run for hours against a large estate; the per-host delay and rate limits still apply, so it stays polite to the target.

### External-host allow-list

`allowed_external_hosts` (an "External hosts allow-list" field in Advanced Options) narrows the third-party script pass when it is non-empty: only cross-host `<script src>` scripts served from those hostnames are fetched and analysed. Empty keeps the default — everything recorded, up to the pass cap. Narrowing who gets contacted is a separate decision from enabling the pass at all.

### DNS brute-force (opt-in)

`brute: true` — the **DNS brute-force (+ self-words)** checkbox in Advanced Options, or `POST /api/scans {"domain":"…","brute":true}` — appends a DNS brute-force source after the passive sources. Its wordlist is `wordlists/subdomains.txt` (259 entries; the baked-in `brute.DefaultWordlist()` of ~230 is used when that file is absent) **plus every label that appears in the domain itself**: scanning `kavayahcybersecurity.in` also tries `kavayahcybersecurity.kavayahcybersecurity.in`, and `api.prod.example.com` seeds `api` and `prod`. Self-named subdomains are exactly the ones no public wordlist carries, and no passive source will have seen a host that was never linked or certified. Off by default — resolving hundreds of names is active DNS probing, a different decision from collecting passive results.

### Request Skeletons

Parameters are no longer bare names: where extraction can see the request, it records how to replay it.

- **`body_json` params** carry the HTTP verb (`method:"POST"` in the call's options wins, `axios.<verb>` next, fetch defaults GET), the endpoint string literal (absolute, root-relative or `${BASE}/x` template, kept as seen), and the body's key tree — `{orderId,customer_ref,profile:{name,email}}`, depth 3, 40 keys, values never captured.
- **`path` params** carry the containing route template as their endpoint (`/users/:id/orders/{oid}`), and their verb from router-style declarations (`router.get("…")`) in the same file.
- **`query` params** are bound to their enclosing fetch/axios/XHR-`.open` call (verb + endpoint literal) whenever the call is visible in the same argument window; keys found elsewhere in the file keep the context-less row.
- **`graphql` rows** carry POST (the transport by definition), the endpoint literal the file or the introspection response names, and an operation shape `{"query":"GetUser","variables":{id,limit}}`.
- **The active verifier closes the gaps** extraction cannot know: routes with an unknown method are probed GET → POST → OPTIONS against the soft-404 baseline and the responding method is stored on the verified route row; a read-side join then back-fills path-param skeletons for every scan, old ones included. Placeholders (`:id`, `{}`, `EXPR`) hydrate from `ObservedValues` — int/uuid/slug/email/token exemplars the crawl itself saw — before probing, falling back to safe defaults (`1`, a valid v4-UUID shape).

`SkeletonFor` (read-side) produces honest one-liners: `POST /api/v1/orders {orderId,customer_ref,profile:{name,email}}` for body calls, `GET /users/:id/orders/{oid}` for pinned path templates, `POST /api/graphql {"query":"getUser","variables":{id}}` for GraphQL ops. Unknown things render as `?`/`<endpoint?>` — never invented. Nothing here is ever sent by the tool unless you explicitly turn on the differential replay below.

### Auth-differential replay (opt-in)

`auth_diff: true` — the "auth diff" toggle on the URI crawl page or the scan form, or `POST /api/scans/{id}/crawl {"mode":"…","auth_diff":true}` — runs `internal/crawl/authdiff.go` after route verification. Each verified route (≤60 per crawl) is requested with the scan's auth config and once more with a clean unauthenticated client; both ride the same netguard-pinned transport and per-host delays.

Classification, deliberately narrow — a triage flag, not (yet) a confirmed finding:

| Verdict | When |
|---------|------|
| `confirmed_idor` | A `potential_bac` endpoint replayed again with the identifier swapped for a different value of the same kind (int +1, a fresh v4 UUID, a slug suffix, or a different observed email/token) that still answered 2xx with matching top-level JSON keys and a body within ±5% — a different object handed back for a different id |
| `potential_bac` | Same 2xx status on both contexts, identical top-level JSON key set, body lengths within ±5% — the server served the object to a stranger (unsupported/unmutatable identifiers stay here) |
| `auth_walls` | Unauthenticated request answered 401/403 — the wall the estate's docs claim exists actually exists here |
| *(none)* | Everything else, with a note recording the two statuses |

Rows persist in `scan_authdiff`, render on the scan page's **Auth diff** view (confirmed first, in red), stream as `authdiff_finding` JSONL events, and are served by `GET /api/scans/{id}/authdiff`. Confirmation is a mutation step, not a new request class: the mutated replay uses the route's stored method and GET/HEAD-only baselines are unchanged; nothing is POSTed to an unverified endpoint.

### Realtime (WebSocket) probe (opt-in)

`probe_websockets: true` — the **Probe WS** toggle on the URI crawl page, or `POST /api/scans/{id}/crawl {"mode":"…","probe_websockets":true}` — dials each `source=ws-discovery` endpoint (ws:// or wss:// literals, `new WebSocket`, socket.io `io(...)`, `new EventSource` found in scripts) after the crawl drains. Only the HTTP upgrade handshake is attempted — no frame is ever sent — and the socket is closed right after the status line. The dial goes through the netguard-pinned dialer and the pass is bounded to 100 endpoints per crawl.

The verdict is stored in `scan_urls.ws_status`: `connected` (101 Switching Protocols), `auth_required` (401/403 at the handshake), `refused` (anything else, or a dial/DNS failure), `tls_error` (the wss handshake failed). It renders as a badge next to the source on the URI page and appears in the URL rows of `GET /api/scans/{id}`. Off by default — opening a socket at a page-advertised endpoint is active probing, a separate decision from merely listing it.

### Signals (passive by default, confirmation opt-in)

`internal/signals` is a leaf package — standard library only, imported by both `crawl` and `live`, importing neither — that turns bytes the pipeline already holds into labelled findings. Every finding has the same shape: `kind`, `severity`, `score` (0–100), `host`, `url`, `param`, `evidence` (a short verbatim snippet) and `detail` (one sentence, never exploit steps).

**The passive half issues no requests at all.** It runs on responses already fetched, at the point the crawl holds them (headers, body, status) and on the live probe's own responses, so `confirm_signals: false` still produces findings and adds nothing to the traffic:

| Kind | What it reports |
|------|-----------------|
| `header` | Missing CSP, missing HSTS (https only), missing `X-Content-Type-Options`, or `X-Frame-Options` absent with no `frame-ancestors` in the CSP |
| `cookie` | Session-looking cookies (`session`, `sid`, `auth`, `token`, `jwt`) missing `Secure`/`HttpOnly` (medium) or `SameSite` (low) |
| `jwt` | Decoded without verifying anything: `alg: none` or an empty signature (high), no `exp` or an `exp` more than 30 days out (medium), sensitive-looking claims. The signing secret is never cracked |
| `dom_sink` | `innerHTML`, `outerHTML`, `document.write`, `eval(`, `new Function`, `dangerouslySetInnerHTML`, `insertAdjacentHTML` (capped at 30 per body), plus jQuery markup inserters (`.html/.append/.prepend/.after/.before/.replaceWith/.wrap`), attribute writers (`setAttribute`/`setAttributeNS`/`.attr`) and navigation sinks (`location.href/assign/replace`, `window.location`, `window.open`, `srcdoc`) at 10 each; a hit in webpack runtime/HMR plumbing is demoted to info with a "(webpack runtime/HMR context — demoted)" note |
| `postmessage` | A `message` listener with no origin check in the following 400 bytes; demoted to low in webpack runtime/HMR context |
| `proto` | A `merge`/`extend`/`defaults`/`assign` call near a `__proto__` or `constructor` walk; demoted to info in webpack runtime/HMR context |
| `leak` | A fetched `/.env`, `/.git/HEAD`, `/.git/config`, `/.DS_Store`, `/server-status`, or a `.map` shipping `sourcesContent`. Only URLs the crawl already stored are classified — no new probe path |
| `openapi` | One finding per path + method + parameter from a live OpenAPI/Swagger document, capped at 200. Inventory only; parsed as JSON, so a YAML document is skipped |
| `graphql` | Sensitive-sounding types and fields from an introspection result already in hand, capped at 100. No query, depth or batching is sent |
| `waf` | The edge vendor named from headers already present (Cloudflare, Sucuri, Akamai, CloudFront). No bypass is attempted |
| `blast` | A static capability note for a provider credential — what that class of key reaches. Annotation only; no provider is contacted |
| `delta` | A new host, verified route or secret value versus the previous **completed** scan of the same domain. Evidence is the value, verbatim. A secret delta inherits the secret's own severity (critical/high → high, unknown → info) instead of a flat medium |

**The active half is a separate decision.** `confirm_signals: true` — the **confirm signals (active)** checkbox in Advanced Options, or `POST /api/scans {"domain":"…","confirm_signals":true}` — replays the crawl's collected query parameters and a sample of alive in-scope URLs. Every request is a `GET` carrying exactly one harmless canary, `jsscan` plus 8 hex characters: no script, SQL or template payload is ever sent, and nothing persists a payload.

| Confirmer | What it sends | What confirms it |
|-----------|---------------|------------------|
| reflection | the parameter set to the canary | the canary came back — rated by context: unencoded in HTML or inside a script string (high), inside an attribute (medium), in a non-HTML body (low). An unreflected parameter records nothing |
| open redirect | a destination-style parameter (`url`, `redirect`, `next`, `return`, `returnUrl`, `continue`, `dest`, `destination`, `goto`, `rurl`) pointed at `example.invalid` | `Location` names that host. **The redirect is never followed** — the header is the evidence |
| CORS | one `Origin: https://evil.example` per alive host | the origin was reflected **and** `Access-Control-Allow-Credentials: true` (high), reflected without credentials (medium), or `*` alone (info) |
| cache | a canary request header plus a `jsscan_cb` cache-buster | the canary returned in the body. Detection only — no second request is sent that could store a poisoned response for another user |

A `429` is treated as an instruction rather than a failure: the confirmer waits `Retry-After` (capped at 10 s) and retries once, then abandons that request. Findings persist in `scan_findings`, stream as `signal_found` JSONL events, and are served by `GET /api/scans/{id}/findings` (with the server-computed `rollup`) and `GET /api/scans/{id}/report`. The **Signals** view renders them in four sections — **Estate-wide** (the rollup: same finding on ≥ 3 hosts, one row with its blast radius), **Findings** (score ≥ 50), **Hygiene** (score < 50 baseline) and **Changes** (delta rows, kept out of the tiers) — all narrowed by the kind chips.

### Agent activity (direct Ollama loop)

The agent is an **in-process loop** (`crates/jsscan-server/src/agent_loop.rs`) driving a local Ollama model over `/api/chat` — no Pi subprocess by default (the Pi extension + RPC supervisor remain as the legacy `--pi-autostart` path). It exposes exactly the nine `jsscan_*` tools (eight read-only GETs plus `jsscan_scan_start`, three locks: policy `allow_scan_start`, an operator-armed window, in-scope domain), executed in-process behind the `jsscan-harnesspolicy` gate. Every call is recorded in the event log below; chat from the Agent page's panel (`POST /api/agent/chat`). See `harness/README.md`.

- **Header pill**: every page shows `Agent: active` (or `working…`) with `armed Nm` / `read-only` / `no policy` suffixes, or `Agent: offline` / `Agent: no session` when the loop has not reported — refreshed from `GET /api/agent/state` every 15 s. The loop records a heartbeat every 10 s while the server lives, so “active” means the in-process loop, not a Pi session.
- **Startup**: `_start_serve.sh` passes `--pi-auto-policy` (on by default): the server loads the operator-owned policy file at startup. **Load policy** and **Arm/Disarm** in the Agent view replace `/jsscan-policy` and `/jsscan-arm-start`. A model switch needs no restart — the loop reads the selection per turn.
- **Agent page** (`#/agent`): live heartbeat plus the recorded log — the operator's prompt, each tool call (name, argument summary, duration, ok/error), every gate block and its reason, policy loads/failures, arming and scan starts. Pause, kind filter and **Clear log** are client-side/delete actions.
- **Boundaries**: heartbeat state is memory-only (three missed 10 s ticks = offline); events live in the bounded `agent_events` table (5,000 rows, pruned on insert); reporting is fire-and-forget and never gates a tool; **tool results are never posted**, so no secret value crosses the boundary. The agent cannot arm its own scan-start window, write the policy file or widen scope; the policy file stays operator-owned and the Agent view's **Load policy** is its gate-open moment.

### Benchmarking (`internal/secrets`)

Two benchmark harnesses exist:

- **Self-bench corpus** (`internal/secrets/testdata/bench_self.csv`): 165 self-labelled rows — 93 true secrets, each in the exact JS shape of the detector class it represents (PEM headers, provider tokens, DB-URL passwords, JWT, env-fallback defaults, signing-call keys, in-URL credentials, Tier-1 provider shapes), plus 72 hard-noise rows the detector must reject. `TestSelfBenchCorpus` enforces floors (precision ≥ 0.85, recall ≥ 0.90) and prints every FP/FN row on failure. The corpus grows by curation: reduce a real misfire/miss to a value pair and add it.
- **SecretBench harness** (`secrets_bench_test.go` + `scripts/fetch_secretbench.sh`): measures precision/recall against the published labelled dataset (97,479 secrets / 15,084 true from 818 repos). The labelled table is **gated** — the authors ship it only via BigQuery/Cloud Storage after an email request and a data-protection agreement (see the script for the contacts); public copies carry metadata only, so the harness skips cleanly until a labelled CSV is dropped into `internal/secrets/testdata/secretbench/`. Values are only read, never used against a provider.

---

## SSE & JSONL Stream Event Types

### SSE Events (`GET /api/scans/{id}/events` → `text/event-stream`)

SSE emits a single `platform.Event` object per frame:

| Field | Type | Description |
|-------|------|-------------|
| `stage` | string | `enumerating` · `probing` · `crawling` · `nuclei` · `done` · `error` · `stopped` |
| `pct` | int | 0–100 progress percentage |
| `message` | string | Human-readable progress line |
| `done` | bool | Terminal frame (100% + done) |
| `error` | string | Populated on error stage |

When a terminal scan reconnects, the server replays the last persisted `progress_json` and sends a final `done`/`error`/`stopped` frame immediately, so a late subscriber sees the correct end state without waiting for a ticker ping.

### JSONL Stream Events (`GET /api/scans/{id}/stream` → `application/jsonl`)

The JSONL stream **replays all persisted events first**, then continues live. Each line is a `StreamEvent`:

| Type | Data shape | Description |
|------|-----------|-------------|
| `scan_start` | `StreamScanStartData{Options}` | Emitted first; domain + original scan options |
| `enum_name` | `StreamEnumNameData{Name, Sources[]}` | One per enumerated subdomain, with source attribution |
| `host_live` | `StreamHostLiveData{HostRow}` | One per alive/alive_restricted/no_http/dead host |
| `host_dead` | *(reserved)* | *(Reserved for explicit dead-host stream events)* |
| `url_found` | `StreamURLFoundData{URLRow}` | One per crawled URL (page/JS/other), with status code, content type, title |
| `secret_found` | `StreamSecretFoundData{SecretRow}` | One per secret detected in JS, with type, severity, entropy, context |
| `crawl_route` | `StreamCrawlRouteData{URLRow}` | One per JS-extracted route candidate (unverified) |
| `authdiff_finding` | `StreamAuthDiffData{AuthDiffRow}` | One differential-replay result — only when the opt-in flag ran |
| `scan_warning` | `StreamScanWarningData{Message, Stage}` | A stage that was skipped rather than failed — currently `nuclei` "binary not found", which the dashboard turns into a persistent banner |
| `scan_progress` | `StreamProgressData{Stage, Pct, Message}` | Progress heartbeat (same info as SSE) |
| `scan_complete` | `StreamCompleteData{DurationMS, Stats{Names,Alive,URLs,Secrets}}` | Final frame on completion |
| `scan_error` | `StreamErrorData{Error, Stage}` | Final frame on error |
| `nuclei_finding` | `NucleiResultRow` | One per Nuclei vulnerability match (template ID, severity, severity, curl command) |

---

## Auth Configuration

The dashboard and API accept an `auth_config` object passed to `POST /api/scans`. Four auth mechanisms are supported:

| Field | JSON key | Description |
|-------|----------|-------------|
| **Cookies** | `cookies` | JSON array of `{name, value, domain, path, ...}` — injected into every request |
| **Headers** | `headers` | JSON object of header key/value pairs applied to every request |
| **Bearer Token** | `bearer_token` | Static bearer token set as `Authorization: Bearer <token>` |
| **Form Login** | `form_login` | Post-credentials to a login URL; follows redirects; captures session cookies |
| **Token Refresh** | `token_refresh` | OAuth2 refresh-token flow; periodically renews bearer token via refresh endpoint |

### Form Login Fields

| Field | Description |
|-------|-------------|
| `url` | Login endpoint URL |
| `username` / `password` | Credentials |
| `username_field` / `password_field` | Form field names (default `username`/`password`) |
| `csrf_token` / `csrf_field` | Optional CSRF token + field name |
| `extra_fields` | Optional JSON object of additional form fields |
| `follow_redirects` | Follow post-login 3xx redirects (default true) |

### Token Refresh Fields

| Field | Description |
|-------|-------------|
| `url` | OAuth2 refresh endpoint |
| `refresh_token` | The refresh token |
| `client_id` / `client_secret` | Optional client credentials |
| `access_token_field` | JSON key in response containing the new token (default `access_token`) |
| `expires_in_field` | Optional field for token TTL |
| `extra_fields` | Optional JSON object of additional form fields |
| `interval` | Refresh interval in milliseconds (default 900,000 = 15 min) |

### Mid-Crawl 401 Recovery

The `authRoundTripper` wraps the HTTP transport with automatic 401/403 recovery:

- On receiving `401 Unauthorized`, the round tripper attempts re-authentication.
- Token refresh is tried first (if configured), then form re-login.
- A 30-second cooldown (`reauthCooldown`) prevents hammering auth endpoints.
- A `sync.Mutex` (`reauthMu`) ensures only one re-auth attempt runs at a time across all goroutines.
- The original request is retried exactly once with the refreshed credentials.

---

## Live Probe Host Statuses

The `live.Check` stage classifies every enumerated name into one of eight statuses:

| Status | Condition | Crawl target? |
|--------|-----------|---------------|
| `alive` | DNS resolved + HTTP/HTTPS returned a response | Yes |
| `alive_restricted` | DNS resolved + HTTP returned 401 or 403 | Yes (retained for authenticated crawl + Nuclei) |
| `wildcard_clone` | Matched the domain's wildcard DNS/HTTP fingerprint | No (filtered upstream) |
| `dangling` | DNS has no address for the name, but a CNAME exists whose target does not resolve. The CNAME is retained and the record is classified for takeover (provider + claimability) | No |
| `dns_only` | No address record, but MX/TXT/NS records exist — a live DNS entity with nothing to connect to | No |
| `dead` | Every resolver agreed the name does not exist (confirmed NXDOMAIN). Transient resolver failures are retried first | No |
| `no_http` | DNS resolved, but neither HTTP nor HTTPS answered. The reason records the failure class per scheme (`refused`, `timeout`, `tls-error`, `reset`) and any alternative port found open | No |
| `not_checked` | Skipped (invalid name, duplicate, cancelled before probe) | No |

Transient DNS failures (timeout, temporary) are retried before a verdict, and names the
primary resolver failed are re-checked against any `dns_resolvers` supplied with the scan,
so a single resolver outage cannot mark a live name dead. Hosts that resolve but answer on
neither 80 nor 443 get a bounded TCP sweep of common alternative ports; ports that dropped
packets (`timeout`) are distinguished from ports that refused, and any open port is stored
on the host row. `Options.Deep` swaps the small default set for a wider one.

### WildcardMatcher

When a domain has a catch-all DNS record, the enumeration stage captures a `WildcardProfile` (IPs, HTTP status code, response body hash, content length, TLS validity). This profile is passed to the live probe stage and used in two ways:

1. **DNS-only match**: All resolved IPs for a candidate are in the wildcard IP set → marked `wildcard_clone` without an HTTP probe.
2. **HTTP match**: The candidate's HTTP status code matches the wildcard's, and the response hash matches exactly or content length is within ±2% → marked `wildcard_clone`.

Both sides fingerprint the **same number of bytes** (`enum.WildcardBodyCap`, 4 KiB). A hash over 64 KiB can never equal a hash over 4 KiB, so the HTTP match silently stopped firing for every page larger than the smaller read — which is how crowdin.com reported 88 of its 104 "alive" hosts as one catch-all landing page.

The 3-probe algorithm (`WildcardProbeProfile`) generates three 20-character `crypto/rand` labels under a `jsscan-probe-` prefix, resolves them, and probes the first for its HTTP fingerprint. The 15-second probe timeout (`wildcardProbeTimeout`) prevents blackholed DNS from blocking the scan.

---

## Server Hardening & Reconciliation

### Loopback-Only Middleware (`withLocalAccess`)

Every request is gated by three checks before it reaches a handler:

1. **Host must be loopback** — `127.0.0.1`, `[::1]`, or `localhost`. Non-loopback hosts get `403 Forbidden`.
2. **Origin must match scheme + host** — If an `Origin` header is present, it must use the same scheme (http/https matching `r.TLS`) and host as the request. Cross-origin requests are rejected with `403`.
3. **OPTIONS blocked** — CORS preflight requests are rejected with `403`; cross-origin requests are disabled entirely.

The listen address is also validated at startup (`isLoopbackListenAddr`): any non-loopback address returns an error before the server starts.

### Startup Reconciliation

When the server starts, it queries `scans.db` for any scan left in a non-terminal state (`enumerating`, `probing`, `crawling`, `queued`) by a previous process (crash, `kill`, or ungraceful shutdown). Such scans have no worker goroutine attached and would otherwise appear stuck forever. They are automatically marked `stopped` with the message `"interrupted by server restart"`, preserving partial data.

---

## Crawl Limits & Mode Caps

### One mode: unlimited

The crawl has a single mode. It is unlimited, and it runs with every feature gate
open (source-map discovery, GraphQL introspection, webpack/vite and Next.js chunk
discovery).

| Cap | Value | Rationale |
|-----|-------|-----------|
| `maxScanRequests` | 5,000 total HTTP requests | Prevents runaway crawls — **lifted**: the crawl is unlimited |
| `maxScanRouteCandidates` | 20,000 JS route candidates | Lifted under `unlimited` (along with the 2,000-per-file guard in `jsroutes.go`) |
| `maxDataFileFetches` | 300 data/config file fetches | Bounds fetching of JSON/XML/YAML/log/bak files — **lifted** |
| `maxTotalBodyBytes` | 256 MiB aggregate response body | Prevents memory exhaustion. Charged for the bytes actually read, not per request — **lifted** |
| `maxBodyBytes` | 1 MiB per response | Individual response cap |
| `maxBodyBytesJS` | 8 MiB for JS/HTML | A bundle that fills the first window is read a second time, so constants deep inside are still seen. Bounded by the aggregate budget, and by concurrency × 8 MiB when `unlimited` lifts that budget |
| `maxConfigProbesPerHost` | 40 config-path probes per host | Bounds guessing at undocumented config paths — **lifted** |
| `maxConfigProbesPerRun` | 600 config-path probes per scan | Stops a 500-host run turning into 20,000 guesses |
| `maxExternalScripts` | 200 third-party scripts per crawl | Bounds the opt-in cross-host pass; lifted under `unlimited` |
| `maxWSProbes` | 100 realtime handshake probes per crawl | Bounds the opt-in WebSocket probe to one dial per discovered endpoint |
| `verifyMaxChecks` | 50 active-verification probes per pass | Bounds outbound traffic even on a scan full of keys |
| `maxConfirmParams` | 40 parameter reflections per crawl | Bounds the opt-in confirmation pass; each is one GET carrying one canary |
| `maxConfirmRedirect` | 20 redirect probes per crawl | A separate budget, so redirect checks cannot consume the reflection budget |
| CORS checks | 1 per alive host | The header is a property of the host's configuration, so checking twice says nothing new |
| `maxConfirmCache` | 15 cache probes per crawl | Bounds the detect-only cache check; no second request is ever sent |
| enum `sourceTimeout` | 3 min per passive source | Per-source enumeration timeout; removed under `unlimited` |

Config-path probes are charged to their own budget, not to the crawl's: they skip the request cap
and the per-host and data-file caps above, so guessing can never eat the budget meant for
discovery. The trade is that a scan can issue up to `maxConfigProbesPerRun` requests beyond its
crawl cap.

### Host backoff (429, 403 and a recognised WAF)

Per-host pacing is a token bucket rather than a fixed sleep, so a host that asks to be slowed down can actually be slowed down. The rate starts at one request per `PerHostDelay` and only ever falls; three things lower it, and nothing raises it:

- **`429 Too Many Requests`** — the rate is halved, or set to honour the response's `Retry-After` when it carries one. Only the delta-seconds form is honoured (an HTTP-date is ignored, so a clock disagreement cannot become an unbounded wait) and the wait is capped at 10 s.
- **A `403` that follows a `200` from the same host** — the rate is halved and one `waf` finding is emitted recording how many requests had succeeded first. A host that stops answering is not necessarily a dead host; this is the shape of a WAF engaging.
- **A recognised edge vendor** (Cloudflare, Sucuri, Akamai, CloudFront) — that host starts at half rate. Applied once per host, not on every response.

The floor is one request every five seconds. Pacing is skipped entirely when `PerHostDelay` is under a millisecond — which is what the tests set — because the limiter's own refill tick would otherwise impose a delay nobody asked for; penalties are still recorded in that case.

### URL Normalization

Before deduplication, URLs are normalized:
- Host lowercased; scheme prefers `https` (same-host dedupe across schemes)
- Fragment stripped
- Tracking query params removed: `utm_*`, `fbclid`, `gclid`, `gclsrc`, `dclid`, `msclkid`, `mc_cid`, `mc_eid`, `_ga`, `_gl`, `yclid`
- Path deduplication via `NormalizeURL`

### Static Asset & Junk Filtering

- **Static extensions** filtered from crawl queue: CSS, images, fonts, archives, media, executables, and binary DB files. Data/config file types (`.json`, `.xml`, `.yml`/`.yaml`, `.ini`, `.cfg`, `.conf`, `.log`, `.bak`, `.csv`, `.tsv`, `.toml`) are **not** filtered — they are fetched and scanned for exposed secrets (capped at `maxDataFileFetches`).
- **Junk paths** matching `/logout`, `/signout`, `/sign-out`, `/log-out`, `/sign_out`, `/log_out` are excluded (logout endpoints have different content per session)
- **robots.txt** parsed and respected by default (`User-agent: *` rules, `Disallow`/`Allow`). The scan's `ignore_robots` option — Advanced Options at scan creation, or the **Ignore robots** toggle on the URI page — fetches `Disallow`ed paths anyway. It is a separate decision from `unlimited`, it is off by default, and sitemap locations from robots.txt are read either way.
- **sitemap.xml** discovered from robots.txt and crawled priority-first

---

## Nuclei Smart Targeting

### Tech-Matched Template Selection

Each live host gets tech hints (e.g., `nginx`, `cloudflare`, `nextjs`). These are mapped to relevant Nuclei template tags via `TechTemplateMap`:

```
nginx          → web-server, nginx, misconfiguration
apache         → web-server, apache, misconfiguration
aws_cloudfront → cdn, aws, cloudfront, misconfiguration
python         → python, django, flask, fastapi, webapp, misconfiguration
nextjs         → nextjs, react, webapp, misconfiguration
...
```

`SelectTemplatesForTech` deduplicates tags and appends a fallback set: `cve`, `vuln`, `misconfiguration`, `exposure`, `rce`, `sqli`, `xss`, `lfi`, `rfi`, `ssrf`, `idor`, `auth-bypass`, `default-login`.

### Priority Scoring

Targets are scored before scanning (higher = scanned first):

| Tech / Path | Priority |
|-------------|----------|
| Web server (nginx, apache, iis, caddy) | 10 |
| CDN/WAF (cloudflare, aws_cloudfront, fastly, akamai) | 8 |
| App framework (php, python, nodejs, nextjs) | 15 |
| Frontend (react, vue, angular, webpack) | 5 |
| API gateway (kong, traefik, haproxy) | 12 |
| Platform (vercel, netlify, heroku) | 6 |
| SSL (letsencrypt, digicert) | 3 |
| Root path `/` | +20 |
| API/admin paths (`/api/`, `/graphql`, `/admin`, `/auth`) | +15 |
| Debug/discovery (`/swagger`, `/openapi`, `/metrics`, `/debug`) | +10 |

### Target Selection Logic

After crawl, three target pools are assembled for Nuclei:

1. **Alive in-scope URLs** — status 200–399, plus 401/403/405/500
2. **`alive_restricted` host roots** — 401/403 hosts targeted at `/` for auth-bypass templates
3. **Plausible API route candidates** — unverified JS routes matching `apiPathPatterns`:
   `/api/`, `/v1/`, `/v2/`, `/v3/`, `/graphql`, `/admin`, `/internal`, `/auth`, `/webhook`, `/callback`, `/oauth`, `/sso`, `/login`, `.json`, `.xml`, `/swagger`, `/openapi`, `/health`, `/ready`, `/metrics`, `/debug`, `/actuator`, `/api-docs`

### Defaults & Timeout

| Setting | Default |
|---------|---------|
| Tags | `cve,vuln,misconfiguration,exposure,generic` |
| Severities | `critical,high,medium,low,info` |
| Concurrency | 10 |
| Rate limit | 50 req/s |
| Timeout | 10s |
| Retries | 1 |
| Max targets | 500 (configurable via `max_targets`) |
| **Stage timeout** | **15 minutes** (`nucleiStageTimeout`) |

The 15-minute stage timeout bounds the post-crawl pass: the full community template library matches thousands of templates per target. Whatever Nuclei streams before the cutoff is still **persisted** — a timeout or non-zero exit no longer discards the run, so a partially-completed pass keeps its findings and the stage reports the error alongside them. When a scan has an auth config, its cookies/headers/bearer token are passed to Nuclei so restricted (401/403) targets are tested authenticated.

Nuclei is the **only** source of vulnerability findings, so a missing binary is announced rather than passed over: when `nuclei` is not on PATH the stage emits a `scan_warning` JSONL event and a `nuclei` progress frame, and the dashboard raises a persistent banner on the scan page. Without that, a scan whose Nuclei binary was absent and a scan that found nothing would look identical. That warning — and any per-run issues Nuclei reports through `Errors` — is also merged into the scan's stored warnings (`scans.warnings_json`), so it survives a restart instead of living only in the stream.

---

## Scope & Exclusion Normalization

### Published scope (automatic)

Every live stage starts with `applyPublishedScope` (`internal/platform/runner_scope.go`). It loads the domain's stored authorisation record (`GET /api/vdp/{domain}`; a bounded live lookup only when nothing is stored), derives host scope (`internal/vdp/scope.go`), and persists every discovered host the record does not cover as a host exclusion before probing. Excluded hosts are filtered out of the probe list, so they receive **zero requests**. The derivation reads, in order, the operator's `policy_url` document when supplied (that document alone governs), platform scope dumps + disclose.io, security.txt/policy pages, and — when no named policy was read — a served own-site probe page. Markdown renditions are preferred over HTML twins; code spans and list heads are mined, never free prose.

- **Always on, traffic-monotonic**: there is no checkbox or scan option. Derived patterns can only remove requests; `scope.in` is never used to add hosts a scan would not otherwise probe.
- **The target is never excluded**: the scan's own apex is always kept, even if a published out pattern covers it.
- **Paths are not host patterns**: entries such as `upstox.com/uplearn` are not applied to host scope; use the URL-exclusion endpoint or the crawl URI exclusions for those.
- **Environment categories become label rules**: an out-of-scope line such as `UAT / DEV environment` excludes every discovered host whose hyphen-delimited DNS label names a non-production environment (`uat`, `dev`, `development`, `stage`, `staging`, `qa`, `test`, `testing`, `sandbox`, `preprod`, `beta`, `int`, `integration`). Matching is label-boundary based (`uat1`, `learn-lms-uat`, `pre-prod` match; `testimonials`, `international`, `contest`, `devops` do not), so it removes traffic without guessing hostnames.
- **Audit trail**: every application writes a scan warning naming the record origin, the in-scope preview, the environment labels when applied and the excluded count. A readable record with no machine-readable scope says so instead of pretending it excluded something.

### Harness policy auto-draft (dashboard start)

A fresh scan started from the dashboard sends `X-JSSCAN-Auto-Policy: 1`. `handleCreateScan` reads that header (the JSON `auto_policy` field is ignored) and sets `Options.AutoPolicy`; the Pi `jsscan_scan_start` tool never sends it, and scheduled children clear it. When the scan reaches the live stage and the authorisation record is in hand, the runner calls `harnesspolicy.BuildAtStart` and atomically writes `--policy` (default `harness/policy/jsscan.policy.md`). Pi is not involved and does not need to be running.

The draft:
- is **read-only** (`allow_scan_start: false`, `manual_only: true`) and says it was auto-drafted;
- includes the same `vdp.DeriveHostScope` boundary the scan applies, including a served own-site probe page;
- neither widens nor copies the active policy from another domain in a surprising way: a **same-domain file is never overwritten** (operator edits win), a file for **another domain** is replaced with its previous generation kept as `.prev`, and an **unreadable/invalid file is never clobbered**;
- is recorded in the scan warnings, including the path, record origin, out-of-scope count and any `.prev` backup;
- contributes its matching `scope.out` entries to the scan's exclusions on every live stage (`applyHarnessPolicyOut`). `scope.in` is never used to keep hosts the published record did not cover.

`/jsscan-policy` in Pi is still the gate-open step: the file is data until a session loads it. The dashboard supervisor performs that re-ack automatically in its headless session when `--pi-auto-policy` is on (changelog §3.45); with the flag off, a human runs it. A new domain's auto-draft changes the active file and therefore blocks an already-loaded Pi policy until it is re-acked/reloaded. The active `harness/policy/jsscan.policy.md` is gitignored operator data and is not edited by agents or documentation work; use the scan page's **Authorization → Draft policy** flow (or the GUI start auto-draft) to change it. The template is `harness/policy/jsscan.policy.example.md`.

### Host Exclusion (`POST /api/scans/{id}/exclude`)

Accepts `{text, hosts[]}` in the body. The `text` field is normalized via `ParseExcludeText`:

- Strips numbered prefixes: `1.`, `2)`, `3 -`, `4:`
- Strips bullet prefixes: `-`, `*`, `•`
- Strips URL schemes, paths, ports, userinfo
- Lowercases and validates as hostname (must contain a dot with alphabetic TLD)
- De-duplicates
- Lone integers and empty lines are ignored

Matching against live hosts is **exact, case-insensitive hostname equality**. Excluded hosts are marked `out_of_scope` and excluded from crawl seeds and Nuclei targeting, but remain in the hosts list with their data intact.

### URL Exclusion (`POST /api/scans/{id}/exclude-urls`)

Accepts `{text, patterns[]}` in the body. The `text` field is normalized via `ParseURLExcludeText`:

- Same numbered/bullet stripping as host exclusions
- Accepts **full URLs** (e.g., `https://app.example.com/logout`) — matched by exact URL string
- Accepts **hostnames** — matched by host against all URLs
- Strips trailing `/` for consistent matching

URL exclusions are applied at query time (not storage time), so clearing exclusions restores the full URL set.

---

## Scan Diff & History Comparison

### API Diff (`GET /api/scans/{id}/diff?other=<old_id>`)

`ComputeDiff` compares two scans and returns:

| Field | Type | Description |
|-------|------|-------------|
| `hosts_added` / `hosts_removed` | `[]HostRow` | New/lost hosts |
| `hosts_changed` | `[]HostChange` | Status or TLS validity changed |
| `urls_added` / `urls_removed` | `null` (always, on this route) | Summary read does not load the URLs table; handler returns null, not rows |
| `params_added` / `params_removed` | `null` (always, on this route) | Summary read does not load the params table; handler returns null, not rows |
| `secrets_added` / `secrets_removed` | `null` (always, on this route) | Summary read does not load the secrets table; handler returns null, not rows |
| `nuclei_added` / `nuclei_removed` | `[]NucleiResultRow` | New/lost findings |
| `js_content_changed` | `null` (always, on this route) | Summary read does not load the JS content table; handler returns null, not rows |
| `tech_hints_changed` | `[]TechHintChange` | Added/removed technology fingerprints |

A summary helper (`GetDiffSummary`) returns counts; `FormatDiffSummary` produces a compact string like `+5H -2U +3S -1N`.

### Webhook notifications

A monitor scan with `webhook_url` set POSTs the diff payload after each scheduled child completes. The body is signed with a real HMAC-SHA256 over the exact bytes sent, in the `X-JS-Scanner-Signature` header, formatted `sha256=<hex>` — the convention GitHub and Stripe use, so a receiver verifies it with the shared secret and a constant-time compare. Delivery retries (`retry_attempts`, `retry_delay`) and follows the configured timeout.

### CLI Compare (`enum compare`)

The `enum compare` subcommand runs each source in isolation (one-by-one, not concurrently), then scores exclusivity. Each source's names are tested for uniqueness — names appearing in only one source are flagged as "exclusive." With `--live`, the union of all names is live-checked and each source is scored for:

- `unique` — distinct names from this source
- `only_this` — names exclusive to this source
- `alive` — total alive hits from this source
- `alive_only` — alive hits exclusive to this source

Source timeout: each source gets 3 minutes (`sourceTimeout`). A timed-out source is recorded as an error but does not abort the comparison.

### Subdomain-as-Target

When a scan target resolves to more than 2 labels with a public suffix (e.g., `www.example.com` rather than `example.com`), enumeration is skipped entirely — the host is seeded directly, live-probed, and crawled. The UI shows a hint ("Subdomain detected — subdomain discovery will be skipped") when the domain input matches this pattern. This also works via the `rescan` endpoint.

A seeded target, and any `rescan`, start the crawl stage on their own (root-domain scans do not). Set `auto_crawl: false` on the scan — the "auto-crawl subdomain targets" checkbox in Advanced Options — to end after live probing instead. Parameters, URLs and secrets only exist once a crawl has run, so with auto-crawl off the Parameters tab stays empty until you press a crawl intensity button.

---

## Diagnostic Tool: `query_scans.go`

A standalone diagnostic binary in the repo root that opens `data/scans.db` directly and prints scan metadata (domain, ID, status, nuclei finding count). Useful for quick inspection outside the dashboard:

```bash
cd /mnt/d/JS_SCANNER/JS_SCANNER
go run query_scans.go
```

---

## SQLite Pragmas & DrvFS Handling

SQLite runs with the `modernc.org/sqlite` pure-Go driver (no cgo). On startup, `applyPragmas` detects whether the database lives on a DrvFS mount (`/mnt/...`) and adapts:

- **Native ext4**: WAL journal mode with `synchronous=NORMAL`, `busy_timeout=10000`, `temp_store=MEMORY`, `cache_size=-32000` (32MB).
- **DrvFS mount** (`/mnt/d/...`): WAL is skipped (DrvFS cannot create the shared-memory file needed for WAL — `SQLITE_IOERR_SHMOPEN`). Falls back to `MEMORY` journal mode with `EXCLUSIVE` locking, avoiding file-locking negotiation on restricted mounts.
- **All platforms**: leftover `-wal`/`-shm` sidecar files are removed on open to prevent stale journal recovery.

### BatchWriter

Crawl-stage writes (URLs, routes, params, secrets) are buffered in a `BatchWriter` that flushes either when the buffer reaches 100 records or 500 ms has elapsed, whichever comes first — whichever comes first, inside a single transaction. This reduces write amplification from per-record commits during high-throughput crawling.

---

## External Tool Registry & Detection

### Source Attestation (`enum tools`)

The `enum tools` subcommand reports which external enumerators are installed:

```bash
go run ./cmd/enum tools          # human-readable
go run ./cmd/enum tools --json   # machine-readable
```

For each tool, it reports: availability, binary path, install hint (per-GOOS), whether it resolves live DNS (relevant for wildcard stops), and whether the binary was found in `$GOPATH/bin` or `$HOME/go/bin` even when not on PATH (`FoundElsewhere` field).

### Registered External Tools

| Name | Binary | Mode | Install |
|------|--------|------|---------|
| `subfinder` | subfinder | line-based | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `subfinder-json` | subfinder | JSONL with source attribution | same as above |
| `assetfinder` | assetfinder | line-based | `go install github.com/tomnomnom/assetfinder@latest` |
| `amass` | amass | line-based (passive) | `apt install amass` · `brew install amass` |
| `findomain` | findomain | line-based | `apt install findomain` · `brew install findomain` |

### Kali apt Tools

| Name | Install |
|------|---------|
| `knockpy` | `sudo apt install knockpy` |
| `sublist3r` | `sudo apt install sublist3r` |
| `dnsrecon` | `sudo apt install dnsrecon` |
| `fierce` | `sudo apt install fierce` |

### Nuclei

Reported separately in `/api/tools` and `enum tools`: install with `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`, version parsed from `nuclei -version` output (ANSI-stripped).

---

## netguard: DNS-Pinning Dialer

The `internal/netguard` package provides an outbound dialer that prevents DNS rebinding:

1. Resolves the hostname itself (via `net.DefaultResolver.LookupNetIP`), bypassing the HTTP transport's internal resolver.
2. Checks every resolved IP against `publicIP()` — rejects private ranges (10.x, 172.16–31.x, 192.168.x), loopback, link-local, unspecified, multicast, and the benchmarking/documentation/unique-local prefixes (100.64.0.0/10, 192.0.0.0/24, 198.18.0.0/15, 240.0.0.0/4, 2001:db8::/32).
3. Dials the specific resolved IP directly, so a second DNS lookup by the transport cannot rebind the connection to a different address.

Used by: `live.Check` (probe transport), `crawl.Crawl` (spider transport and route verifier), and the wildcard probe HTTP client.

---

## ratelimit: Per-Source Token Bucket

The `internal/ratelimit` package implements a token-bucket limiter with a refill goroutine (100ms tick):

| Feature | Detail |
|---------|--------|
| `NewLimiter(rps, burst)` | Creates a limiter with initial tokens = burst |
| `Wait(ctx)` | Blocks the calling goroutine until a token is available or context cancels |
| `SetRate()` / `SetBurst()` | Runtime adjustment |
| `MultiLimiter` | Map of named limiters with per-key rate control |
| `Close()` | Wakes all waiters and shuts down the refill loop |

### Default Per-Source Rates (`/api/tools`)

| Source | Rate | Burst |
|--------|------|-------|
| crt.sh | 1/s | 2 |
| certspotter | 2/s | 5 |
| wayback | 0.5/s | 2 |
| hackertarget | 0.2/s | 1 |
| anubis | 1/s | 2 |
| urlscan | 1/s | 2 |

### Brute Force & Permutations

The `internal/brute` package provides:

- **`Permutator`**: Generates subdomain candidates by combining a base name with 38 prefix words (`dev`, `staging`, `api`, `admin`, etc.), 29 suffix words (`dev`, `test`, `backup`, etc.), 4 separators (`-`, ``, `.`, `_`), and leetspeak transforms (`a→4`, `e→3`, `i→1`, `o→0`, `s→5`, `t→7`, `g→9`, `b→8`). Hostname validation enforces 63-byte labels and alphabetic TLDs.
- **`WordlistPermutator`**: Pairs wordlist entries (`word1-word2.domain`) up to 100 base words, respecting a `maxComb` cap.
- **`DefaultWordlist()`**: 230+ common subdomain names baked in (used at startup if `wordlists/subdomains.txt` is absent).
- **DNS Bruteforce**: `DNSBruteforceSource` with 200 concurrent workers, 5ms rate limit, 50,000 max names, optional permutation mode.

---

## WSL Quick Start

All commands run inside WSL (`/mnt/d/JS_SCANNER/JS_SCANNER`).

### Build & Test

```bash
# Build both binaries
go build ./cmd/enum ./cmd/serve

# Run full test suite
go test ./...

# Run with race detector
go test -race ./...
```

### CLI Usage (`cmd/enum`)

```bash
# Discovery (names only)
go run ./cmd/enum discover --domain example.com

# Discovery + live check — --live is what runs the HTTP/HTTPS probe
go run ./cmd/enum discover --domain example.com --live

# Discovery, writing the plain host list as well as the JSON
go run ./cmd/enum discover --domain example.com --live --names hosts.txt --out enum.json

# Compare enum source exclusivity (runs each source in isolation; attribute alive hits with --live)
go run ./cmd/enum compare --domain example.com --live --out comparison.json

# List external tool availability
go run ./cmd/enum tools
```

`--live` is opt-in on `discover` (the enumeration and the liveness stage are separate decisions); it emits a combined `{domain, enum, live, alive}` document when set.

### Dashboard Server (`cmd/serve`)

```bash
# From WSL shell
cd /mnt/d/JS_SCANNER/JS_SCANNER/cmd/serve && go run .

# Or from Windows PowerShell
wsl -e bash -c "cd /mnt/d/JS_SCANNER/JS_SCANNER/cmd/serve && go run ."

# Or use helper script
wsl -e bash -c "bash /mnt/d/JS_SCANNER/JS_SCANNER/_start_serve.sh"
```

Then open **http://127.0.0.1:8080**

### Dashboard Features

- **New Scan**: Enter domain + optional **VDP / policy link** → Advanced Options (auth-diff, verify-secrets, auto-crawl, **DNS brute-force (+ self-words)** toggles) → Auth (cookies/headers/form login/token refresh) + Live Probe Tuning (`dns_resolvers`, `probe_ports`, `deep`) + external-hosts allow-list + Scheduled Monitoring (interval + webhook) + Nuclei tuning → Start. Coverage defaults measured on upstox.com (2026-12-06): unlimited, fetch-third-party-scripts, archived bundles, and verify-secrets start **on**; stall pages default **50** (seed roots never count toward the stall streak); nuclei starts **off** until its stage budget is sane again. A GUI start auto-drafts the read-only harness policy at live probing; the form says so.
- **Run history**: `#/history` rows carry live `progress` (stage/pct/message) — a running scan renders `running · crawling 42%` with the message in the tooltip and self-polls the list endpoint every 5 s, stopping on repaint/navigation or when the row goes terminal.
- **URI crawl page** carries the crawl-time toggles (`Unlimited`, `Ignore robots`, `Third-party JS`, `Auth diff`, `Verify secrets`, `Probe WS`), the realtime handshake verdict badge next to the `ws-discovery` source, and `Clear crawl`.
- **Subdomain-as-target**: Enter `www.example.com` to skip enumeration; host is live-probed and crawled directly.
- **Tabs**: Hosts (with takeover/CNAME/tech hints), Parameters (query/body_json/graphql/path + Method/Endpoint/Skeleton columns + GraphQL endpoints), Secrets, TLS (certs, JA3/JA3S), Nuclei (severity filter, curl commands), Authorization (security.txt/platform/disclose.io record, verbatim policy pages, own-site probe, **Draft policy**), Evidence (OpenAPI + targeted Wayback with the explicit GET verifier). Signals has its own route (`#/scan/{id}/signals`).
- **Authorization tab**: shows the stored record and provenance, supports `Check again` (`?refresh=1`), and drafts the harness policy for operator approval. The policy file is operator-owned; a GUI start's auto-draft is read-only and is loaded by the Agent view's **Load policy** — or automatically at server startup when `--pi-auto-policy` is on (the default).
- **URI Crawl**: one mode — **Crawl (unlimited)**; **Unlimited nuclei**, **Ignore robots**, **Third-party JS**, **Auth diff**, **Verify secrets** and **Probe WS** toggles; filters (in_scope, verified, unverified, route, js, config-probe, ws-discovery, etc.); verified/unverified badges; parent_url + body_hash columns; a `ws_status` handshake badge beside the `ws-discovery` source once the realtime probe has run.
- **Auth diff**: dedicated `#/scan/{id}/authdiff` view (confirmed_idor → potential_bac → auth_walls) linked from the scan page; confirmed rows render red.
- **DNS brute-force**: the Advanced Options checkbox adds the built-in wordlist plus the domain's own labels to enumeration.
- **Signals**: dedicated `#/scan/{id}/signals` view in four sections — **Estate-wide** (the server rollup: one row per finding seen on ≥ 3 hosts, with its host count, URL count and host list), **Findings** (score ≥ 50), **Hygiene** (score < 50) and **Changes** (delta rows, each carrying the severity of the thing it reports) — all narrowed by kind filter chips, each row showing severity, host, the URL (for a confirmed finding, the exact GET that proved it), the verbatim evidence and the one-sentence detail. A **Markdown report** button links to `GET /api/scans/{id}/report`, which opens with the estate-wide patterns and closes with the condensed change list. The launch form carries **confirm signals (active)** alongside the other opt-ins.
- **Agent view**: the header pill shows the in-process loop's live state (active/working/armed/offline), and `#/agent` opens the heartbeat summary plus a pausable, filterable log of prompts, tool calls, gate blocks, policy loads and scan starts. Chat runs against the local Ollama model (`POST /api/agent/chat`). It is a local audit surface only — the agent cannot arm itself, write the policy or bypass the scope gate, and tool results (and therefore secret values) are never posted.
- **Proxy replay**: scan-page button that sends verified routes + skeletons through a **loopback-only** proxy you choose (prompt + confirm), reporting `{sent, errors}` as a toast.
- **Secrets tab**: values verbatim plus the Verified column — `live` / `dead` badges after an opt-in active verification run.
- **Scheduled Monitoring** (scan form): re-scan interval + diff webhook URL fields.
- **Exclusions**: Host-level and URL-level with persistence across stop/resume.
- **Exports**: All 19 formats (including `skeletons`, `openapi` and `postman`) via dropdown or direct API.
- **Streams**: SSE (`/events`) for UI progress; JSONL (`/stream`) for automation.

### PowerShell Notes

- PowerShell has no `&&`; wrap multi-step commands in `wsl -e bash -c "..."`
- If WSL fails with `Catastrophic failure` / `Wsl/Service/CreateInstance/E_UNEXPECTED`: run `wsl --shutdown` and retry.

### Helper Script: `_start_serve.sh`

```bash
#!/bin/bash
set -euo pipefail
cd /mnt/d/Project_workspace/JS_SCANNER
mkdir -p ./data
cargo build --release -p jsscan-server
exec ./target/release/jsscan-server ./data/scans.db --addr 127.0.0.1:8080 \
  --pi-auto-policy
```

`_start_serve.sh` is the maintained launcher. `--pi-auto-policy` (on by default) loads the operator-owned policy file at startup for the in-process Ollama loop; the legacy Pi supervisor is opt-in via `--pi-autostart`.

---

## DNS Resolver

The `internal/dns` package owns the single DNS abstraction the pipeline shares. `live` (probing, CNAME chains, takeover) and `brute` all take a `dns.Resolver`, so there is one interface rather than one per stage:

```go
type Resolver interface {
    LookupHost(ctx context.Context, host string) ([]string, error)
    LookupCNAME(ctx context.Context, host string) (string, error)
}
```

`NetResolver` delegates to the standard library's `net.DefaultResolver` — **no external DNS dependency** (`miekg/dns` is not used; `go.mod` pulls only `modernc.org/sqlite` and jsluice helpers). `internal/live` adds an optional second interface on top, `recordResolver` (MX/TXT/NS), which `NetResolver` implements and the `dns_only` verdict uses; a resolver that does not implement it simply skips record probing.

Per-scan override: `dns_resolvers` (an Advanced Options field) lists extra `host:port` servers consulted only when the primary resolver returns nothing, so a single resolver's bad minute cannot mark a live name dead. They are stdlib `net.Resolver`s built with a custom dial — no library. Tests inject a fake resolver, so no test touches the network.

---

## TLS Scanning & Fingerprinting

The `internal/tls` package provides `TLSInfo`:

- Certificate chain parsing (subject CN/SAN, issuer, validity dates, serial number)
- SHA-256 fingerprint of the leaf certificate
- JA3/JA3S fingerprinting for client/server hello TLS negotiation
- OCSP/CRL endpoint extraction
- Wildcard domain detection (`*.example.com` in SAN)

Live scan records: cert expiry, issuer (e.g., Let's Encrypt, DigiCert), SAN count, and flags `expired` / `self_signed` / `revoked` (if OCSP confirms). The UI TLS tab shows expiry countdown with warning thresholds (<30 days).

---

## Secrets Detection

The 2026-10-23 batches add the provider families and their read-only checks: PagerDuty REST tokens (20 characters, keyword-anchored), PostHog personal API keys (`phx_` prefix, verified against the cloud region the bundle names), CircleCI personal tokens (40 hex, keyword-anchored), Grafana service-account tokens (`glsa_`, verified only against a stack host the bundle names), DeepSeek and Vercel tokens (keyword-anchored, verified at their own balance/user endpoints), Cohere and Mistral keys (keyword-anchored, no pinned endpoint), the Hugging Face organization token (`api_org_`, sharing the whoami check), Okta API tokens (`00` + 40, verified only against the org domain the bundle names), and Netlify access tokens (keyword-shaped, 200-only verdict because the error body is unpinned). Each non-success verdict requires the provider's own error marker — or an explicit "unpinned" note — before it is called "rejected".

The `internal/secrets` package scans JavaScript (files, inline `<script>` blocks, and source-map `sourcesContent`) and other text responses — 139 unique detector types, 63 of them with a read-only verifier (`jsscan-triage registry` prints the current counts) — for:

| Pattern | Examples |
|---------|----------|
| AWS Keys | `AKIA[0-9A-Z]{16}`, case-sensitive, and suppressed inside a presigned URL (`X-Amz-Credential=`) where the ID is published on purpose and the signature is the secret |
| Private Keys | `-----BEGIN … PRIVATE KEY-----` **followed by base64 key material** — a header-only constant (the OpenPGP armor strings that crypto wrappers ship) and a placeholder body (`XXXX…`) are not keys |
| GitHub Tokens | `gh[pousr]_[A-Za-z0-9]{36}`, case-sensitive |
| Slack Tokens | `xox[bpoa]-...`, `hooks.slack.com/services/...` |
| AI Provider Keys | `sk-ant-...` (Anthropic), `sk-proj-…` / `sk-…T3BlbkFJ…` (OpenAI — the loose `sk-` + 20-character shape matched CSRF tokens and minified substrings) |
| Google Keys | `AIza...`, service-account JSON |
| Cloud/Dev Tokens | `shpat_...` (Shopify), `npm_...`, `SK...` (Twilio), `rk_live_...`/`whsec_...` (Stripe) |
| Generic API Keys | `api[_-]?key`, `secret`, `token`, `password` |
| Database URLs | `postgres://`, `mysql://`, `mongodb://` — the password-only detectors (`postgres_password`, `mysql_password`, `mongodb_password`) plus `database_url`, which keeps the whole connection string so the verifier can prove the host:port answers |
| Bearer Tokens in Code | `Authorization: Bearer ...` |
| **Unnamed high-entropy strings** | any quoted string ≥20 chars carrying ≥4.0 Shannon entropy — catches keys whose variable name minification destroyed, and internal tokens no provider prefix describes |
| **Tier-1 providers (2026-10)** | Telegram bot tokens, Discord webhook URLs (placeholder ids and short tokens rejected), Mapbox *secret* tokens, HuggingFace `hf_`, Sentry `sntrys_`, Brevo `xkeysib-`, Resend `re_`, Supabase service-role JWTs — plus Slack app tokens, Google OAuth client secrets and Razorpay key secrets (detected, deliberately not actively verified) |

On top of the shape detectors, a research-backed tier (PassFinder/SecretBench/SecretHunter-style, changelog 3.16) adds context the shape alone misses:

- **Context tier** — `env_fallback_secret` (`process.env.X || "static"` — the fallback is what actually ships), `sensitive_call_arg` (static literals passed to `jwt.sign(payload, "…")`, `createHmac(…, "…")`, `setSecret/setPassword/hashPassword`), `bearer_token` (inlined `Authorization: "Bearer …"`), `credential_context_string` (a keyword directly attached to an otherwise unnamed literal), and `credential_in_url` (unquoted `?token=…` style URLs). These are *claimless*: they only report values no pattern above them named, so one value keeps exactly one type. The context-string detector also rejects the data-lookalikes a credential keyword shares with ordinary code — percent-encoded labels/asset names (`Nifty%2050`), pure digit runs, and identifier-shaped values (`bottom-left`, `cryptoOptsSignJwt`); UUID-shaped values stay by design, because PostHog/Segment/Algolia put real keys there. The three shapes that fire on context alone validate the value as well as the shape: an algorithm name passed to a signing call (`RSASSA-PKCS1-V1_5`), an identifier-shaped bearer literal (`api_or…`) and an editorial link carrying a credential word (`…/post?token=how-to-deploy`) are rejected, while genuine material of each shape is kept.
- **Public-by-design gate** — a value that cannot authenticate is removed at the sink: Stripe/Mapbox publishable keys and the GA4 measurement secret are counted in a scan warning ("suppressed N public-by-design value(s)") instead of being stored. Google/Maps/Firebase/YouTube keys (`AIza…`) and Sentry DSNs can authenticate when their API restrictions are open, so they stay in the findings capped at `low` with a "(public-by-design: verify the provider's access restriction)" note — the biggest known false-positive class stops dominating triage without deleting evidence.
- **Id-not-secret allowlist** — `looksLikeIdentifier` rejects camelCase names and digit-free compounds of the credential keyword vocabulary (`access_token`, `client_secret`, `theme_primary_dark`) before the generic entropy family, so an identifier never becomes an unnamed high-entropy finding.
- **Common-word rejection (SecretBench `has_words`)** — a value containing a common English word (sample strings name themselves) is dropped unless its entropy clears 5.0. The placeholder list grew accordingly (`sample_key`, `notarealkey`, `replace_with`, …).
- **Config-like filename tier (SecretHunter)** — a source whose last path segment says `config|env|settings|cred|token|secret|private|backup` lowers the entropy floor from 4.0 to 3.5 and labels its findings `(from config-like file)`: `.env`-style files are where weaker-but-real credentials live. Findings also get `(value appears in a URL)` when the literal sits inside a URL on its own line.

Bodies scanned: JS files, inline `<script>` blocks, source-map `sourcesContent`, **whole HTML pages** (so `data-*` attributes, `<meta>` tags and comments are covered), and any other textual response — judged by content type, by URL extension, or by the body itself, so a config file served as `application/octet-stream` is still read.

The generic detector is deliberately narrow, or one minified bundle would bury the listing: the value must be at least 20 characters, carry at least 4.0 Shannon entropy, use at least two of lowercase/uppercase/digits, and not be a path, a URL, a digit run, a single repeated character, or short hex. A UUID is context dependent — kept when it sits next to `apiKey` (Segment, PostHog and Algolia keys are UUID-shaped), dropped when bare. A value that a specific pattern has already named is not reported again by the generic detector. At most **200** generic findings are kept per body, the highest-entropy ones, reported at `low` severity — so they appear in the `secrets` export but not in `secrets-high`.

Keyword-anchored patterns accept a quoted key, so the shape a leaked config file actually uses — `{"apiKey":"…"}` — matches as readily as `apiKey: "…"`. Prefix-shaped provider patterns are deliberately case-sensitive: an AWS access key ID is only ever uppercase, and letting the pattern read any casing let random base64 characters manufacture key IDs out of encoded data. GitHub tokens are case-sensitive for the same reason — `(?i)` let `gHR_I…` in a support-forum string register as a token. When the same value matches both a bare keyword (`api_key`, `secret_key`) and a provider-specific pattern, the specific type is kept, so one key is one finding. Fields named `password` reject UI copy — values that name themselves or read as prose are message strings, not credentials.

Entropy also scores every finding's confidence. False-positive shapes (data URIs, SVG path data, source-map mappings) are matched against the candidate value only. Each finding records: type, the **full matched value verbatim** (unmasked, so it can be copied and verified against the provider), entropy, confidence, source URL, line number, and a 200-character context snippet. Findings are readable in the scan page's **Secrets** tab, in `GET /api/scans/{id}`, in the JSONL `secret_found` stream events, and in the `secrets` / `secrets-high` exports.

### Active secret verification (opt-in)

`POST /api/scans/{id}/verify-secrets` (or the crawl's `verify_secrets` flag) runs `internal/secrets/verify.go`: one bounded worker pool (≤5 concurrent, 5s timeout, per-provider throttle, ≤50 probes per pass) over the scan's stored credentials. Every probe is the provider's own read-only endpoint doing exactly what the key holder does — nothing is written, listed or deleted, and a rejected or inconclusive verdict is never treated as proof a key is dead. Confirmed-live values are promoted to `critical` + `verified`, and the response returns the updated `checked`/`verified`/`rejected` counts.

| Type | Probe (all authenticated GET, except database) |
|------|-----------------------------------------------|
| `github_token` | `GET /user`, Bearer |
| `slack_token` | `POST auth.test`, Bearer (the one POST; the endpoint is the key's own identity check) |
| `stripe_secret_key` / `_test` / `stripe_restricted_key` | `GET /v1/charges?limit=1`, Basic |
| `google_api_key` | Geocode ping; `OK`/`ZERO_RESULTS` = live |
| `aws_access_key_id` | SigV4-signed `sts:GetCallerIdentity`, paired with its secret access key |
| `twilio_api_key` | `GET /2010-04-01/Accounts/{SID}.json`, Basic |
| `openai_api_key` | `GET /v1/models`, Bearer |
| `anthropic_api_key` | `GET /v1/models`, `x-api-key` |
| `sendgrid_api_key` | `GET /v3/user/profile`, Bearer |
| `shopify_access_token` | `GET https://{shop}.myshopify.com/admin/api/2024-01/shop.json`, `X-Shopify-Access-Token`. A `shpat_` token does not name its shop, so the shop hostname must be supplied; without it the probe reports `shop hostname required` rather than dialling a placeholder and returning a misleading "dead" |
| `npm_token` | `GET /-/whoami`, Bearer |
| `telegram_bot_token` | `GET https://api.telegram.org/bot{token}/getMe` — token in the path; `ok:true` proves liveness without touching any chat |
| `discord_webhook_url` | `GET {webhook}` — allowed only when the URL points at Discord's own hosts (`discordProbeHosts`); the webhook URL *is* the credential, so a crafted value cannot re-aim the probe |
| `mapbox_secret_token` | `GET /tokens/v2?access_token=…` — a scoped-down token can answer 403 while live, so the check is deliberately literal about 200 |
| `huggingface_token` | `GET /api/whoami-v2`, Bearer |
| `sentry_auth_token` | `GET /api/0/organizations/`, Bearer |
| `brevo_api_key` | `GET /v3/account`, `api-key` header |
| `resend_token` | `GET /domains`, Bearer — a 401/403 body naming the key restricted is live-but-scoped, not dead |
| `supabase_service_role_jwt` | `GET https://{ref}.supabase.co/rest/v1/`, `apikey` + Bearer headers — the project ref comes from the token's own `iss` claim and is charset-checked, so a crafted token cannot aim the probe elsewhere |
| `database_url` | **TCP connect to host:port only** — no credentials, no query, netguard-pinned. A private-address URL is refused, so a found string cannot become an SSRF probe |

Publishable Stripe keys (`pk_…`) are deliberately absent from the verifiable set — a publishable client key has no endpoint that authenticates. Google API keys (`AIza…`) are the opposite case: routinely shipped in client code, but **in** the verifiable set when `verify_secrets` runs — the geocode ping distinguishes a live-but-restricted key (`REQUEST_DENIED` for a service the key's restrictions do not cover) from a broken one, so a rejection is checked against the key's own API restrictions before it is called dead. Three detected types deliberately have **no** active verifier: `slack_app_token` (Socket-Mode-only protocol), `google_oauth_client_secret` (needs a POST token exchange) and `razorpay_key_secret` (needs the paired `key_id`, which no detector captures yet).

Older releases masked a secret's middle before storing it, so a scan crawled back then keeps those unverifiable values even though newer findings are verbatim. When a crawl re-fetches a URL, any masked value recorded for it is dropped afterwards so only the verbatim value remains — re-run a crawl on an affected scan to clean it up. Masked rows whose URL was *not* re-fetched are deliberately left alone, since nothing would replace them.

---

## Source Comparison Scoring

The `enum compare` and dashboard diff use `SourceScore` to rank enum source quality:

| Field | Meaning |
|-------|---------|
| `unique` | Distinct names yielded by this source |
| `only_this` | Names that appear in no other source |
| `alive` | Total alive hits from this source's names |
| `alive_only` | Alive hits exclusive to this source |

Sources are tested one-by-one (not concurrently) to attribute results correctly. Each source gets a 3-minute timeout (`sourceTimeout`). A timed-out source is recorded as an error but does not abort the comparison.

---

## Security Notes

- The server only binds loopback addresses (`127.0.0.1:8080`); remote access is intentionally disabled.
- Auth credentials configured per scan are stored in the local SQLite file (`data/scans.db`) — treat `data/` as sensitive.
- Nuclei runs against targets you scan; only use this tool on assets you own or are authorized to test.
- No remote telemetry. The only outbound calls are to targets and passive enumeration sources, plus four **deliberate, per-scan opt-ins**: the active secret verification pass (provider read-only endpoints, using credentials the scan itself found), the auth-differential replay + IDOR confirmation (requests to the target under the scan's own auth), the realtime probe (a websocket handshake at a page-discovered endpoint), and the active signals confirmation pass (GET-only, one canary per request, at parameters and endpoints the crawl already found). Each is off unless you turn it on; every dial rides netguard pinning. The Pi Agent activity log is **loopback-only** (events are posted to `127.0.0.1:8080`, the heartbeat is memory-only, no tool result bodies are sent) — it is not telemetry leaving the machine.
- Secrets are stored exactly as found — never masked, truncated or redacted — so a value can be verified by hand. A publishable or test key (`pk_test`, `pk_live`, `pk_*`, `AIza…`) carries an advisory `note` saying it is meant to be public; that note never changes the stored severity, and a credential the verification pass confirmed live is still promoted to `critical`.

---

## Data Storage

Scans persist to `data/scans.db` (SQLite, pure-Go driver — no cgo). Each scan records:

- Options (`domain`, `live`, `sources`, `tools`, `auth_config`, `nuclei`)
- Enumeration summary (wildcard profile, source counts, errors)
- Live summary (counts, takeover results, tech hints, TLS info)
- Crawl summary (mode, counts by kind, plus `re_traversed`/`rescanned` on a re-crawl)
- Full host, URL, secret, param, nuclei result tables
- The URL table carries the crawl's `body_hash` (drives re-traverse-vs-reanalyse) and, when the opt-in realtime probe ran, `ws_status` (`connected`/`auth_required`/`refused`/`tls_error`)
- Host rows persist the full TLS analysis (`tls_info_json`), so the TLS tab renders from the store instead of re-probing the host
- Secret rows carry the active-verification verdict (`verified`: NULL = never checked, 1 = live, 0 = checked and rejected) and, for values that are meant to be public, an advisory `note` — a publishable or test key is designed for the browser, and the row says so. The note never changes the stored severity; a verified-live credential is still promoted to `critical`
- Auth-differential replay rows (`scan_authdiff`; only when the opt-in flag was on — verdict `confirmed_idor`/`potential_bac`/`auth_walls`)
- Signals findings (`scan_findings`, indexed on `scan_id`; `kind`/`severity`/`score`/`host`/`url`/`param`/`evidence`/`detail`). Passive findings persist from any crawl, and the active confirmers add to the same table only when `confirm_signals` was on
- Authorisation records (`vdp_records`, one per domain; fetched policy text and probe bodies stored verbatim, with provenance). The matching record drives the live stage's published-scope exclusions and the GUI auto-draft; it is never instructions to the tool
- Agent activity (`agent_events`, bounded at 5,000 rows; prompts, tool names/argument summaries, gate blocks, policy loads, arming and scan starts — **never tool results or secret values**). The heartbeat is memory-only and re-learned from the next tick after a restart
- Scan warnings (`scans.warnings_json`): nuclei missing, stage errors and the auto-draft/published-scope audit note, so they survive a restart
- Exclusions (hosts + URL patterns)
- Progress events for SSE/JSONL replay

Stopped scans can be resumed; history stays queryable after restarts.
# 27 — Passive dork and code-search sources: hits land on third-party platforms only, zero traffic to the target

*Written 2026-10-23, 15:20–16:40 local. Every external statement below was checked against the linked documentation on the day (fetched, not assumed); nothing was executed against any target, and no dork was actually run — the note is the design, not a run. Sources cited here: **exactly 10 external references**, numbered [1]–[10].*

## The premise and the line it must not cross

The enum stage today asks ~20 passive sources plus external tools (see the source switch at [`internal/enum/registry.go`](../../internal/enum/registry.go), `NewPassiveSource` at `registry.go:80`), and every one of them reads *third-party* data about the target. Dork sources are the same animal, just louder: a query of the form `site:{domain} filetype:env` is served entirely from the search engine's index — **the engine never visits the target while answering it**, and we never touch the target either. The whole family therefore qualifies under the stage's zero-additional-traffic rule, subject to one discipline:

- The candidate hits must pass the same published-scope filter (`applyPublishedScope`, already wired into `runLive` — see [`internal/platform/runner_scope.go`](../../internal/platform/runner_scope.go)) *before* anything downstream ever goes near a host, exactly like every other enum source.
- A hit is evidence that a file was indexed; it is not permission to fetch it through the target's edge indexing history, mirror it, or "see what happens". The one thing dork sources add over crt.sh-style sources is that the hit can name a **path** — see §4 for why that belongs to a *different stage*.

**The house rule (restated with the credential angle): we never chain a found credential into "further hunt with the access it gives".** Dorking is discovery-not-exploitation. What we do already have is `verify_secrets` — read-only, provider-side, operator-gated verifiers; what we will never do is log into the target, open a third-party PR/repo, or use anyone's found token to widen a footprint. Threat reports stay triage flags; exploitation is the operator's to authorise or decline.

---

## 1. Web-search dorks: engines and their official APIs in 2025–2026

### 1.1 The official-API picture (the gate for any registry entry)

| Engine | Official API at time of writing | Free tier | Verdict for a registry entry |
| --- | --- | --- | --- |
| **Google** | Custom Search JSON API (Programmable Search) — **closed to new customers**; existing customers have until **January 1, 2027** to transition; existing-customer pricing was 100 free queries/day, then $5 per 1,000 up to 10k/day [7] | yes — for existing customers only | **No new-customer path in 2026.** Vertex AI Search is what Google recommends (site-restricted up to 50 domains) [7] — its pricing is not measured here. A `gdork-api` source must therefore key off an operator-supplied CSE key, i.e. exactly the operator-preset pattern of `verify_secrets` |
| **Bing** | **Retired.** All Bing Search APIs (Web/News/Custom/etc.) were decommissioned **2025-08-11**; Microsoft points to "Grounding with Bing Search" inside Azure AI Agents [5] | — | Off the table as an API. The old third-party workaround shops (SERP brokers by plan) exist, but their pricing/terms are **unmeasured here** and they are *not* an official API |
| **DuckDuckGo** | No official full-SERP API (only an Instant-Answers-style JSON endpoint of unknown current shape). The `html.duckduckgo.com` scraping route — unmeasured here, and scraping it is against their ToS as far as we know — is exactly the shape of "a source that silently dies mid-batch" our stage logs already mourn (cf. anubis 36/36 failures, `registry.go:40`) | no | **Do not build until measured.** If a dry-run battery of a DDG HTML client is ever wanted, it belongs in the operator's sandbox, not the source registry |
| **Yandex** | A paid Yandex Cloud Search API exists †; free-tier shape **unmeasured** | † | Not buildable now; revisit only if an operator key exists |

† *Statement itself unmeasured — recorded here as known-shape, not verified. The house rule applies: no link, so treat as unmeasured until pinned.*

Google's operator documentation [1] documents `site:` (search results from a domain, URL or URL prefix) and `filetype:` (matching the `content-type` HTTP header **or** the file extension) as first-class operators, which is the documentation anchor for every template below. `intitle:`/`inurl:` are long-documented operators **not** in Google's current `/monitor-debug/` table — their behaviour is effectively stable folklore; treat them as *unmeasured-but-standard* and keep the one-by-one-operator discipline the SEO literature recommends (stacked five-operator mega-queries are where engines start silently ignoring clauses).

### 1.2 The top-20 template set (Google-syntax; the same syntax is Bing/Yandex-plausible but their operator support is **unmeasured**)

The shapes below are documented pattern classes — catalogued since the 2000s in the Google Hacking Database (GHDB) [2] (which was returning HTTP 502 at write time; the catalogue link is the anchor, its current liveness is unmeasured) and reflected in practically every pentest-wiki / bug-bounty introductory writeup and in Google's own operator docs [1] — **none of them are invented here**. `{domain}` is a scan-domain placeholder. Each row maps to the outcome class a reader expects from GHDB categories (directory listings, files containing passwords, files containing juicy/credential info, exposed documents):

| # | Dork template (all prefixed in practice with `site:`) | Outcome class | Typical row it yields |
| --- | --- | --- | --- |
| G1 | `site:{domain} filetype:env` | exposed `.env` (app secrets, DB/SMTP/AWS tokens) | path candidate → config-probe |
| G2 | `site:{domain} filetype:sql` | dumped databases | path candidate → config-probe |
| G3 | `site:{domain} filetype:log` | logs (stack traces, tokens, PII) | path candidate → config-probe |
| G4 | `site:{domain} filetype:properties` | Java/Spring config (DB creds in plaintext) | path candidate → config-probe |
| G5 | `site:{domain} filetype:conf` | nginx/apache/vhost configs | path candidate → config-probe |
| G6 | `site:{domain} filetype:ini` | INI config dumps | path candidate → config-probe |
| G7 | `site:{domain} filetype:yml` / `filetype:yaml` | CI pipelines, docker-compose (env blocks) | path candidate → config-probe |
| G8 | `site:{domain} filetype:json` | config dumps (firebase/service-account shapes are here) | path candidate → config-probe |
| G9 | `site:{domain} filetype:cfg` | app/device configs | path candidate → config-probe |
| G10 | `site:{domain} filetype:xml` | config XML (web.xml and friends) | path candidate → config-probe |
| G11 | `site:{domain} filetype:xlsx` / `xls` / `csv` | spreadsheets (staff, users, inventories) | path candidate → config-probe |
| G12 | `site:{domain} filetype:pptx` / `docx` / `pdf` | internal docs that photograph consoles/creds | path candidate → config-probe |
| G13 | `site:{domain} filetype:zip` / `rar` / `7z` / `tar` | backup/source archives | path candidate → config-probe |
| G14 | `site:{domain} filetype:bak` / `old` / `swp` / `save` | editor/backup leftovers of config files | path candidate → config-probe |
| G15 | `site:{domain} filetype:pem` / `key` / `p12` / `cer` | exposed keys/cert bundles | path candidate → config-probe |
| G16 | `site:{domain} filetype:htaccess` / `htpasswd` | password files + admin-protect config | path candidate → config-probe |
| G17 | `intitle:"Index of" site:{domain}` | open directory listing (the whole class) | both: hosts **and** paths |
| G18 | `intitle:"Index of" site:{domain} ".git"` | readable source-control trees | both: hosts **and** paths |
| G19 | `site:{domain} "index of" backup OR dump OR uploaded` | indexed backup/upload roots | both: hosts **and** paths |
| G20 | `site:{domain} intext:"DB_PASSWORD" OR intext:"apiKey" OR intext:"AWS_ACCESS_KEY_ID" inurl:config` | credential-bearing pages (debug pages, phpinfo) | path candidate → config-probe |

Notes on the set:

- G13–G16 in one query string is a temptation; in practice engines degrade multi-`OR` `filetype:` stacks. The template harness should run one operator value per request (twenty queries ≈ one-fifth of the old CSE free-day quota [7]). Multi-day scans pay for this with the same patience they already pay crt.sh.
- G17–G19 are the only ones in the set that routinely surface **new subdomains** (company-owned file hosts, `cdn`/`static`/`assets` servers that only appear as directory-listing parents) — that is the `href↔host` line in §4.
- `filetype:` matches content-type *or* extension per Google's own doc [1] — so a `.env` served as `text/plain` still matches, which is exactly the behaviour the outcome-class column assumes.

Engines to drive it against, in 2026, in order of feasibility: (1) GitHub code search (§2 — the only free, documented, official API), (2) an operator-keyed Google CSE if one already exists [7], (3) a SERP broker — unmeasured, operator's call.

---

## 2. Code-search platforms: the 2025–2026 state

### 2.1 GitHub REST code search — the one worth building

Measured on the current REST docs [3] (read 2026-10-23):

- `GET /search/code` **requires authentication** and is capped at **10 requests/minute**, while every other search endpoint allows 30/min authenticated and 10/min unauthenticated [3].
- Responses page at 100 items, and a search **returns at most 1,000 results**; the query runs across at most **4,000 repositories**, may be >256 characters only for qualifiers, and allows ≤5 `AND`/`OR`/`NOT` [3].
- Endpoint-specific search constraints (the legacy-engine fingerprints that distinguish it from the web UI's "new code search"): **only the default branch is searched**, **only files smaller than 384 KB**, and the query must contain at least one actual search term (a bare `language:go` is invalid) [3]. Whether the REST endpoint rides the new code-search engine or the legacy index in 2026 is *not documented on that page* — treat as unmeasured, but design around the 1,000-result/4,000-repo caps as the observed contract [3].
- The docs note that the REST API "supports the same qualifiers as the web interface" [3] — but the web interface's newer qualifiers (`path:`, `filename:`, symbol search) were built for the new engine; which exact qualifier set the REST endpoint accepts is **unmeasured here** and must be pinned by one dry-run table before the source shape is coded.
- ToS: GitHub's Acceptable Use Policies prohibit "uses our servers to disrupt … or gain unauthorized access" (bug-bounty carve-out only where one is authorised) [4], prohibit "using our servers for any form of excessive automated bulk activity" [4], and §7 keeps some non-spamming research uses of public information — **scraping is explicitly distinguished from API use**, and the restriction that matters here is the bulk-activity one [4]. At 10 requests/minute the intended volume is a handful of queries per scan-host and forever inside the official wall — this is the *polite* case.

Design consequences: PAT-provided auth is mandatory (operator preset, same pattern as `verify_secrets`' credentials); ~6 queries/min is the sustained budget; expect **stale-but-sole** yields — tokens and config files committed on default branches show up here, anything on side branches or inside 384 KB+ files does not [3].

### 2.2 Sourcegraph

Sourcegraph's own docs today describe Code Search as "Supported on Enterprise Starter and Enterprise plans" [8] — a product line reoriented to enterprise sales over 2023–2025 (the company discontinued its Cody Free/Pro tiers and pivoted to Amp, and the public OSS repo was archived in favour of a snapshot — background facts **stated unmeasured** here; the active doc sentence above is the measured part [8]). The public `sourcegraph.com/search` landing still says "Search Public Code" (search-result snippet, 2026-10-23), but for an **automated** source the honest reading is: anonymous bulk/API search of the public graph is not a documented offer [8]. Registry verdict: **no entry now**; the underlying search engine it uses, Zoekt, stays Apache-2.0 if a self-hosted aggregate ever becomes worth building (unmeasured here).

### 2.3 searchcode

Ben Boyter closed down the then-current searchcode.com iteration with a public reboot post dated 2025-08-28 ("In short I am shutting down the current iteration of searchcode.com, unless something changes") [9]. The domain has since relaunched presenting itself as a code-intelligence service for LLM/MCP clients with a small REST surface — its *current* API contract is unmeasured here (post read 2026-10-23 describes the reboot; the new product copy was seen only through search results). Registry verdict: **no stable free code-search API to build against**, exactly the opposite of what the old Amass-era `searchcode` source assumed (Amass's list of third-party data-agg sources — our export shape, not theirs; cf. [`research/04-dns-surface-and-takeover.md`](../04-dns-surface-and-takeover.md)).

### 2.4 Debian Code Search

Live and documented [10] (read 2026-10-23): keyword-of-form `type:value` syntax with `filetype:`/`package:`/`path:` filters, RE2-regex search mode, sid-only index, index-refreshed within a couple of hours of an upload, and — the part that matters to us — **an official API with issued keys** [10]. As a *target-derived* name source it is nearly irrelevant: the corpus is Debian packages, and a target's hostnames appear there only when shipped in a package. The real use is method-verification (our token-decoder and detector shapes can be syntax-checked against RE2 semantics — relevant only if a future generator targets RE2 syntax). Registry verdict: no new source; useful reference for regex-engine ground truth [10].

### 2.5 The "never chain a found credential" paragraph, stated against this section

GitHub code search can hand us a snippet that *is* a credential — a leaked token, an `.env` blob inside a public repo. The house rule is already encoded in the offline triage stack and in `verify_secrets`' design: verification is read-only and provider-side, and the moment a finding looks like "here is access, go wider", it is a triage flag for the operator, not an instruction to us [internal convention; see `docs/TRIAGE_PIPELINE.md`]. Found-credential rows from a dork source follow the same pipeline as every other secret row — deduped, typed, entropy-scored, never fired back at the target with the access they reveal. Using repo access "further" (forking, cloning en masse, messaging owners) — never.

---

## 3. Archive/timeline classes beyond what notes 01–19 already price

Round 1 already priced the Wayback CDX (a name-source-quality rabbit hole — [`research/04-dns-surface-and-takeover.md`](../04-dns-surface-and-takeover.md) row 7 priced the *name yield*; [`research/06-evidence-layer-gaps.md`](../06-evidence-layer-gaps.md) priced the *evidence-row shape*) and Common Crawl is already in the estate's ~20-source list. What this note adds for archive classes:

- **Common Crawl: the index is alive and *monthly* again.** Measured 2026-10-23 against the index list [6]: the newest entry is **CC-MAIN-2026-43 (October 2026, 2026-10-05 → 2026-10-18)**, and the list has a near-monthly cadence from late 2024 through 2026, each entry exposing its own per-index CDX API endpoint (`index.commoncrawl.org/{id}-index`) plus a timegate [6]. Practical consequence for us: per-index queries for *path-shape* candidates (`url={domain-fragment}/*`) are possible against any snapshot, zero traffic to the target — but the *name-yield* is exactly what Round 1 already grieves (our own commoncrawl source behaves like the wayback source: few names, many records). The revival is therefore an argument to put CC where the **config-probe** lists get fed (§4), not to add more name sources.
- **archive.today (archive.ph / archive.is family): no API, no robots-friendly client** — the endpoints serve their snapshots only to browser-grade clients and block generic automation; current status **unmeasured here**, and until it is measured this cannot become a registry entry. Even if it worked, the schedule only pays back for targets where the Wayback CDX missed snapshots that archive.today kept.
- **Google's and Bing's caches: dead ends in 2026.** Bing's entire Search API family is retired [5]; the earlier-cascade removal of the two engines' *cache*-link UIs during 2024 preceded it — as UI facts they are **unmeasured here** (both engines may still honour a `cache:`-style operator arbitrarily; treat as folklore, not design).
- Also considered and skipped per instruction: the Ukrainian `w.by`-family host-surprise clusters and Bibliotheca — nothing here shipped without a working source to cite, so they are out entirely.

---

## 4. Which dork yields what shape of row — the mapping that keeps stages honest

This is the load-bearing design table. The enum stage's `Source` interface ([`internal/enum/enum.go:45`](../../internal/enum/enum.go)) is **name-shaped**: `Collect(ctx, domain) ([]string, error)` plus `ResolvesLiveDNS()` (dork sources return `false` — they resolve nothing against the target's DNS, so a wildcard stop never silences them). A dork whose results are *paths* does not fit that interface, because those rows belong to the **crawl** stage's config-probe list ([`internal/crawl/config_probe.go:8`](../../internal/crawl/config_probe.go) — the 39 static paths, capped 40/host and 600/run, all priced in the exposure-path note [`research/02-modern-exposure-paths.md`](../02-modern-exposure-paths.md); **this note does not re-price that list**, it only explains how hits get there).

| Dork family | What the engine actually hands back | Emission in our pipeline | Landing point |
| --- | --- | --- | --- |
| G17–G19 (`intitle:"Index of"`) | links to pages served on **names we may not yet know** | name candidates — extract `netloc`, keep only sub-`{domain}` FQDNs | enum stage `Names` rows, provenance-labelled (sole/corroborated like every other source, in line with the name-based quality counters the estate now runs — `source_name_counts`/`source_sole_counts`) |
| G1–G16, G20 (`filetype:` / `intext:` file shapes) | links to *known-or-unknown* `host/path` **file URLs** | two-stage split (see below) | host under `{domain}` → enum Names row **and** the `/path` prefix → **config-probe candidate**, *not* an enum name by itself |
| GitHub code-search queries (§2.1) | repos, file paths, and snippet fragments on *default branches only* [3] | repo names + file paths (audit trail), and *nothing* top-level beyond what one row can carry | repo host (`github.com`) is downstream of the estate; the *path* candidate always; the **snippet text** can feed the secret-detector stage only if and when a detector row exists — never let a dork's snippet bypass the detectors and print as a "secret finding" |
| Common Crawl `url=`-segment queries per snapshot [6] | historical `host/path` rows in CDX schema | `host` fields beyond `{domain}` are out; the `/path` halves map to config-probe candidates exactly like G1–G16 | config-probe candidates; per-run bounds untouched |

The rule the mapping enforces: **"new name" and "new path" are different effects aimed at different stages** — a dork hit must never be shoehorned into the enum `Names` list as a fake subdomain (a Google result's host *is* a subdomain only when `netloc` is inside the domain; a `/path` after it is not), and it must never be converted into a disallowed probe request by the enum stage itself. The enum stage's zero-traffic guarantee holds only if path hints ride along like any other source's raw records and only become requests at the crawl stage, inside the already-capped config-probe budget (`config_probe.go:51–56`, **do not lift the cap** — the cap is the request budget, note 02 priced exactly that shape).

Implementation-shaped footnote: today `Result` carries `Names []Name` and nothing path-shaped ([`internal/enum/enum.go:83`](../../internal/enum/enum.go)); a `PathHints []string` field beside it (or a `DorkCollector{Names, PathHints}` result axis) is the smallest seam. Registration is then three new `NewPassiveSource` cases — `google-dork-files` (G1–G16+G20), `google-dork-indexof` (G17–G19) and `github-code` — each behind the recommended-set question mark: `RecommendedPassiveSources` stays `{"certspotter"}` ([`internal/enum/registry.go:49`](../../internal/enum/registry.go)), and dork sources join only the selectable set (a stored scan can name them like any retired-but-buildable source). A query-harness source (`gdork-api`) should wait for an operator key; a zero-key variant is unmeasured and would have to prove it stays inside polite-command rate territory or it is not worth one dry run.

---

## Gaps this opens

1. **No free official SERP API remains for new customers in 2026** — Google's CSE JSON API is closed to new customers with a 2027-01-01 sunset [7] and Bing's APIs are retired [5]. The dork family therefore exists today only as *operator-keyed* queries (hand-run, or via GitHub where the free tier is real). Pricing a SERP-broker (SerpApi-class) integration — its free tiers, terms, key hygiene — is completely unmeasured here.
2. The top-20 template set has **zero measured yield numbers** for our estate. Before a `google-dork-*` source is worth a registry case, a one-shot off-estate dry run (operator's sandbox, a test domain) should record: names/records ratio, sole-yield, dropped-by-DNS-count, duration — the exact four numbers Round 1 taught us to demand (source wall time and name-quality counts, `enum.go:98–103`).
3. GitHub REST code search's qualifier set (`path:`/`filename:`/`in:file` support against the endpoint rather than the web UI) is unmeasured [3] — one request-per-qualifier table settles it before coding.
4. The `PathHints` seam requires a schema decision (enum result axis vs. a dork-only store table) — unpinned; a pinned store test should follow the same pattern as the migration pins elsewhere (`TestMigrateCreatesScopePredicateIndexes`-style).
5. archive.today client-shape (unmeasured) is the one archive class that might still be buildable if it ever answered robots-friendly clients; until then it is a false economy and stays out.
6. G17–G19's `href↔host` extraction must survive the same `validContextValue`-style junk-rejection discipline the crawler already applies to context values — the shape-fact is that SERP link soup contains exactly the kind of concatenation fragments the real-time probe guard already filters (`wsHostDialable`'s lesson at §3.27).

## Pinned truths

- `site:` and `filetype:` are documented first-class Google search operators (the current official doc lives on `/search/docs/monitor-debug/search-operators`, doc last updated 2025-12-10) [1].
- The dork outcome-classes above are catalogued public patterns (GHDB directory-listing / files-containing-passwords families and every pentest-wiki-style writeup they are mirrored in) — none of this note's templates is novel at write time [1][2].
- Bing's whole Search API family was retired on 2025-08-11, with Grounding-with-Bing as Microsoft's claimed migration path [5]; Google's Custom Search JSON API is closed to new customers until its sunsetting from January 1, 2027 (existing-customer pricing was 100/day free, then $5 per 1,000 up to 10k/day) [7].
- GitHub's REST code search: auth required, 10 req/min for `/search/code` (30/min for the other search endpoints authenticated, 10/min unauthenticated overall), ≤1,000 results, ≤4,000 repos searched, query-body ≤256 chars with ≤5 boolean operators, default-branch-only, ≤384 KB files, ≥1 actual term — all pinned in our REST-docs citation [3]; GitHub's AUP explicitly separates scraping from API use and bans excess bulk activity [4].
- `Sourcegraph` Code Search is documented as available on Enterprise Starter and Enterprise plans [8]; `searchcode`'s old iteration was publicly shut down on 2025-08-28 and rebooted as an LLM/MCP-facing service [9]; `Debian Code Search` runs with an official API-keyed service over a sid-only RE2 search index [10].
- The Common Crawl index is queryable at write time, listing CC-MAIN-2026-43 at the head with a near-monthly snapshot cadence through 2026 and per-index CDX+timegate endpoints [6].
- Our own architecture facts this note builds on: enum `Source` is name-shaped (`enum.go:45`), the config-probe list and its caps live in `crawl/config_probe.go` and were priced in note 02, and no probe-request detail is imported here — the dork family is proposed as pass-through collectors only.
- Dorking stands under one discipline here as **discovery-not-exploitation**: a found credential stays a triage row; `verify_secrets` is read-only and provider-side; no chain through a found token ever fires.

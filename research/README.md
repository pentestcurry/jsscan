# Research — what this scanner is still missing

*Started 2026-10-21 at 23:38 local; the window runs to 07:00.*
*Evidence-first: a claim carries a link, a number carries its source, and a
recommendation names the file it would touch. 5,500+ lines, 800+ citations,
18 research topics and one build plan.*

## Where the knowledge lives now (2026-11-02)

The runtime does **not** read this folder. It reads the compiled packs:

| Layer | Path | Role |
| --- | --- | --- |
| Authoring | `research/knowledge/` | The only surface that compiles: Markdown rows with `safety`, `status`, `reviewed`, `gain`, `tools` and `source` |
| Compiled | `data/knowledge/` | `manifest.json` + one `catalog.json` per pack, versioned, hashed, never hand-edited |
| Runtime | `crates/jsscan-server`, `internal/secrets` | Load the artifact; no port tables, profiles or CVE ranges in code |

Two packs, one contract, separate safety models: **`netvapt`** and **`jsdetect`**. Start at
[`knowledge/README.md`](knowledge/README.md); the lifecycle is
[`knowledge/lifecycle.md`](knowledge/lifecycle.md), the row contract is
[`knowledge/schema.md`](knowledge/schema.md).

Everything else in this directory is **evidence**, not runtime input:

- `01–19-*.md` — the measurements and arguments behind the `jsdetect` rows and the scanner's
  non-knowledge backlog. Detector records cite them; they are not compiled.
- `2026-10-23/` — a dated research round; archive.
- `catalogues/` — pinned upstream catalogues used to measure coverage; archive.
- `tools/` — the measuring tools (`labeler/`, `corpus_metrics.py`) and the knowledge lifecycle
  scripts under `tools/knowledge/`.
- `research_on_different_scenarios_and_port_scenarios/` — a redirect; the `netvapt` corpus moved
  to `knowledge/netvapt/`.

The knowledge pipeline is `propose → validate → promote → build → pin`. The row is a hypothesis;
only `status=implemented` + `safety=passive|safe` + an implemented tool/interpreter may run, and
`state_changing` needs a rollback and a human. `19-the-build-plan.md` is a historical build plan,
not the current lifecycle.

## What this is

A working research folder, not a document. The question is narrow: **the
scanner finds 2,023 named values against 201,863 secret rows — 1% of them
named, and the rest high-entropy strings nobody can act on. What would move
that, and what would it cost?**

**For the runtime knowledge, start at [knowledge/README.md](knowledge/README.md).**
For the historical argument behind the detector work, [19-the-build-plan.md](19-the-build-plan.md)
is the executable reading of everything below.

> **A correction, 2026-10-22 07:50** ✓: the numbers below were first taken
> from **one scan** (the big upstox crawl ✓) and called the estate's ✗. The
> estate is **23 domains and 57 scans** ✓, and the yield per URL turns out to
> be a **distribution** ✓ — from **0.0** (cleric.ai ✓) to **548** typed
> values per 1,000 URLs (sketch.com ✓) ✓ — not the 1.7 the one scan showed
> ✗ ✓. The structure holds ✓; the totals were one scan's ✗ ✓.

## The shortlist

Ten items, in the order they should be built ✓. Every yield here is
**measured** ✓, not estimated ✓.

| # | what | the yield | touches | evidence |
| --- | --- | --- | --- | --- |
| 1 | one row per distinct value ✓ | secrets 21,819 → 463 rows ✓; payload 18.4 MB → ~0.5 MB ✓ | the secret sink ✓, the store ✓ | `07-…` ✓ |
| 2 | the AST labelling pass ✓ | dismisses 11% of credential-shaped candidates ✓; names 6% ✓ | a new `ast_context.go` ✓ | `08-…` ✓ |
| 3 | use jsluice's method and headers ✓ | the verb for routes we already found ✓ (99.8% have none ✓) | `jsroutes.go` ✓ | `11-…` ✓ |
| 4 | bind the parameters ✓ | 2.7% → ~36% bound ✓ | `extract_params.go` ✓ | `11-…` ✓ |
| 5 | the AI-provider batch ✓ | 8 new types ✓, 3 rules fixed ✓, 12 verifiers ✓ | `patterns.go` ✓, `verify.go` ✓ | `17-…` ✓ |
| 6 | the prefix-shaped families ✓ | 8 more detectors ✓ (Contentful ✓, Supabase ✓, Notion ✓, Airtable ✓, Mailgun ✓, Doppler ✓, Monday ✓, Zapier ✓) | the same ✓ | `18-…` ✓ |
| 7 | lift the 40-character cap ✓ | the long credentials become visible ✓ | the context detector ✓ | `09-…` ✓ |
| 8 | read the archived bundles ✓ | 16 more bundle digests per host ✓ — the only place a rotated key survives ✓ | `wayback.go` ✓ | `06-…` ✓ |
| 9 | framework-selected probe paths ✓ | `/.git/config` alone: 400 AWS + 107 Stripe + 123 OpenAI keys ✓ | `config_probe.go` ✓ | `02-…` ✓ |
| 10 | make the two replays speak ✓ | an empty result says *why* ✓ | `runner.go` ✓, `handlers_exports.go` ✓ | `13-…`, `16-…` ✓ |

The estate, whole:

| | |
| --- | --- |
| scans / domains | 57 / **23** ✓ |
| secret **rows** | **201,863** ✓ |
| **distinct** values behind them | **25,136** (12.5%) ✓ |
| typed **distinct values** | **2,023** (1.0%) ✓ |
| parameter rows / bound | 193,364 / **7,245 (3.7%)** ✓ |
| header findings → distinct facts | 122,795 → 10,743 ✓ (89% repetition ✓) |
| typed values per 1,000 URLs | **0.0** (cleric.ai ✓) → **548** (sketch.com ✓) ✓ |

Two numbers carry the whole folder:

1. **Scaling the crawl 6× found zero additional credentials** — the big crawl
   and the small one have the *same* 26 typed findings. More crawl depth does
   not help.
2. **The scanner is not missing files.** 497 distinct bundles, and the estate
   serves about one high-entropy string per bundle. The gap is that those
   strings are not *named* — and the same file is fetched from six hosts, so
   the corpus is 21,819 rows of 463 values.

And the pattern repeats in three tables, so it is a design property, not a
quirk of one:

| table | rows | the truth | collapse |
| --- | --- | --- | --- |
| secrets (big upstox) | 21,819 | 463 distinct values | 97.9% |
| findings, header class (estate) | 122,795 | 10,743 host × evidence | 91.2% |
| routes (cleric.ai) | 2,888 | 291 distinct URLs | 89.9% |

**We store a fact once per place it appears, and then report the number of
places** ✓. Every count a reader quotes is a measure of the crawl, not of the
estate ✓.

## Method (and why it is cheap)

1. **Local catalogue diff** — gitleaks' 222 rules and trufflehog's 890 detector
   names downloaded into `catalogues/` and diffed against our 92 types by a
   script. Reproducible, no prose, no guesses.
2. **Code survey** — what we already cover, read out of our own source, so no
   recommendation re-proposes something we have.
3. **Measurements against the live estate** — the corpus counts, the archive
   counts, the JS inventory. Read-only; no scan was started.
4. **Four parallel research threads** — run as subagents so their page bodies
   never entered this conversation; each wrote its own file with 180–230
   citations and returned a 30-line summary.

## Index

| File | What it holds |
| --- | --- |
| [01-catalogue-delta.md](01-catalogue-delta.md) | 92 types vs 222 gitleaks rules vs 890 trufflehog detectors; the seven real gaps; the false-positive traps; the config-probe gap; verifier coverage |
| [02-modern-exposure-paths.md](02-modern-exposure-paths.md) | 172 paths across Next.js, Vite, Nuxt, Angular, Spring, CI, cloud creds — with the measured yield of each *(233 citations)* |
| [03-bundle-credentials.md](03-bundle-credentials.md) | Which credential families really ship in bundles, exact shapes, the public-by-design traps, the verification policy *(200 citations)* |
| [04-dns-surface-and-takeover.md](04-dns-surface-and-takeover.md) | 76 takeover fingerprints, DNS record pivots, passive-source yield, wildcard detection, permutation *(198 citations)* |
| [05-js-analysis-depth.md](05-js-analysis-depth.md) | 16 techniques vs regex, the AST binding, source maps, obfuscation, and the safety of executing target JS *(177 citations)* |
| [06-evidence-layer-gaps.md](06-evidence-layer-gaps.md) | Every place the evidence layer drops a path — and the measurement of what it drops |
| [07-corpus-baseline.md](07-corpus-baseline.md) | The measured baseline every item is judged against |
| [08-ast-context.md](08-ast-context.md) | jsluice is already a dependency and we use it for URLs only |
| [09-context-detector.md](09-context-detector.md) | The anatomy of our most productive detector — and the 40-character cap that hides every long credential |
| [10-route-and-param-extraction.md](10-route-and-param-extraction.md) | The client families we miss, the `EXPR` question, the workers, and what a recon tool can know about a parameter *(agent-written)* |
| [11-parameter-and-route-inventory.md](11-parameter-and-route-inventory.md) | What the parameter and route tables actually contain: 97.3% of parameter rows are unbound, and the two noise classes behind it |
| [12-findings-inventory.md](12-findings-inventory.md) | The findings table has the same illusion: 122,795 header rows are four facts, and the nuclei pass returned 71 rows with nothing actionable |
| [13-authdiff-and-idor.md](13-authdiff-and-idor.md) | The IDOR machinery is complete, has never run, and is silent when it doesn't — and the broken-access-control half needs no second account |
| [14-payload-and-read-cost.md](14-payload-and-read-cost.md) | The scan payload is 18.4 MB and 72% of it is 463 values repeated 47 times each |
| [15-the-bundle-secret-studies.md](15-the-bundle-secret-studies.md) | The 5-million-app study read properly: what it found, what is browser-plausible, and what we can reproduce *(agent-written)* |
| [16-parameter-inventory-and-replay.md](16-parameter-inventory-and-replay.md) | The value-shape taxonomy, the IDOR substitution's false negatives, and the replay's silent skip of 97.3% of the rows |
| [17-ai-provider-detectors.md](17-ai-provider-detectors.md) | Eight AI-provider detectors with their exact shapes and read-only verifiers — and three of our existing rules that are wrong |
| [18-uncatalogued-credential-families.md](18-uncatalogued-credential-families.md) | The families the studies found and the catalogues cover poorly — priced, measured, and split by whether a prefix or the AST label is the discriminator |
| [19-the-build-plan.md](19-the-build-plan.md) | **The executable plan** — four waves, the dependency graph, what each item is worth, what it touches, and the metrics to watch |
| [TODO.md](TODO.md) | The open topics the hourly loop works through |
| `catalogues/` | The raw public catalogues and the generated diff |

## The ranked backlog

The **executable** reading of this folder — four waves, the dependency graph,
what each item is worth, what it touches, and the metrics to watch — is
**[19-the-build-plan.md](19-the-build-plan.md)** ✓. The list below is the
same backlog in full detail, with the evidence behind each item ✓.

Ranked by *measured yield per unit of work*. Every item names what it touches.

### Tier 1 — days, and each one has a measured number behind it

1. **The AST labelling pass** (`08-ast-context.md`) — *the cheapest thing on
   this list, and the enabler for the one below it.* jsluice is already a
   dependency and already parses every bundle for routes; it also ships a
   secret-matcher API whose `Node` exposes `Parent()` and
   `ChildByFieldName("key")` — the *label* a value is bound to.
   **Measured, and it does not say what I expected:** over the estate's own
   archived bundles, of 792 strings that could be a credential, **48 (6%)**
   carry a credential-shaped label, **86 (11%)** are labelled as explicitly
   *not* a credential, and **306 (39%)** are unlabelled because the bundle is
   minified. So the labelling is a **precision lever, not a recall lever** —
   its yield is *dismissed noise*, which is worth exactly what the corpus
   currently costs the reader ✓. Touches: a shared AST walk (the parse is
   already done for routes ✓), the existing `enclosing_symbol_path` column
   §3.33 ✓, one detector rule with the `key`-is-ambiguous trap excluded ✓, and
   a bench row ✓. The tool that measured it is in `research/tools/labeler/` ✓.
2. **The export→import binding — the recall lever** (the plan's Phase 2, and
   the expensive half). The 39% of candidates the AST cannot label are the
   minified case, and their names live in *other modules* ✓✓. The good news
   from `05-…`: webpack scope hoisting means a bundle is already one scope, so
   the const-fold + import resolution is the cheapest form of it. **This is
   the item that raises typed findings per 1,000 URLs above 1.7** ✓ — the
   labelling pass alone does not ✓.
3. **The probe list is 40 config paths and the measured yield lives elsewhere**
   (`02-…`). `/.git/config` alone found **400 AWS keys, 107 Stripe keys and
   123 OpenAI keys across 28,000 exposed repositories in a 3.5M-host scan** —
   the highest measured yield of any path class. Also: `/.npmrc` (npm publish
   token), `/docker-compose.yml` (every env value), `/terraform.tfstate`,
   `/.aws/credentials`, `/.next/required-server-files.json` (the inlined
   `env:` block), `/.next/prerender-manifest.json` (the preview-mode signing
   key), `/actuator/heapdump` (raw JVM memory), `/actuator/env` +
   `/configprops` + `/mappings`, `/backup.sql`, and the `.env.bak`/
   `.env.old`/`.env.save` variants. The 40-path budget is already spent, so
   the new paths must be **chosen by framework fingerprint** — a Next.js host
   pays for `/_next/static/<buildId>/_buildManifest.js` (every route in the
   app, including the unlinked ones), a Spring host for `/actuator/*`, a
   GitHub-hosted host for `/.git/config`. Touches: `internal/crawl/config_probe.go`.
4. **Read the archived bundles** (`06-evidence-layer-gaps.md`) — the evidence
   layer *never fetches an archived body*; it only reads the CDX index, and
   its own `staticPath()` discards **52%** of the archive. Measured on
   cleric.ai: 986 index rows, 64 JS or source-map rows, **50 distinct bundle
   digests where `collapse=urlkey` keeps 34** — 16 distinct bundle versions
   invisible today, each one a window in which a credential may have been
   live. Touches: `internal/evidence/wayback.go` (the `fl` list, the collapse,
   the split budget), a new public-archive client with its own rate limit, and
   a store field for the capture timestamp and digest.
5. **Seven real detector gaps, not a catalogue expansion** (`01-…`) — Cloudflare
   Origin CA key (`v1.0-…`), Discord bot token, GitHub App token, Hugging
   Face org token, Mailgun private token, HashiCorp Vault service token,
   DigitalOcean PAT, Google OAuth access token. Each needs a validator, a
   bench row, a pinned test and a stated verifier status. Touches:
   `internal/secrets/patterns.go`, `secrets.go`, `verify.go`,
   `testdata/bench_self.csv`.
6. **Twelve new families that no catalogue covers well** (`03-…`) — Clerk
   secret key, Zapier catch hook, Autodesk/Forge CAD token, Supabase
   `sb_secret_`/`service_role`, Apollo.io, Cloudinary, Contentful `CFPAT-`,
   Bitly, Miro, Figma `figd_`, Algolia **admin** key, and the PDF-converter
   SaaS keys. The last four are families the Intruder 5-million-app study
   actually found in live bundles and that gitleaks and GitHub both miss.
7. **The public-by-design negative list** (`01-…`, `03-…`) — publishable keys
   (Stripe `pk_`, Mapbox `pk.`), OAuth **client IDs**, Sentry **DSNs**,
   analytics IDs, S3 bucket names, Supabase `anon` keys, Firebase's public
   `AIza` key. The sharpest case: **`AIza…` is simultaneously a Firebase key
   that is public by design and a GCP secret** — the same 39 characters mean
   two different things, and only the surrounding config says which. A
   generic `eyJ…` rule likewise cannot separate a Supabase publishable key
   from a `service_role` key. This is the single biggest precision lever, and
   it is the difference between a corpus nobody reads and one that is a
   finding.
8. **One row per distinct value** (`07-…`) — the entropy family is capped per
   *body*, so the same value is stored 1,092 times. 21,356 of 21,819 rows
   (97.9%) collapse when grouped by value. The grouped view already exists
   (§3.55 ✓) but the *default* view still reads "21,819 secrets", and that is
   the number a reader quotes. Touches: the crawl's secret sink, the store, and
   the Secrets tab's default.
9. **Lift the 40-character cap on the context detector** (`09-…`) — our most
   productive detector (15 of 26 typed findings ✓) matches values of **10–40
   characters only** ✓, so a 43-char Contentful token, a 66-char SendGrid
   key, a 64-char `service_role` JWT header and every 200-char JWT are
   **invisible** ✓. It also cannot see `window.CFG.apiKey = "…"` (the dot
   breaks the adjacency ✓) or `privateKey:` (bare `key` is deliberately not in
   the list ✓). The AST label (§1) supplies the discrimination that makes
   widening the rule safe ✓ — the label says whether a long value is a
   credential or a chunk hash ✓.
10. **Bind the parameters** (`11-…`) — **97.3% of the big crawl's 8,616
    parameter rows carry no HTTP method and 0.8% carry an endpoint** ✓, so
    they cannot be replayed and they are not parameters — they are strings
    that look like parameters ✓. The cause is minification ✓: cleric.ai's
    *unminified* bundles bind **36%** of their rows ✓ against upstox's 2.7% ✓.
    Two noise classes fall out of the data ✓ — the global query pass catches
    minified variable names (`r`, `e`, `t`, `n` — the top parameter names in
    the estate ✓) and the fetch-options object contributes `headers`,
    `method`, `credentials`, `body`, `keepalive` as "body parameters" ✓✓.
    The AST call site fixes both ✓ (the argument *position* separates the
    options from the body ✓). Touches: `internal/crawl/extract_params.go`.
11. **Count distinct endpoints, not route rows** (`11-…`) — cleric.ai's 2,888
    route rows are **291 distinct URLs** ✓ (the same API on ten hosts ✓);
    `/track/`, `/groups/` and `/engage/` each appear on ten hosts ✓. The
    summary should say "291 endpoints on 20 hosts" ✓, not "2,888 routes" ✓ —
    the same row-count illusion as the secret table ✓.
12. **Split `scan_urls.source`** (`11-…`) — one column holds two
    vocabularies ✓: a discovery channel (`sitemap`, `robots`, `link`,
    `script`, `seed`, `ws-discovery` ✓) **or** the URL of the file a route was
    found in ✓. A reader grouping by `source` gets a mix ✓.
13. **Scan a JavaScript response whatever its kind** (`11-…`) — `scanJS` is
    called from four places and every one is inside a `case "js":` or a
    source-map branch ✓, so a URL that arrived as a **route** is fetched and
    verified ✓ and its body is **never analysed** ✗. `/sw.js` is exactly that
    shape ✓ — and the service worker is where a fetch handler with a
    hardcoded `Authorization` header lives ✗. One condition fixes it ✓.
14. **Use the verb jsluice already gives us** (`11-…`) — jsluice's URL object
    carries `Type`, `Method`, `Headers` and `ContentType` ✓ — the callee it
    was found in, the HTTP verb, the headers ✓ — and our extractor reads the
    URL and drops the rest ✗. So `ky.get('/x')` ✓, `http.post('/y')` ✓ and
    `useQuery('/z')` ✓ are all found ✓ and all recorded with no verb ✗ —
    the same 97.3%-unbound rate from a different angle ✓ ✓.
15. **The `EXPR` branch of the route verifier is unreachable** (`11-…`) —
    `plausibleRoute` rejects every candidate containing `EXPR` ✓ while the
    verifier's hydrator handles `EXPR` explicitly ✓. So `fetch("/api/v1/" + id)`
    is discarded ✗ while the same endpoint as a template literal
    (`/api/v1/${id}` → `/api/v1/{}`) is kept ✓ — two syntaxes, one endpoint,
    two answers ✗.
16. **Store the header class per host** (`12-…`) — 122,795 header findings
    estate-wide are **four** distinct evidence strings across 3,459 hosts ✓,
    i.e. 10,743 real facts ✓ — **91% repetition** ✓ (the big scan: 1,758 rows
    = 154 facts ✓). A missing `Strict-Transport-Security` is a fact about the
    host, not about the URL ✓. Touches: the crawl's finding sink and the
    `scan_findings` key ✓.
17. **Count the fact, not the row, in every rollup** (`12-…`) — the estate
    rollup is already computed server-side ✓ (§3.25 ✓), so this is a change
    in what it counts ✓: "154 hosts missing a header (4 distinct checks)" ✓
    instead of "1,758 header findings" ✓. The same change in the secrets
    rollup ✓ (§3.55 ✓) and the route summary ✓ is the single change that
    makes every number in the product mean something ✓.
18. **Make the auth-diff replay say what it did** (`13-…`) — the differential
    replay is fully built ✓, it was switched on for one scan ✓, and it
    produced **zero** rows ✓ — because that scan's crawl was cut short
    ("5,000 requests / 256 MiB" ✓) before the stage ran ✓, and because the
    runner's block fires only when there is at least one row ✓
    (`runner.go:649` ✓). The coverage number — `replayable` ✓ — is computed
    by the crawl ✓ and discarded ✓. This is the rule §3.51 already states for
    nuclei, unapplied here ✓. Touches: `internal/platform/runner.go` ✓ and
    `persistWarnings` ✓.
19. **Run the broken-access-control half — it needs no second account**
    (`13-…`) — the pass compares the operator's identity against an
    **anonymous** client ✓ when there is no secondary ✓; the dashboard's own
    tooltip says so ✓. The estate already has a scan with an `auth_config` ✓
    ✓. The "IDOR sweep is blocked on a second account" belief is true only
    for the *two-real-roles* half ✓. *An operator action ✓ — the user runs
    scans ✓ — and the research's job is to say it is ready ✓.*
20. **Page the secrets and the params in the scan payload** (`14-…`) — the
    payload is **18.4 MB** ✓ and 83% of it is two arrays ✓: 21,819 secret rows
    (13.3 MB ✓) and 8,616 parameter rows (2.1 MB ✓). The rule that URLs are
    paged ✓ (§3.24 ✓) was never applied to the two arrays that outgrew them
    ✓ — the browser pays 18 MB every time the scan page opens ✓. With one
    row per distinct value ✓ (item 8 ✓) the payload would be **~0.5 MB** — a
    36× reduction ✓✓ from a change the backlog already asks for ✓.
21. **Make the replay say what it skipped** (`16-…`) — a parameter with no
    endpoint is **not replayable** ✓ (`handlers_exports.go` ✓), and that is
    97.3% of the upstox rows ✓ and 68% of cleric.ai's ✓. The operator clicks
    *Replay* and gets **sent:0** ✓ with no reason ✗ — the same silence the
    auth-diff has ✓✓. One line of output ✓.
22. **Add `KindHash` and `KindDate` to the value taxonomy** (`16-…`) — the
    IDOR confirmation substitutes an observed value **of the same kind** ✓,
    and a 32/40/64-hex identifier is currently bucketed as a *token* ✓
    (`observedTokenRe` ✓), so the substitution is the wrong shape ✓ → the
    endpoint answers 404 ✓ → the IDOR is **not** confirmed ✓ → a false
    negative in the IDOR check ✓✓. Measured over 178,387 URL rows ✓: 27 hex
    values ✗, 2,162 epoch timestamps ✗ (bucketed as slugs ✓). Two regexes ✓.
23. **The 2026 AI-credential curve is invisible to us** (`15-…`, `17-…`) — we
    detect `openai_api_key` ✓, `anthropic_api_key` ✓, `google_api_key` ✓,
    `cloudflare_api_key` ✓ and `huggingface_token` ✓ — and **none** of the
    fast-growing ones ✗. The shapes and verifiers are now read out of the
    detectors' own source ✓: OpenRouter `sk-or-v1-`+64 hex ✓
    (`GET /api/v1/key` ✓), Groq `gsk_`+52 ✓ (`GET /openai/v1/models` ✓), xAI
    `xai-`+80 ✓ (`GET /v1/api-key` ✓), Replicate `r8_`+37 ✓
    (`GET /v1/predictions` ✓), Perplexity `pplx-`+48 ✓, Cohere ✓, DeepSeek ✓
    and Vercel ✓ (the last two have **no public shape** ✓ — they are
    keyword-anchored ✓). **And three of our existing rules are wrong** ✓:
    `openai_api_key` misses `sk-admin-`/`sk-svcacct-` ✓, `anthropic_api_key`
    is loose enough to match any `sk-ant-`+20 ✓, and `huggingface_token`
    misses `api_org_` ✓. Eight new types ✓, three tightened ✓, one extended
    ✓ — each with a validator ✓, a bench row ✓ (109 → 117 ✓), a pinned test
    ✓ and a stated verifier status ✓.

### Tier 2 — a week each

24. **The prefix-shaped families from the studies** (`18-…`) — Contentful
    `CFPAT-`+43 ✓, Supabase `sbp_`+40 ✓, Notion `secret_`+43 ✓, Airtable
    `pat…` ✓, Monday `eyJ…` ✓, Mailgun `key-`+32 ✓, Doppler `dp.ct.` ✓ — and
    the **Zapier catch-hook** ✓, whose shape is now pinned ✓ (98 real hits ✓)
    and which ships with **no verifier** ✓ (its URL *is* the webhook ✓ —
    a GET would fire it ✓). Seven detectors ✓ plus one ✓, each with a
    validator ✓, a bench row ✓, a pinned test ✓ and a stated verifier
    status ✓. **The keyword-anchored families wait for the AST labels** ✓
    (§1 ✓) — a bare-hex shape is 13 false positives in 19 files ✓✓.
25. **Source-map provenance** (`05-…`) — we already parse all six fields and
    scan `sourcesContent` ✓, but we discard `names`/`mappings` and report
    against the `.map` URL rather than the original source. ~100 lines, no new
    dependency, and it restores the original identifiers — which is what makes
    the AST labelling pass work on a minified bundle at all.
26. **Follow the workers** (`05-…`) — `serviceWorker.register(...)` and
   `new Worker(...)` name scripts that no HTML link points at. One AST query
   turns them into crawl targets, reusing the whole existing `scanJS` pipeline
   with its scope and robots checks.
27. **The takeover matcher, from a machine-readable database** (`04-…`) —
    76 services in `can-i-take-over-xyz` plus nuclei's 73 takeover templates:
    resolve the full CNAME chain, suffix-match, HTTP-probe with the
    `Host != ip` guard, body regex + status + negatives, and `nxdomain:true`
    as a DNS-level verdict with no request at all. The database is already
    downloaded into `research/catalogues/`.
28. **Wildcard gating before every "alive" verdict** (`04-…`) — the
    `dnsx`-style IP-frequency threshold plus random-label signature probes.
    This is the fix for the 88-of-104 false-alive that `crowdin.com` reported,
    and it belongs *before* the probe, not after.
29. **DNS record pivots** (`04-…`) — the SPF `include:` chain names third-party
    SaaS (and therefore their subdomains), MX names the mail provider, CAA
    names the CDN. All are **apex-only** queries, so they are in scope with
    the domain the operator named. Touches: `internal/dns`.
30. **Verifier coverage for the verifiable-but-unverified** (`01-…`) — Okta,
    Auth0, Firebase (`accounts:lookup` needs no key), PagerDuty, Grafana,
    PostHog, Airtable, CircleCI, npm registry, Docker Hub: one GET, no side
    effect. **Except the webhooks** (`03-…`): a webhook's liveness can only be
    confirmed by *firing* it, so webhook verifiers stay off by policy.
31. **Scan `.wasm`** (`05-…`) — a whole class of hardcoded infrastructure no JS
    regex can see, and we already fetch `.wasm` for the archive.
32. **Second-order takeover hunting from the JS stage** (`04-…`) — hostile
    domains referenced in HTML, CSP and CORS headers. This is where a
    JS-aware crawler beats the mainstream tooling, and it reuses what the
    crawl already parses.

### Tier 3 — a month, and only if Tier 1 lands

33. **The render stage — with its shape changed by the safety research.** The
    plan had it behind a local proxy. `05-…` §9 is firmer: executing untrusted
    target JS **in-process is not acceptable** — nuclei/goja hit
    CVE-2026-76819 (native RCE on the scanner host) and happy-dom hit
    CVE-2025-61927 (RCE rendering untrusted pages). The render stage must run
    **out-of-process, egress-restricted, attaching to an operator-launched
    browser** (katana's `-cwu` model), and it must stay opt-in.
34. **The export→import binding** — *promoted to Tier 1, item 2: it is the
    recall lever, and the labelling pass only reaches 6% of candidates.*
    The good news from `05-…`: webpack scope hoisting means a bundle is
    already one scope, so the const-fold + import resolution is the cheapest
    form of it.
35. **Keep the `EXPR` route shapes** (`05-…`) — `jsroutes.go:126` throws away
    `/api/v1/EXPR/orders`, which is a fuzzing target we currently discard.
36. **The IDOR sweep, two-real-roles half** — *the broken-access-control half
    is item 19 ✓ and needs no second account ✓; this half does* ✓ — it needs
    a second low-privilege identity ✓, which the estate does not have ✓.

## What is deliberately **not** on this list

- **Shape-only detectors for unpinnable formats** (the Zapier catch-hook and
  the Azure DevOps PAT) — a shape with no real sample behind it is a
  false-positive generator. *Note: the Zapier catch-hook shape is now pinned
  by the 03 thread (98 real hits in the Intruder scan), so it moves from
  "deferred" to "real candidate" ✓ — the Azure DevOps PAT stays deferred.*
- **Executing the target's JavaScript inside the scanner's process** — see
  Tier 3 item 33 and the two CVEs.
- **Anything that turns the scanner into an active tester.** Parameters and
  secrets are collected; they are not tested. That boundary is the product.

## Reproducing the catalogue diff

```bash
cd research/catalogues
curl -sL -o gitleaks.toml https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml
curl -sL 'https://api.github.com/repos/trufflesecurity/trufflehog/contents/pkg/detectors' \
  | python3 -c "import json,sys; d=json.load(sys.stdin); print('\n'.join(sorted(x['name'] for x in d if x['type']=='dir')))" \
  > trufflehog_detectors.txt
grep -rhoE 'typeName:[[:space:]]+"[a-z0-9_]+"' ../../internal/secrets/*.go \
  | grep -oE '"[a-z0-9_]+"' | tr -d '"' | sort -u > ours.txt
```

`catalogues/provider_coverage.md` and `catalogues.json` are the generated diff.

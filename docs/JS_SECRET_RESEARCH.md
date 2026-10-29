# Beyond the URI scan: finding hardcoded credentials, and what the research says

*2026-10-21. A research note, not a plan — the proposals below are ranked by
measured yield, and each one names the file it would land in.*

## The question

The crawl reads JavaScript and reports what it finds in it. The question this
note answers is: **what does the scanner miss, and what would it take to catch
it?** The short answer from the research: the detector catalogue is the
smallest part of the problem, and the *shape* of the analysis — regex over raw
bytes — is the largest.

## What the research says

**The exposure is large and the class is specific.** Intruder's 2026 study
scanned ~5M applications and found **42,000+ exposed tokens across 334 secret
types** in JavaScript bundles. The highest-impact class was **code-repository
tokens — 688 of them, many still active**, one GitLab PAT scoped to *all
private repositories in the organisation, including the CI/CD secrets for
onward services*. Also found: project-management APIs (a Linear key exposing
the whole instance), CAD APIs, link shorteners, email platforms (mailing lists,
campaigns, subscriber data), **213 Slack + 98 Zapier + 2 Teams + 1 Discord
webhooks, all active**, PDF converters, and sales-intelligence keys.

**Each existing tool class misses a slice, and the slices do not overlap.**
Their framing, which matches what the code does today:

- *Infrastructure scanners* (nuclei-style) fetch known paths and regex the
  response. They never fetch the JavaScript the browser would fetch — the
  bundle is not in the response they look at.
- *DAST* spiders properly but is expensive, configured for a handful of
  high-value applications, and often carries fewer patterns than a dedicated
  secrets tool.
- *SAST* catches hardcoded credentials in source — and misses the ones
  introduced **at build and deploy time**, long after the shift-left control
  ran. A secret that reaches the browser is a secret the source never had.

**The catalogue is public and much wider than ours.** GitHub's secret-scanning
partner programme documents **531 supported patterns** in three categories
(generic / AI-detected / provider), each marked for push protection, a
**validity check**, extended metadata, and **base64 format support**. That
table is a ready-made detector catalogue *and* a ready-made list of which
providers have a read-only "who am I" endpoint — which is exactly what a
verifier needs.

**Bundling transforms the literal.** The obfuscation literature (arXiv
2512.14070, NDSS 2026) taxonomises 20 techniques in 4 categories, and reports
that the mature tools cover 14–20 of them depending on whether they execute
code in a sandbox. But that taxonomy is about hiding *behaviour*; for hiding a
*credential* the relevant set is far smaller and bounded: string encoding,
string arrays, JSON encoding, identifier renaming, `eval`, and the type-
coercion tricks.

**"Public by design" needs an impact check, not a louder label.** A Firebase
web key is in every bundle by design; the finding is not the key, it is the
open database behind it. A leaked cloud key is only interesting if something
answers with it.

## What we already do (precisely)

| Area | State today | Where |
| --- | --- | --- |
| Detector registry | **77 types**, regex-based, RE2, compiled once | `internal/secrets/secrets.go:68` |
| Entropy | filter, not a detector (min 20 chars, 4.0 threshold, 200/body cap) | `internal/secrets/secrets.go:1581` |
| Base64 | **one level** unwrapped, severity-capped, labelled `(base64-decoded)` | `internal/secrets/secrets.go:1450` |
| Encoders | **none** — no `charCodeAt`, no `\xNN`, no `unescape`, no string-array | — |
| Constant propagation | exists, but applied to **routes/params only** — secrets are scanned on the *raw* bytes | `internal/crawl/crawl.go:633` vs `:654` |
| JS AST | jsluice (cgo) is a dependency, used **only** for route/URL extraction | `internal/crawl/jsroutes.go` |
| Secret context | `internal/astsink` is a **regex window classifier**, not an AST | `internal/astsink/astsink.go:103` |
| Module graph | `webpack_module_id` column and `scan_module_exports` table exist — **nothing writes either** | `internal/platform/store_migrate.go:233,246` |
| Source maps | fetched — the crawl always runs in the top mode (§3.54), so the branch at `crawl.go:1018` is open; `sourcesContent` is re-scanned and the map is flagged as a `leak` | `internal/crawl/crawl.go:1018-1115` |
| Config probing | 40 paths per host, 600 per run | `internal/crawl/config_probe.go:8` |
| Verification | **22 types**, read-only provider endpoints, ≤50 probes | `internal/secrets/verify.go` |
| Public-by-design | a severity downgrade (`google_api_key`, `firebase_api_key`, `sentry_dsn`…) — **no impact check** | `internal/secrets/secrets.go` |
| Runtime behaviour | **none**. No JS engine in `go.mod`; no `localStorage`, no runtime config, no actual XHR | — |
| Dependency metadata | `package.json`, `.npmrc`, `yarn.lock` **never fetched** | — |
| Independent sources | OpenAPI, Wayback (paths), CertSpotter, RapidDNS, urlscan, Common Crawl | `internal/evidence/` |

## The baseline: what the estate actually finds today

Measured on the operator's estate, from the stored rows (not a proposal — the
current state):

| scan | rows | typed | unnamed entropy | severity | confidence |
| --- | --- | --- | --- | --- | --- |
| upstox `f9d60bee…` | 1,517 | **25** | 1,492 (**98%**) | 1,498 low · 16 medium · 3 high | 1,496 "high" |
| upstox `75e69149…` | 1,514 | 25 | 1,489 (98%) | same | same |
| upstox `056711e7…` | 1,611 | 25 | 1,586 (98%) | same | same |
| upstox `c86dc118…` | 0 | — | — | — | — |

The 25 typed findings are 14 `credential_context_string`, 6 `google_api_key`,
3 `api_key` and 2 `password` — **no provider credential, no repository token,
no webhook, no private key**. Four scans of the same domain over the same
period return the same 25 rows and ~1,500 noise rows each.

Two things follow, and they set the order of everything below:

1. **The corpus is 98% noise.** A reader who opens the Secrets tab sees
   1,500 unnamed strings and 25 findings. The AGENTS.md already says the
   entropy rows are what the triage policy demotes by rule; the measurement
   says the *ratio* is the problem, not the individual rows.
2. **The confidence column is misread.** 1,496 rows carry
   `confidence: high` — high confidence that the *string* is random, not that
   it is a credential. Nothing in the payload says which is meant, so a
   reader (or the Pi agent) can take "high" the wrong way. The findings that
   matter are the 25, and they are 1.6% of the rows.

This is the shape of the problem: the scanner is not short of findings, it is
short of *findings that mean something* — which is why the proposals below
are about the shape of the analysis (a use site, an impact check, a
provider) rather than about the count.

## The gaps, ranked by yield per unit of work

### P1 · The catalogue is the cheapest lever, and the biggest measured gap

**77 types against GitHub's 531 and 334 live in bundles.** The classes the
research named as high-impact that we do not cover: Azure DevOps / Bitbucket /
Gitea tokens, project-management APIs (Linear), CAD and PDF-conversion APIs,
link shorteners, sales-intelligence keys, Zapier / Teams / Slack-bot webhook
URLs, and the *generic* set — PGP and EC private keys, HTTP Basic auth
headers, and per-engine connection strings (Mongo/MySQL/Postgres) where we
have only a generic `database_url`.

**This is data, not code.** It lands in the existing registry
(`internal/secrets/secrets.go`) with a validator per type, the way the
Telegram/Discord/Mapbox batch did it. GitHub's table also says which patterns
have a validity check, which is the list of providers worth writing a
read-only verifier for.

**Three public catalogues exist, and diffing them is mechanical.** GitHub
documents 531 patterns; gitleaks ships **236 rules** in an open TOML; and the
research found 334 types live in bundles. Diffing all three against our 77
gives the expansion list without guessing — and it shows two *shapes* we do
not have at all:

- **Prefix-anchored** — the value identifies the provider by itself:
  `lin_api_[a-z0-9]{40}` (Linear), `ntn_…` (Notion), `glpat-…` (GitLab
  routable), `ATATT3…` (Atlassian). No keyword needed; the shape is the
  signal. Our `slack_token`, `stripe_*` and `openai_api_key` are already of
  this shape ✓ — this is the cheap half of the expansion.
- **Keyword-anchored with a provider-specific value** — the provider's name
  near an assignment, then a value of that provider's exact shape:
  `mailchimp … [a-f0-9]{32}-us\d\d`, `intercom … [a-z0-9=_-]{60}`,
  `datadog … [a-z0-9]{40}`, `bitbucket … [a-z0-9]{32}` / `[a-z0-9=_-]{64}`,
  `hubspot … [0-9A-F]{8}-…`, `atlassian … [a-z0-9]{20}[a-f0-9]{4}`. This is
  the shape that makes a generic `api_key` match *precise* — the provider
  name plus the provider's own length rule, which is what keeps the false
  positives out.

**Two of the research's classes have no rule in either public catalogue** —
which makes them ours to take first, and a way to show the work is real:
the **Zapier catch-hook** (the research found 98 active ones) and the
**Azure DevOps PAT** (gitleaks covers Azure AD client secrets but not the
DevOps personal access token, and the research's #1 class was code-repo
tokens). Their exact shapes must be pinned from a real sample, not from
memory — the project's rule applies to new detectors as much as to old ones.

**The risk is precision, and the project already has the instrument for it:**
`testdata/bench_self.csv` is 77 rows with a precision floor of 0.85 and a
recall floor of 0.90. A catalogue expansion is only worth shipping if the
bench holds — so the expansion is a bench-first task, not a pattern-dump.

### P2 · Secrets that only exist after the bundler has run

Three cheap, bounded additions, all in the space the code already occupies:

1. **Scan the constant-propagated body too.** We already build one
   (`propagateConstants`) and throw it away for secrets. A key that only
   appears after a template constant is substituted is a key we currently
   find as a literal but never *understand* as one.
2. **Decode the decoders we skip.** `String.fromCharCode(105,102,…)`,
   `\xNN`/`\uNNNN` escapes, `unescape`, `decodeURIComponent`,
   `split("").reverse().join("")`, and the string-array pattern
   (`_0x1a=[…]` + an index decoder). This is the bounded subset of the
   obfuscation taxonomy that matters for credentials — the rest hides
   behaviour, not keys.
3. **A new decode pass before the secret scan**, in its own file
   (`internal/secrets/decode.go`), stdlib only, each decoded string re-scanned
   and labelled the way the base64 findings are labelled today.

**The literature's headline win is not ours to take.** JSimplifier's largest
result is *readability* (LLM identifier renaming). We do not need readable
code; we need the literal. Its 4th/4th category is also the one we can
ignore: a secret behind a cryptographic packer is out of scope for a
reconnaissance tool, and saying so is cheaper than implementing it.

### P3 · Bind the secret to its use site — the AST we do not have

`internal/astsink` is a regex-window classifier wearing an AST's name, and
the module-graph tables are schema with no writer. But jsluice is already a
dependency and already parses the bundle.

Using the same AST to record, for each secret literal: **the enclosing
symbol path, the webpack module id, and the call site that uses it** would
turn "a string in a file" into "this literal is the `Authorization` header of
`fetch('/api/v2/…')` in module 0x4f2a". Two things follow, and both matter
more than the raw count of findings:

- **Precision.** A key in a comment, a dead branch, or a fixture is
  distinguishable from a key that leaves the browser in a request header. That
  is the difference between the entropy rows the triage policy has to demote
  by rule and a finding that stands on its own.
- **Evidence.** The Pi agent's `record_verdict` refuses `confirmed` unless
  the evidence carries it (§3.58). A call site *is* that evidence — it is the
  thing a human would otherwise have to check by hand, and the reason the
  agent has to hedge today.

This also fills the two schema columns that exist for it.

**Scope it as a binding, not as taint analysis.** The prior art is Semgrep's
taint mode, and its own documentation states the limit that matters here:
Community Edition's taint analysis is **intraprocedural** — "all function
calls are opaque". In a JavaScript bundle the common case is the opposite: a
config object exported from one module and consumed in another, so a full
taint engine would not follow it either. What is feasible, and what the
schema-only `scan_module_exports` table was for, is a **one-hop
export→import binding**: literal → symbol → export → importer → use site.
That is a graph walk over the webpack module map we already fetch, not a data
flow engine, and it answers the question that matters — *does this literal
leave the browser in a request* — without pretending to be a solver.

### P4 · A render stage: what the browser actually sees

The AGENTS.md gap 7 ("No JS execution") is the same gap Intruder's conclusion
points at: *SPA spidering is needed*. A render stage would add, and static
analysis cannot:

- the JavaScript the browser **actually loads** — lazy chunks, prefetch
  hints, dynamic imports — as opposed to the ones we infer from the bundle;
- runtime config (`window.__ENV__`, hydration payloads — we read
  `__NEXT_DATA__`/`__NUXT__` already, but not the general case);
- **the actual API calls**: endpoint, method, headers — a ground truth for the
  route table the replay currently guesses at;
- anything in `localStorage`/`sessionStorage`.

**But the browser must not reach the network, and that decides the design.**
A headless browser given a target URL fetches everything itself — which
bypasses netguard, the rate limiter and the scope filters exactly where the
rules matter most. The shape that keeps them is a **local proxy in front of
the browser**: launch it with `--proxy-server=127.0.0.1:<port>` and serve
that port from a stdlib `httputil.ReverseProxy` whose upstream transport
dials through `netguard.DialContext` (`internal/netguard/dial.go:20` — a
`DialContext`, so it drops into an `http.Transport` unchanged) and whose
handler applies the same rate limit and scope filter the crawl uses. No new
dependency: `net/http/httputil` is standard library.

**And the proxy is where most of the value is, not the browser.** Everything
the browser requests is observed at the proxy: the assets it loaded, the API
calls it made, the methods, the **headers it actually sent**. That last one
answers the question P3 tries to answer statically — *does this credential
leave the browser?* — by observation rather than by inference, and it does so
for a credential the scanner never saw as a literal, because the app
assembled it at runtime and put it in a header. The browser's own DOM and
storage are the smaller prize; the traffic is the bigger one.

Two rules follow, and they are the project's own:

- **A credential observed in flight is the operator's own or the target's.**
  If the stage is run with the operator's `auth_config`, the proxy sees the
  operator's session token — so the same §3.59 rule applies: it must not
  travel into the read path or an export, and it must not be confused with a
  finding about the target.
- **A webhook URL cannot be verified read-only.** A Slack or Zapier webhook
  answers a GET with an error whether or not the webhook is live, and the
  only way to know is to post to it — which the standing rules forbid. So a
  webhook finding is an *exposure of a credential-shaped URL*, and its
  severity has to say exactly that. The research's "213 Slack + 98 Zapier,
  all active" was measured by posting; we do not post.

### P5 · From "here is a key" to "here is what it opens"

A public-by-design key (Firebase, Google, Sentry) is currently downgraded and
left there. The check that makes it a finding is cheap and read-only: given
the Firebase config we found, GET the Realtime Database root or the Firestore
REST endpoint and record whether it answers. The shape is already in the
codebase — the evidence verifier is exactly this: GET-only, 1 req/s,
netguard-pinned, scope-filtered, and it records *not-found* as a finding
rather than as silence.

The same shape turns a "candidate" into a "finding" for Supabase, for a
public S3 bucket name that appears in a bundle, and for a CDN signing key
with a readable path.

### P6 · Independent sources that carry hardcoded credentials

**Measured, not proposed.** The Wayback CDX index was queried directly for
the domains in the estate, filtered to JavaScript:

| domain | archived JS files | notes |
| --- | --- | --- |
| `upstox.com` | **≥200** (the query limit) | oldest captures from **2020** — 380 KB bundles, five years old |
| `ikea.com` | **≥200** (the query limit) | captures from 2022, 2023, 2024 — three generations of the same app |
| `cleric.ai` | 22 | as `text/javascript` — the `application/javascript` filter sees **none** |
| `nokia.com` | — | the query **timed out** at 60 s |

Three things fall out of that table:

1. **The corpus is real and old.** A 2020 bundle for a 2026 estate is
   precisely the case: a key that was rotated out of the current bundle and
   never out of the archive.
2. **A mimetype filter has a hole.** `text/javascript` and
   `application/javascript` are both in use, and a filter that only accepts
   the latter sees nothing for `cleric.ai`. Both have to be asked for.
3. **The index is slow on big estates** — the CDX took over a minute for one
   domain and never answered. A pass needs a bounded timeout, the existing
   inter-host delay, and a small cap on how many bundles it fetches.

**The change is small, and the code is already there.** The evidence layer's
Wayback adapter queries the CDX for `original,statuscode,mimetype` and then
**keeps only non-static paths** — `staticPrefixRe` drops `/static/`,
`/assets/`, `/js/`, `/chunks/` on purpose, so a host with thousands of
archived JS chunks does not drown the useful API surface. That is the right
call for a *route* listing and the wrong call for a *secret* listing: the
archived JavaScript is discarded by the filter.

So: a second CDX query with a JavaScript mimetype filter, a bounded number of
archived bundles fetched (`web.archive.org/web/<timestamp>id_/<original>`),
and each one run through the **same** secret scan the live crawl uses. The
scan code is a function; the corpus is already indexed; only the adapter
changes. The same argument applies to Common Crawl, which the evidence layer
already talks to, and to public repositories of the target's own organisation
— a source-code leak with hardcoded credentials in it.

### P7 · Dependency and asset metadata

`package.json`, `yarn.lock` and `.npmrc` are never fetched. A `.npmrc` with
an `_authToken` is a credential; a `package.json` names the exact SDK and
version, which gives the right config keys, the right endpoints and the right
vulnerability class for everything else in the bundle. And a server that
serves `/node_modules/` leaks the dependency tree and, often, the config
files beside it — a two-line probe with a high yield.

### P8 · Verifiers, grown the same way the catalogue grows

22 types are verified today against read-only provider endpoints. GitHub's
table marks which of its 531 patterns have a validity check; that is a
mechanical list of providers with a "who am I" endpoint, and the project's
rule (bound every value→target by structure, never trust the found value
alone) already says how each one must be written.

### P9 · The corpus beyond the `.js` file

The crawl is a JavaScript crawler, and the assets around the JavaScript are
untouched:

- **Service workers** (`/sw.js`, `/service-worker.js`) — a file the browser
  executes on every navigation, with its own `fetch` handlers, its own API
  URLs and its own credentials. It is not in the config-probe list, so it is
  never fetched; a probe list that grows by three paths would fetch it.
- **Web workers / `importScripts`** — the same, one level down: a worker is a
  script the crawler never sees unless it follows the reference.
- **WebAssembly.** OWASP's WebAssembly reconnaissance checklist is short and
  concrete: locate the modules, identify the toolchain, and look for
  **exposed debugging artefacts — source maps, DWARF debug info, and the
  `name` section** — then map the infrastructure attack surface (URLs, API
  endpoints, hosts). The `name` section carries function and variable names;
  the data section carries the literal strings, so a key compiled into a
  module is a key in a file we currently skip as a binary. We fetch
  `.json/.xml/.yml/.toml/.ini/.cfg/.conf/.log/.bak/.csv/.tsv` and skip
  everything else; `.wasm` is in the skipped half.
- **DOM instrumentation.** PortSwigger's DOM Invader works by *instrumenting
  the sources and sinks* in the page and reporting where a value flows. That
  is the runtime counterpart of the static `dom_sink` / `postmessage` / `proto`
  signals we already produce, and it answers the question the static signals
  cannot: not "is there a sink" but "does a value reach it". It is the
  strongest argument for P4, and it is also the reason the static signals
  should be read as *candidates* until a call site exists.
- **Response headers.** The secret detectors run on bodies and markup
  (`internal/crawl/crawl.go:654`, `:1068`, `:1077`) and never on the response
  headers — which the crawl already has in hand (`crawl.go:1543` returns
  `resp.Header` with the body). A credential in an `X-Api-Key`, an
  `X-CSRF-Token` or a session cookie is a credential the existing registry
  would catch if it were pointed at the header block: one call, no new
  detector, no new dependency.

## What to measure, and how not to fool ourselves

The project's standing rule is that budgets are sized by measurement. The
measurements this work needs:

1. **The bench holds.** `testdata/bench_self.csv` grows with the catalogue;
   precision ≥ 0.85 / recall ≥ 0.90 must hold across the whole set, and each
   new type gets its own bench row — a pattern that has no row is a pattern
   nobody has tried to break.
2. **Yield per 1,000 URLs crawled** on the estate, per proposal. A catalogue
   expansion that finds nothing on 20,000 URLs was a guess; one that finds
   three live keys was a measurement.
3. **The false-positive floor on real bundles.** The current risk is not
   "we find too little" but "we find 200 entropy rows per bundle". Every
   proposal here has to be judged on the *typed* rows it adds, not on the
   total.
4. **Time to first finding.** A detection that needs a 40-minute crawl to
   surface a key that a 5-minute one would have found is worth less.

## The first slice (measurable, no new dependencies)

1. **Point the secret detectors at the response headers** — one call, no new
   detector; the crawl already has `resp.Header` in hand (`crawl.go:1543`).
2. Scan the constant-propagated body for secrets as well as routes — the
   machinery is already built and discarded (`internal/crawl/const_prop.go`).
3. `internal/secrets/decode.go`: `String.fromCharCode`, `\x`/`\u` escapes,
   `unescape`, `decodeURIComponent`, reversed-string reconstruction, and the
   string-array pattern. Stdlib only; every decoded string re-scanned and
   labelled.
4. The catalogue expansion for the classes the research named, each with a
   validator, a bench row, and — where the provider has one — a read-only
   verifier.
5. **The archived-bundle pass** (P6) — a second CDX query with a JavaScript
   mimetype filter, a bounded number of archived bundles fetched and run
   through the same scan. Measured above: ≥200 archived bundles for
   `upstox.com`, the oldest from 2020.
6. Re-measure: the bench, and the estate's yield per 1,000 URLs.

**What I would not do first:** the render stage. It is the biggest ceiling
and the most machinery, and P1–P3 are measurable in a day against a bench we
already own. The render stage is worth doing *after* the corpus is clean,
because it will find more, and a noisy corpus is a corpus nobody reads.

## Appendix · The first twenty (a starter list, not a specification)

Ordered by the research's own impact ranking, then by how cheap the shape is
to pin. "Shape" is what the detector keys on; "source" is where the shape came
from. Every one of these needs a bench row before it ships, and the two marked
**pin from a real sample** must not be written from memory.

| # | Type | Shape | Source |
| --- | --- | --- | --- |
| 1 | `linear_api_key` | `lin_api_[a-z0-9]{40}` | gitleaks — the research's project-management class |
| 2 | `linear_client_secret` | keyword `linear` + `[a-f0-9]{32}` | gitleaks |
| 3 | `azure_devops_pat` | **pin from a real sample** | research class #1; no public rule |
| 4 | `github_fine_grained_pat` | `github_pat_…` | gitleaks |
| 5 | `gitlab_routable_pat` | `glpat-…` + routable suffix | gitleaks |
| 6 | `bitbucket_client_id` / `_secret` | keyword `bitbucket` + 32 / 64 chars | gitleaks |
| 7 | `atlassian_api_token` | `ATATT3…` (186 chars) | gitleaks |
| 8 | `notion_api_token` | `ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3}` | gitleaks |
| 9 | `mailchimp_api_key` | keyword + `[a-f0-9]{32}-us\d\d` | gitleaks — the email class |
| 10 | `intercom_api_key` | keyword + `[a-z0-9=_-]{60}` | gitleaks |
| 11 | `hubspot_api_key` | keyword + UUID | gitleaks |
| 12 | `datadog_access_token` | keyword + `[a-z0-9]{40}` | gitleaks |
| 13 | `microsoft_teams_webhook` | `https://*.webhook.office.com/webhookb2/…` | gitleaks — the webhook class |
| 14 | `zapier_webhook` | `hooks.zapier.com/hooks/catch/…` | **pin from a real sample** — 98 active in the research, no public rule |
| 15 | `slack_bot_token` / `slack_user_token` | `xoxb-` / `xoxp-` | we have `slack_token`; the split is what the verifier needs |
| 16 | `pgp_private_key` | `-----BEGIN PGP PRIVATE KEY BLOCK-----` | GitHub generic patterns |
| 17 | `ec_private_key` | `-----BEGIN EC PRIVATE KEY-----` | GitHub generic patterns |
| 18 | `http_basic_auth_header` | `Authorization: Basic <base64>` | GitHub generic patterns |
| 19 | `mongodb` / `mysql` / `postgres` connection string | scheme + `user:pass@host` | GitHub generic patterns — we have one generic `database_url` today |
| 20 | `kubernetes_secret_yaml` | `kind: Secret` + `data:` | gitleaks — a config file in a bundle |

Two more that are cheap, and that gitleaks has but no *provider's* class
names: **`age_secret_key`** (`AGE-SECRET-KEY-1…`) and **`curl_basic_auth`**
— a `curl -u user:pass` in a script is a credential, and a script in a bundle
is exactly where it hides.

**Verifiers.** GitHub's table marks which of its patterns have a validity
check; that column is the list of providers with a read-only "who am I"
endpoint, and the project's rule already says how each must be written
(bound the value→target by structure, never trust the found value alone).

## Sources

- [Why Secrets in JavaScript Bundles are Still Being Missed — The Hacker News (Jan 2026)](https://thehackernews.com/2026/01/why-secrets-in-javascript-bundles-are.html) — the Intruder study: 42,000+ tokens, 334 types, 5M apps, 688 code-repo tokens.
- [Intruder: Secrets in the Bundle(.js)](https://www.intruder.io/research/secrets-detection-javascript) — the original research.
- [GitHub — Supported secret scanning patterns](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns) — 531 patterns, generic/AI/provider, validity checks, base64 support.
- [From Obfuscated to Obvious: A Comprehensive JavaScript Deobfuscation Tool for Security Analysis (arXiv 2512.14070, NDSS 2026)](https://arxiv.org/html/2512.14070) — the 20-technique taxonomy, the 4-category split, and the finding that the biggest win is readability.
- [awesome-javascript-deobfuscation](https://github.com/defuscator/awesome-javascript-deobfuscation) and [webcrack](https://github.com/j4k0xb/webcrack) — the practical tool set.
- [Semgrep Secrets](https://docs.semgrep.dev/semgrep-secrets/conceptual-overview) — the semantic + entropy + validation model the registry already follows.
- [Firebase misconfiguration and impact](https://blogs.jsmon.sh/what-is-firebase-database-misconfiguration-ways-to-exploit-examples-and-impact/) — why a public-by-design key needs an impact check.
- [Crawl JS / SPA sites with headless Chromium](https://crawler.siteone.io/browser-rendering/browser-rendering/) — the render-stage shape.
- [OWASP WSTG — WebAssembly reconnaissance](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/13-WebAssembly_Testing/01-WebAssembly_Reconnaissance/) — locating modules, the toolchain, and the exposed debug artefacts.
- [PortSwigger DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader) — instrumenting sources and sinks; the runtime counterpart of the static signals.
- [Semgrep taint mode — overview](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview) and [advanced techniques](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/advanced) — the prior art, and its own statement that CE taint analysis is intraprocedural.
- [Testing Discord and Slack webhooks](https://lunchboxhands.com/blog/test-discord-slack-webhooks/) — what a webhook answers when you do not post to it: a webhook URL cannot be verified read-only, so its severity has to say so.

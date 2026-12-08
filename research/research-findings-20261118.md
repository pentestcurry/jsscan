# Research findings — 2026-11-18

Deep research pass over `data/scans.db` (42,978 secret rows) plus web research on
detector formats, verifier endpoints, enum sources and frontend-secret exposure.

Note on schema: routes live in `scan_urls` with `kind='route'` (there is no
`scan_routes` table); GraphQL params are `scan_params.param_type='graphql'`;
`scan_source_names` exists but is empty in this database.

---

## Part 1 — Database analysis

### 1a. Top secret types by count, with live/unverified split

```
high_entropy_string|37636|0|37636|low
credential_in_url|3543|0|3543|medium
credential_context_string|1042|0|1042|medium
access_token|272|0|272|high
password|74|0|74|medium
api_key|70|0|70|high
jwt|64|0|64|high
slack_token|63|0|58|high
aws_access_key_id|61|0|61|critical
refresh_token|37|0|37|high
auth_token|33|0|33|high
google_api_key|27|0|23|low
secret_key|12|0|12|critical
stripe_publishable_key|10|0|10|low
openai_api_key|6|0|5|critical
stripe_publishable_key_test|6|0|6|low
google_api_key|4|0|4|high
sentry_dsn|4|0|4|low
bearer_token|3|0|3|high
private_key_pem|3|0|3|critical
client_secret|2|0|2|critical
github_token|2|0|2|critical
google_maps_api_key|1|0|1|low
sendgrid_api_key|1|0|0|critical
sensitive_call_arg|1|0|1|high
slack_webhook|1|0|1|high
```

Every row is unverified (`live=0` across the board) — the verify pass has never
run against this database, or `verify_secrets` was off for these scans.

### 1b. Domains producing the most secrets

```
upstox.com|11640|12
auspost.com.au|4294|8
auvik.com|4261|5
eventbrite.com|3987|5
sketch.com|3414|11
nokia.com|2142|8
sprinto.com|2099|12
kosli.com|1607|3
checkpoint.com|1518|15
issuu.com|1215|7
cleric.ai|1201|6
odoo.com|1066|6
freshworks.com|957|13
airship.com|617|7
einride.tech|594|11
goodsync.com|570|2
razorpay.com|562|10
ikea.com|477|7
hackerrank.com|417|9
salesforce.com|160|3
```

### 1c. high_entropy_string values on 5+ domains (vendor constants / noise)

```
dangerouslySetInnerHTML|31
ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/|31
January_February_..._December|29
Jan_Feb_Mar_..._Dec|28
disableSmoothScrollDuringRouteTransition|24
__unsafeCreateTrustedScriptURL|21
ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789|19
UNSAFE_componentWillReceiveProps|18
Toastify__progress-bar--controlled|18
ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_|17
UNSAFE_componentWillMount|16
0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ|16
6LcZ-b0UAAAAAENi956aWzynTT2ZJ80dGU3F80Op|15
y_VzfckMy4iePo5oDJNivyYIjh8LffYa4jzUndm_bZ|14
isFontLoadingAPISupported|14
VP8LColorIndexInverseTransformAlpha|14
ModuleSymbhasOwnPr-0123456789ABCDEFGHNRVfgctiUvz_KqYTJkLxpZXIjQW|14
Januari_Februari_..._Disember|14
Jan_Feb_Mac_..._Dis|14
Ionawr_Chwefror_..._Rhagfyr|14
```

All top repeats are framework constants (month names, base64 alphabets, React
internals, CSS class names) — pure noise. The `6LcZ-…` value is a reCAPTCHA
site key: public-by-design, correctly suppressed by `IsPublicByDesign`.

### 1d. Routes with no method

```
no_method = 242728, total routes (kind='route') = 244986  →  99.08%
```

Only 2,258 route rows carry a method. This was the Prompt-1 gap; the fix
(jsluice `Method` → `scan_urls.method`, fetch-init parsing in Rust
`jsscan-jsparse`, method-aware auth-diff replay) landed in this session.

### 1e. GraphQL endpoints found

`scan_params.param_type='graphql'` returns many rows; `source_url` is the JS
file the operation was extracted from, not the endpoint. All 20 sampled rows
are Upstox bundles (`tv.`, `login.`, `demo-pro.`, `pro.`, `chart360.`,
`sensibull.upstox.com`, …). The `endpoint` column carries the actual GraphQL
URL — worth a follow-up query grouping by `endpoint`.

### 1f. Source-map names

```
name_rows = 0, scans = 0   (scan_source_names is empty)
```

The source-name enrichment pipeline is wired (Go `OnSourceNames` /
`EnrichSecretRowWithNames`, Rust `source_names_set` threaded through the
stage runners) but this database holds zero rows — either no `.map` files
were reachable in these scans or the stage never fired.

---

## Part 2 — Web research

### Hardcoded API keys in JS bundles — disclosed reports 2025–2026

Disclosed reports keep landing at a steady rate. Notable: 8x8 report
#3250315 (Jul 2025, Google Maps key in `index.js`, $500), Glassdoor report
#881118 (Apr 2026, Maps key in `jobSearch.bundle.js`), 1Password report
#2923061 (Jul 2025, API key in developer-site JS), a Netflix Law Enforcement
Portal Contentful CMS token found independently by two researchers (one had
already been paid $600 in Nov), and an IBM Cloud key hardcoded in JS worth
$3,500 on Bugcrowd (Feb 2026). The pattern is unchanged: client-side bundles
ship provider keys because env-prefix conventions (`VITE_`, `NEXT_PUBLIC_`,
`REACT_APP_`, `PUBLIC_`, `EXPO_PUBLIC_`) deliberately inline values, and AI
coding assistants add the prefix to silence build errors. Intruder's large
scan of ~5M apps found 42,000+ tokens across 334 secret types in bundles —
688 GitHub/GitLab tokens with repo access. Scanner-side takeaway: bundle
secrets remain the highest-yield surface; provider verification (not just
detection) is what converts rows into findings.

### New credential formats — LLM/AI provider secrets

Anthropic keys are the format churn leader: `sk-ant-api03-…` (API keys) and
`sibling `sk-ant-admin01-…` (Admin keys) both match `sk-ant-{type}-{93}AA`
(trufflehog `anthropic.go`, gitleaks rules merged Jul 2025). Provider docs
also name `sk-ant-api01-` (Compliance Access Keys) — a third sibling class
worth a detector. The broader trend is env-prefix leakage: `VITE_`,
`NEXT_PUBLIC_`, `REACT_APP_`, `PUBLIC_`, `EXPO_PUBLIC_` variables are inlined
at build time by design; a server key given one of those prefixes is public
on first deploy. Detector implication: a `env_prefix_public_secret` context
label (variable name → finding note) is higher-value than a new regex —
the *value* detectors already catch `sk-…`, `AIza…`, `xox…`; what's missing
is attributing the leak to the misused env var.

### Anthropic key format & verification

Format: `sk-ant-api03-` + 93 word/hyphen chars + `AA` suffix for API keys;
`sk-ant-admin01-` same shape for Admin keys. Verification (trufflehog):
API keys → `GET https://api.anthropic.com/v1/models` with `x-api-key`
header; Admin keys → `GET https://api.anthropic.com/v1/organizations/api_keys`.
Our `anthropic_api_key` verifier already exists in `verify_table.go` —
confirm it pins the admin01 sibling or add a second Check.

### Slack token verification

`xoxb-` (bot), `xoxp-` (user), plus `xoxc-`/`xoxd-` browser-session tokens
(documented Sep 2025 — `xoxc` acts as the user via web client, `xoxd` is the
session cookie; both rotate with the session). Verification: `POST
https://slack.com/api/auth.test` with `Authorization: Bearer <token>` —
`{"ok":true,…}` live, `{"ok":false,"error":"invalid_auth"}` dead,
`token_revoked` for revoked. Caveat found in research: `api.test` echoes a
valid token back in `args` — never log its response. Our `slack_token`
verifier exists; ensure `xoxc`/`xoxd` shapes are covered by the detector
regex (current pattern is `xox[baprs]-`).

### Datadog / Cloudflare / Telegram / Discord / NPM verification

Confirmed endpoints (Leakwatch/scan4secrets verifier tables):
- **Cloudflare API token**: `GET https://api.cloudflare.com/client/v4/user/tokens/verify`,
  `Authorization: Bearer` → `result.status == "active"`. Read-only, purpose-built.
- **Datadog**: `api.datadog.com` validate endpoint (our `datadog_access_token`
  verifier exists).
- **Telegram**: `GET https://api.telegram.org/bot<token>/getMe` (exists).
- **Discord bot token**: `GET https://discord.com/api/v10/users/@me` with
  `Authorization: Bot <token>` — distinct from `discord_webhook_url`.
- **NPM**: `GET https://registry.npmjs.org/-/npm/v1/user` with Bearer (exists).
- Also documented: DigitalOcean `/v2/account`, Heroku `/account`, Vercel
  `/v2/user`, PyPI `upload.pypi.org/legacy/`, RubyGems
  `/api/v1/api_key.json`, Terraform Cloud `/api/v2/account/details` —
  candidates for new table Checks.

### Subdomain enumeration — passive DNS & CT sources 2025–2026

Passive DNS is the growth area: Intruder integrated DomainTools DNSDB
(Nov 2025) and every pilot customer gained subdomains — 44% saw >10 new,
23% saw >50, one enterprise >1M (mostly wildcard/dictionary noise). Subfinder
merged a keyless Shodan CT source (`ctl.shodan.io`, Jun 2026). CT remains
the real-time feed: an SSRN honeypot study (Nov 2026) shows logged
hostnames get first hits 1.2–4.4 s after CT publication and ~92% of
first-hour scanner requests target unlisted paths — enumeration plus
config-path probing is the right pairing. Source list for enum stage:
crt.sh, CertSpotter, crt.name, Wayback, CommonCrawl, URLScan, OTX,
Anubis, BeVigil, BufferOver, FullHunt, HackerTarget, RapidDNS,
SubdomainCenter, Netcraft — the long tail is converging on the same ~20
sources; differentiation is now in DNSDB-class passive DNS (paid) and
recursive CT expansion.

### Service worker / worker / importScripts security

Service workers are a documented secret-hiding surface: `importScripts()`
can pull cross-origin scripts, a worker's fetch handler sees every request
the page makes, and workers are a standard place to keep tokens out of the
main thread's reach (Mercari's design stores access tokens worker-side).
Security guidance (Chromium SW FAQ, PWA security writeups): worker scripts
must be same-origin JS over HTTPS; `importScripts` from any origin makes
CSP on the worker response important; an XSS attacker can register a
same-origin worker, so worker code is as trusted as page code — meaning
**worker scripts deserve the same secret/route analysis as page scripts**,
which is exactly the crawl gap this session closed (worker-script
enqueue in Go `scanJS`, `discover::worker_scripts` in Rust).

### GraphQL introspection bypass & unauthenticated access

Active bug-bounty surface in 2025–26: Enjin #3452015 (Dec 2025, $500 —
`__schema` prepended to private operations bypassed auth), Mozilla
Taskcluster unauthenticated RCE via GraphQL `$where` filter ($12,000,
Aug 2026), HackerOne Elasticsearch Painless via `sort_query` ($7,000,
Jun 2026), Directus CVE-2026-35413 (Apr 2026 — `GRAPHQL_INTENSPECTION=false`
bypassed via `server_specs_graphql` SDL endpoint). Techniques that keep
working: `__type(name:"Query")` when only `__schema` is blocked,
whitespace/comment insertion inside `__schema{`, alias batching for field
brute-force, and hidden fields exposed only through introspection
(`postPassword`-style). Scanner implication: our GraphQL param extraction
finds operations; an introspection-*probe* stage (bounded, opt-in like
BAC) checking `__schema`/`__type` availability per endpoint would surface
exactly these exposures.

### Source maps — secrets in `sourcesContent`

Exposed `.map` files publish original modules including comments, dead
code and env literals that minification dropped — Sentry's "Abusing
Exposed Sourcemaps" and SelfSec's bundle research both document keys,
JWT secrets and HMAC signing keys recovered this way; attackers find maps
via `filetype:map` dorks and `app.js.map` guessing. Our pipeline already
fetches `.map` responses, stores `scan_source_names`, and scans
`sourcesContent` through `scanJS` — but `scan_source_names` is empty in
this DB, so either maps weren't reachable or the name path never fired.
JWT-secret-in-bundle remains a top-impact class: an HS256 secret in a
chunk forges admin tokens (multiple writeups, incl. a "SecretKey-…-2025"
production case).

### Google OAuth `ya29.` access tokens

Format: opaque ~60-char strings prefixed `ya29.` — not decodable client-side
(trufflehog added a `GoogleOauth2` detector Jan 2024). Verification:
`GET https://oauth2.googleapis.com/tokeninfo?access_token=<token>` (or
`www.googleapis.com/oauth2/v3/tokeninfo`) returns `aud`, `scope`, `exp`,
`email`, `access_type` for user tokens; service-account tokens return
project info. A 200 with `expires_in` = live; `invalid_token` = dead.
Tokens live ~1 h, so a found `ya29.` is usually expired — still worth
detecting (leaks the client_id/scope) but verification yield will be low;
classify as `inconclusive`-leaning rather than pushing hard on live checks.

---

## Gap analysis

### Verifiers missing (types with >10 unverified high/critical rows + known endpoint exists)

- `access_token` (272 high) — generic type; no universal endpoint. Sub-split
  by shape: `ya29.` → Google tokeninfo; JWT-shaped → decode-only (no verify);
  rest stay unverified.
- `api_key` (70 high) — generic; same shape-split argument.
- `jwt` (64 high) — cannot verify without the signing secret; detector-side
  only (flag `alg:none` / weak-secret candidates for offline crack).
- `refresh_token` (37 high) — provider-specific; needs co-located client_id
  context (Google `oauth2.googleapis.com/token` exchange is state-changing —
  skip; detect-only).
- `auth_token` (33 high), `bearer_token` (3 high), `password` (74 medium),
  `secret_key` (12 critical), `client_secret` (2 critical) — no safe generic
  verifier exists; keep detect-only, consider severity review.
- `slack_token` xoxc/xoxd shapes — detector regex is `xox[baprs]-`; extend to
  `xox[bc]` if browser-session tokens are in scope (auth.test verifies them).
- New provider Checks worth adding (endpoints confirmed): `cloudflare_api_token`
  (user/tokens/verify), `discord_bot_token` (users/@me, `Bot` scheme),
  `digitalocean_token`, `heroku_api_key`, `pypi_api_token`, `rubygems_api_key`,
  `terraform_cloud_token`.

### Detectors missing (shapes seen in research not in bench_self.csv)

- `google_oauth_token`: `ya29\.[A-Za-z0-9_\-\.]{20,}` — tokeninfo-verifiable.
- `cloudflare_api_token`: 40-char alnum/-/_ (cross-check with context
  "cloudflare" to keep FP low).
- `discord_bot_token`: `mfa\.[\w-]{20,}` / `[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}`
  with Bot-auth context.
- `anthropic_admin_key`: `sk-ant-admin01-` sibling of api03.
- `env_prefix_public_secret`: not a value detector — a context annotation
  (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `PUBLIC_`, `EXPO_PUBLIC_` variable
  name near a secret hit) appended to the finding note.
- `pypi_api_token` (`pypi-AgEIcHlwaS5vcmc…`), `rubygems_api_key`.

### High-noise types (appear on 5+ domains unverified — deprioritise)

- `high_entropy_string`: 37,636 rows (87% of all secrets). Top repeats are
  framework constants on 14–31 domains (month names, base64 alphabets, React
  `UNSAFE_*`, CSS classes). `domain_count` ranking (this session) pushes
  these down; further gains need a vendor-constant blocklist or per-value
  cap across scans.
- `credential_in_url` (3,543) and `credential_context_string` (1,042):
  medium severity, never verified — check FP rate before verifier work.

### Routes coverage gap

- 242,728 / 244,986 routes (99.08%) had `method=''` before this session's fix.
  Impact: BAC/auth-diff replay sent everything as GET — POST-only endpoints
  read as "not BAC". Fixed: jsluice `Method` now stored, Rust fetch-init
  parsing added, replay uses stored method with GET fallback + log line.
  Residual gap: template-literal and string-literal routes still carry no
  method (jsluice gives none) — acceptable, they're GET-shaped anyway.

### Source-map label opportunity

- `scan_source_names` = 0 rows across all scans. Enrichment is wired
  (Go `EnrichSecretRowWithNames`, Rust `source_names_set` through stage
  runners) but produced nothing — verify whether `.map` fetches happened at
  all (check `scan_urls` for `.map` rows / `source-map` source) before
  assuming the pipeline is broken; likely these estates serve no maps.

---

## Priority implementation list

| # | What | Why | Effort | Impact |
|---|---|---|---|---|
| 1 | `google_oauth_token` detector + tokeninfo verifier — `internal/secrets/patterns_wave9.go` (new pattern), `verify_table.go` `Check` entry, `verify.go` case → `GET https://oauth2.googleapis.com/tokeninfo?access_token={{value}}` | 60-char `ya29.` creds are live bearer tokens; endpoint confirmed | S | new verified type, catches OAuth leaks |
| 2 | `cloudflare_api_token` detector + verifier — same three files; `GET https://api.cloudflare.com/client/v4/user/tokens/verify` Bearer → `result.status=="active"` | Cloudflare tokens = infra control; purpose-built verify endpoint | S | new verified type |
| 3 | `discord_bot_token` detector + verifier — `GET https://discord.com/api/v10/users/@me` `Authorization: Bot {{value}}` | Bot tokens act in guilds; distinct from webhook detector | S | new verified type |
| 4 | `sk-ant-admin01-` sibling detector — `internal/secrets/patterns_wave9.go` + bench row; route to existing anthropic Check or add admin endpoint | Admin keys expose org/key management, worse than api03 | XS | closes format gap |
| 5 | `xox[bc]` slack shapes — widen `slack_token` regex in `internal/secrets/secrets.go` (+ Rust `patterns`), auth.test already verifies | Browser-session tokens are real user creds | XS | more slack coverage |
| 6 | Long-tail provider Checks — `verify_table.go`: digitalocean `/v2/account`, heroku `/account`, pypi legacy endpoint, rubygems `/api/v1/api_key.json`, terraform cloud `/api/v2/account/details` | All confirmed read-only identity endpoints | M | 5 new verified types |
| 7 | `env_prefix_public_secret` context note — `internal/secrets/note.go` / finding detail: when a secret's surrounding context names `VITE_|NEXT_PUBLIC_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_`, append "exposed via client env prefix" to detail | Converts generic hits into the exact bug-bounty pattern (env misuse) | S | better triage narrative, no FP cost |
| 8 | Generic-type triage: `access_token`/`api_key`/`jwt`/`refresh_token`/`auth_token` — shape-subclassify in `internal/secrets/secrets.go` (ya29→#1, xox→slack, JWT→decode claims into context) instead of one undifferentiated bucket | 478 high-sev rows currently unverifiable as a class | M | turns the biggest unverified bucket actionable |
| 9 | GraphQL introspection probe — bounded opt-in check per `param_type='graphql'` endpoint (`__schema`/`__type` query) in `internal/crawl/` next to `ProbeGraphQL`; store result as finding | Enjin/Mozilla/H1 reports show this is a live bounty class | M | new finding type, high impact |
| 10 | Source-map reachability audit — query `scan_urls` for `.map`/`source-map` rows; if zero across all scans, check `isSourceMap` detection in `crawl.go` (~line 1184) and the `.map` enqueue path | `scan_source_names` empty means label enrichment never gets data | XS | unblocks Wave-12 feature value |

Done already this session (listed for completeness, not priorities):
route `method` storage + replay (Prompt 1), worker-script crawl enqueue
(Prompt 2), render auth cookies (Prompt 3), `domain_count` entropy ranking,
`stall_pages` gate.

RESEARCH_COMPLETE research/research-findings-20261118.md

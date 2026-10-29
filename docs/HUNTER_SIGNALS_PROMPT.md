# JS Scanner — hunter signals (one pass)

Paste everything below the line. Implement all of it in this session. Do not ask questions. Do not add features not listed.

> **STATUS (2026-10-17): shipped as changelog §3.22.** Behaviours since moved on: §3.23 —
> `POST /scope` now **merges** imported exclusions with what the scan already keeps instead of
> replacing them; §3.25 — "new secret" delta rows inherit the secret's severity and render as
> their own Changes section; `dom_sink`/`postmessage`/`proto` hits in webpack runtime/HMR context
> are demoted one tier ("webpack runtime/HMR context — demoted"); the findings API and report
> carry a server-side estate rollup of patterns seen on ≥ 3 hosts. Also note: §3.31 persists
> stage warnings into `scans.warnings_json` via `Runner.persistWarnings`, so they survive a
> restart; §3.32 (Tier-1 detectors, read-only verifiers, run-history progress) does not change
> the signals contract.

---

## SYSTEM

Go module `jsscan`. Pipeline: enumerate → live → crawl → nuclei. Loopback dashboard, UI embedded via `go:embed` (`cmd/serve/ui/*`). Stdlib only. No new dependencies.

### Never
- POST/PUT/PATCH/DELETE. GET/HEAD/OPTIONS only.
- Do not follow redirects to a host outside scope. Read `Location`; stop.
- Do not send a payload that persists (no cache-poison write, no stored XSS, no GraphQL depth/batch/DoS, no SQLi/SSRF exploit strings).
- Confirmation uses one harmless canary token per request (`jsscan` + 8 hex chars), never a script/SQL/template payload.
- netguard dialer, rate limits, scope guards stay. Cap confirmation GETs: 40 params, 20 redirect params, 1 CORS check per alive host, 15 cache-probe URLs.
- Secret values stay verbatim. Never redact.
- `data/` is not committed. Append CSS only at the end of `cmd/serve/ui/styles.css`.
- New DB column/table: idempotent `CREATE`/`ALTER` in `internal/platform/store_migrate.go`, INSERT and SELECT updated together.

### Architecture (follow exactly)
- `internal/signals` is a **leaf package**: it imports stdlib only. Both `internal/crawl` and `internal/live` import it; it imports neither, so there is no cycle.
- Passive analysis runs on bytes already in hand — no new HTTP. The crawl calls the analyzers at the point it already holds the response (`record(rec)`) and the JS body (`scanJS`), and emits results through a new callback `OnFindings func([]signals.Finding)` added next to `OnRoutes`/`OnSecrets`/`OnParams` in `internal/crawl/crawl.go`.
- `internal/live/live.go` already has response headers on the probe hit path (`hit.headers`, used by `extractTechHints`) and a `httpProbeAs(ctx, client, scheme, host, agent)` helper. Score security headers + `Set-Cookie` + WAF there and return them in `live.Result` as a new `Findings []signals.Finding` field.
- `internal/platform/runner.go` wires `OnFindings` exactly like it wires `OnSecrets` (lock, append, `batchWriter.AddFinding`, publish a `signal_found` JSONL frame), folds in the live-stage findings at save time, and — only if `Options.ConfirmSignals` — runs the active confirmer after crawl and before nuclei, using the existing pinned HTTP client and limiter. It persists everything with `SaveFindings`.

## Data

`internal/signals/signals.go`:

```go
type Finding struct {
    Kind     string // header|cookie|jwt|dom_sink|postmessage|proto|reflect|redirect|cors|cache|leak|openapi|graphql|waf|delta|blast
    Severity string // info|low|medium|high
    Score    int    // 0-100, see scorer
    Host     string
    URL      string
    Param    string // empty if N/A
    Evidence string // short verbatim snippet or header value
    Detail   string // one sentence, no exploit steps
}
```

Signatures (all pure except the confirmers, which take the pinned `*http.Client`):

```go
// Passive — no HTTP, operate on bytes already fetched.
func AnalyzeHeaders(h http.Header, url string) []Finding
func AnalyzeCookies(h http.Header, url string) []Finding
func AnalyzeJWT(value, sourceURL string) []Finding
func AnalyzeJS(sourceURL, body string) []Finding   // dom_sink, postmessage, proto
func ClassifyLeak(url, body string) []Finding
func ParseOpenAPI(url string, body []byte) []Finding
func AnalyzeGraphQL(sourceURL string, introspection []byte) []Finding
func FingerprintWAF(h http.Header, host string) []Finding
func BlastRadius(secretType, value, sourceURL string) []Finding // static capability note, no HTTP
func Score(f []Finding)                             // mutates Score in place

// Active — GET only, one canary per request, caps enforced by caller.
func ConfirmReflection(c *http.Client, rawURL, param, canary string) []Finding
func ConfirmRedirect(c *http.Client, rawURL, param, canary string) []Finding
func ConfirmCORS(c *http.Client, hostURL string) []Finding
func ConfirmCache(c *http.Client, rawURL, canary string) []Finding

// Robustness — shared HTTP behavior.
func UserAgentForHost(host string) string           // deterministic pick from a realistic pool
```

SQLite `scan_findings (scan_id, kind, severity, score, host, url, param, evidence, detail)` plus index on `scan_id`. Store in `internal/platform/store_findings.go` (`SaveFindings`, `loadFindings`, `batchWriter.AddFinding`). `GET /api/scans/{id}/findings`. `GET /api/scans/{id}/report` returns `text/markdown` (one section per finding: kind, score, url, evidence, the exact GET that was sent). Register both next to `handleTLS`/`handleNuclei` in `cmd/serve/handlers_data.go`.

`Options.ConfirmSignals bool` `json:"confirm_signals,omitempty"` in `internal/platform/types.go`. Checkbox in the Advanced Options block of `cmd/serve/ui/app.js`, included in the scan POST body. New scan tab "Signals" listing findings grouped by kind, sorted by score desc. Diff view (`#/scan/{id}/diff`) also lists `delta` findings.

## Phases (implement in order; each builds + tests before the next)

### Phase 1 — passive pack (zero new HTTP). Ship-first slice. → section A
`internal/signals` passive analyzers (A.1–A.10), `OnFindings` wiring in crawl + runner, live-stage header/cookie/WAF findings, `store_findings.go` + migration, `GET /findings`, Signals tab. **Verify: a scan with `confirm_signals:false` produces findings and issues no extra GETs.**

### Phase 2 — active confirmers (behind `confirm_signals`). → section B
B.1–B.4 with caps, canary, 429 backoff. netguard still pins and never follows a cross-host `Location`. Nothing persists a payload.

### Phase 3 — intelligence. → section C
Scorer (C.1), delta findings (C.2), secret note tagging (C.3), secret blast-radius (C.4).

### Phase 4 — report + scope. → section D
`GET /report` markdown, `POST /scope` import.

### Phase 5 — robustness. → section E
User-Agent rotation (E.1), adaptive 429/403 backoff (E.2), WAF-aware throttle (E.3). Behavior only; no new DB columns.

## Implement (all of these)

### A. Passive — zero extra HTTP
1. **Headers** (per response already fetched): flag missing `content-security-policy`, `strict-transport-security`, `x-content-type-options`. Flag `x-frame-options` absent AND CSP has no `frame-ancestors`. Info/low.
2. **Cookies**: parse `Set-Cookie`. Session-looking names (`session`,`sid`,`auth`,`token`,`jwt`) missing `Secure` or `HttpOnly` → medium. Missing `SameSite` → low.
3. **JWT**: when a value matches `eyJ...`.`eyJ...`.signature, base64url-decode header+payload (no verify). Flag `alg` none/HS256-with-empty, `exp` missing or >30d, payload keys matching `password|secret|ssn|card`. Do not crack secrets.
4. **DOM sinks** in JS already scanned: regex hits for `innerHTML`, `outerHTML`, `document.write`, `eval(`, `new Function`, `dangerouslySetInnerHTML`, `insertAdjacentHTML`. Kind `dom_sink`, low, evidence = the line.
5. **postMessage**: `addEventListener("message"` without `origin` in the following 400 chars → medium.
6. **Prototype pollution**: `JSON.parse` result passed into a function named like `merge|extend|defaults|assign` that walks `__proto__` or `constructor` → low. Source pattern only.
7. **Leak files**: if a fetched URL path is `.env`, `.git/HEAD`, `.git/config`, `.DS_Store`, `server-status`, or a `.map` whose body contains `"sourcesContent"`, kind `leak`, high. Classify only URLs the crawl already stored; do not add new probe paths.
8. **OpenAPI**: if a fetched body parses as JSON/YAML and has `openapi` or `swagger` plus `paths`, emit one `openapi` finding per path+method+parameter name (cap 200). Inventory only.
9. **GraphQL**: if introspection JSON is already in hand, emit `graphql` findings for types/fields whose name matches `user|admin|password|token|email` (cap 100). No extra queries. No depth or batching.
10. **WAF**: from headers already present (`server`, `cf-ray`, `x-sucuri-id`, `x-akamai-`, `x-cdn`), one `waf` info finding per host naming the vendor. No bypass.

### B. Active — only when `confirm_signals` is true
Use the crawl's collected query params and alive in-scope URLs. Stop at the caps above. 429 → sleep `Retry-After` or 2s, retry once, then skip that host.

1. **Reflection**: GET the URL with the param set to the canary. If body contains the canary, set kind `reflect` and a context: `html` (severity high), `attr` (medium), `js_string` (high), `text` (low). If absent, record nothing.
2. **Open redirect**: only params named `url|redirect|next|return|returnUrl|continue|dest|destination|goto|rurl`. GET with value `https://example.invalid/jsscan`. Kind `redirect` high if `Location` host is `example.invalid`. Do not follow it.
3. **CORS**: one GET per alive host, `Origin: https://evil.example`. High if `Access-Control-Allow-Origin` reflects that origin or is `*` AND `Access-Control-Allow-Credentials: true`. Medium if origin reflected without credentials. `*` alone is info.
4. **Cache deception check** (detect, do not poison): GET an in-scope URL with header `X-Jsscan-Canary: <canary>` plus a cache-buster query (`jsscan_cb=<random>`). Kind `cache` low only if the canary value is reflected in the body. Never send a second request that would store a poisoned response for other users.

### C. Score, delta, secret note, blast-radius
1. **Score**: high=80, medium=50, low=20, info=5. Add +15 if kind is `reflect`+`html`, `redirect`, `cors`+credentials, or `leak`. Cap 100. Sort API results by score desc.
2. **Delta**: on a re-crawl, compare this scan's hosts, verified routes, and secret types+values to the previous done scan for the same domain. Emit `delta` findings: `new host`, `new route`, `new secret` (evidence = the new value, verbatim).
3. **Secret note**: set `Detail`/`note` on existing secret rows when the type is a known publishable/test prefix (`pk_test`, `pk_live`, `AIza`, stripe publishable) to `publishable/test — confirm before treating as secret`. Do not change stored severity except: verified live stays critical. Add column `note` on `scan_secrets` if needed.
4. **Blast-radius**: for each high-confidence or verified provider secret, emit one `blast` finding with a static capability note of what the credential class can reach (e.g. `github_token — repo/org API scope`, `aws_access_key_id — IAM-dependent, enumerate with STS`, `stripe_secret_key — full account API`, `slack_token — workspace API`). No live calls beyond the existing verify pass; annotation only.

### D. Report + scope file
- Markdown report as specified above: one section per finding with kind, score, url, verbatim evidence, and the exact GET that was sent as the PoC line.
- `POST /api/scans/{id}/scope` accepts a text body of HackerOne/Bugcrowd-like lines (`*.example.com`, `example.com`, `https://example.com/app/*`, lines starting `!` or `out of scope:`). Map in-scope hosts into the existing exclusion/scope setters (`SetExclusions` / `SetURLExclusions`) so out-of-scope lines become exclusions **by merging with what the scan already keeps — an import must not replace hand-set exclusions**. Ignore lines you cannot parse. No new scope engine.

### E. Robustness — shared HTTP behavior
1. **User-Agent rotation**: replace the single `userAgent` const in `internal/crawl/crawl.go` and `internal/live/live.go` with `signals.UserAgentForHost(host)` — a deterministic pick (hash of host) from a small pool of realistic browser UAs, so one host sees a consistent UA but different hosts differ. Keep the existing `httpProbeAs` call path in live.
2. **Adaptive backoff**: track 429/403 per host in `internal/ratelimit`. Add `Limiter.Penalize()` that lowers a host's `refillRate` (exponential, floor at 1 req / 5s) after a 429, and honors `Retry-After` when present. On the first 403 that follows a 200 from the same host, emit a `waf` finding `blocking after N requests`.
3. **WAF-aware throttle**: when `FingerprintWAF` named a vendor for a host, start that host's limiter at half its default rate.

### F. Tests (required)
`internal/signals/signals_test.go`:
- `TestHeadersFlagMissingCSP`
- `TestCookieFlagsSessionMissingHttpOnly`
- `TestJWTFlagsAlgNone`
- `TestDOMSinkAndPostMessage`
- `TestReflectionContextHTML`
- `TestOpenRedirectDoesNotFollow`
- `TestCORSReflectsOriginWithCredentials`
- `TestCacheCanaryReflectsWithoutSecondPoisonRequest`
- `TestOpenAPIPathsBecomeFindings`
- `TestBlastRadiusNotesProviderScope`
- `TestUserAgentRotatesPerHost`
- `TestScoreOrdersHighBeforeInfo`

`internal/ratelimit/ratelimit_test.go` (extend):
- `TestPenalizeLowersRateOn429`

Use `httptest.Server`. No live network. `CGO_ENABLED=0 go test ./internal/signals/... ./internal/platform/... ./internal/ratelimit/...` must pass.

## Done when
`go build ./...` succeeds, all tests above pass, a scan with `confirm_signals:false` persists passive findings (A) with no extra GETs, `confirm_signals:true` adds the active findings (B), the Signals tab renders them sorted by score, `GET /report` returns markdown, `POST /scope` merges exclusions additively, and per-host User-Agent rotation + 429 backoff (E) are in the shared client path.

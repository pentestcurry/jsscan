# Verifier catalogue II: table-driven read-only checks for the remaining detector types

*Written 2026-10-23. Round-2 note 26. A catalogue of verification rows — spot-probes, doc URLs and failure shapes — so the next
session can implement the ~77 unverified detector types from one Go table and one runner instead of 77 `check()` functions.*

`internal/secrets` today: 120 detector types, 43 read-only verifiers, every new detector required to state its verifier status
(`discipline_test.go` enforces verifiableTypes-or-noVerifier-with-reason). The 43 shipped verifiers are one-off `check()` functions in
`internal/secrets/verify.go`. This note proposes the remaining checks as *data*: one row per provider-credential shape, one runner.

## Scope-safety rule (read before adding any row)

Standing policy, unchanged from round 1 and from `verify.go`:

- **Read-only classes only.** Either a pure GET, or a **introspection POST** — a POST that mints/looks up a token and creates no
  resource state the provider would charge, store data for, or surface to a third party (Firebase `accounts:lookup`, Auth0 token
  mint are the archetypes). Anything that would leave a message, event, upload or release behind is out.
- **Webhook verifiers stay off** (except the one already shipped): a webhook GET that returns 200 regardless of liveness (the
  `microsoft_teams_webhook` reason in `verify.go`), or a channel-mutating probe (Slack incoming-webhook GET is noise; the Discord
  probe with `?wait=true` *posts a message into the customer's channel*). The shipped exception is `discord_webhook_url`'s
  metadata GET against Discord's own hosts — keep it, add nothing that mutates.
- **Every verifier bounds value→target by structure** — the request host is a *constant* provider host (netguard-pinned), never a
  host the value names, except where the row explicitly names a from-value host and its validation (Supabase project-ref charset,
  Grafana self-host host, Firebase org). This is the existing verifier discipline; the table just encodes it.
- **A verdict needs a decisive response.** Map 200+successShape → confirmed good; map *the declared failure discriminator*
  (a specific error code, not bare 401) → confirmed-cannot-authenticate; anything else (429, 5xx, redirect, shape mismatch,
  empty body) → inconclusive, and detail says so. Never claim revoked/compromised without it.
- **The operator runs scans; verifiers are one GET each** and go through the per-provider pacing `verify.go` already has
  (`providerLimiter`) — a scan that finds 40 `okta_api_token`s must still produce 40 paced requests, not a burst.

## The catalogue

Rows carry: provider, mechanic, method+path, what differentiates valid from invalid, what context the row needs, and whether it is
a pure GET. "measured" marks a live probe I ran this round (2 unauthenticated/banned-token requests each — see Pinned truths).
Detector names are nominees: match the real strings in `internal/secrets/patterns.go` before implementing.

### Tier 1 — confirmed from primary docs

| Provider / credential | Method + path | Valid reads as | Invalid reads as (decisive) | Context needed | GET-pure? | Src |
| --- | --- | --- | --- | --- | --- | --- |
| PagerDuty REST token | GET `https://api.pagerduty.com/users/me` + `Authorization: Token token=<v>` + `Accept: application/vnd.pagerduty+json;version=2` | 200, user object with `id`/`name` | 401 + PagerDuty error JSON (code/message) — treat the code string as the discriminator | none | yes | [5] |
| Grafana service-account token (`glsa_…`) | GET `https://{grafana-host}/api/user` (or `GET /api/access-control/user/permissions`, which the docs use to *check* a token) + `Authorization: Bearer <v>` | 200 JSON (self user / permission list) | 401 `{"message":"…"}` — standard HTTP-API failure class | **stack host of the scan target's Grafana** — only verify when the bundle context names the host; never dial a guess | yes | [6] |
| PostHog personal API key | GET `https://{region-host}/api/users/@me/` + `Authorization: Bearer <v>` (host `us` or `eu` PostHog cloud, or the self-hosted base from context) | 200, current-user JSON | 401 with PostHog error body — treat as decisive only with the error body present | region/self-host from context | yes | [7] |
| CircleCI token | GET `https://circleci.com/api/v2/me` + `Circle-Token: <v>` (or Basic `-u "<v>:"`) | 200, user JSON (`login`, `id`) | 401 `{"message":"You must log in first."}` (measured, unauth) | none | yes | [11] |
| Buildkite token | GET `https://api.buildkite.com/v2/user` + `Authorization: Bearer <v>` | 200, user JSON | 401 (body shape unmeasured; require the body to match the REST error envelope before calling it decisive) | none | yes | [12] |
| Bitrise token | GET `https://api.bitrise.io/v0.1/me` + `Authorization: <scheme><v>` (doc page shows the Authorization header; pin scheme `token <v>` vs bare at implementation) | 200, profile JSON | 401 | none | yes | [13] |
| Netlify PAT | GET `https://api.netlify.com/api/v1/user` + `Authorization: Bearer <v>` | 200, user object | 401 | none | yes | [15] |
| Vercel access token | GET `https://api.vercel.com/v2/user` + `Authorization: Bearer <v>` | 200, user JSON | 401 | none | yes | [16] |
| Supabase management PAT (`sbp_…`) | GET `https://api.supabase.com/v1/projects` + `Authorization: Bearer <v>` | 200, project array | 401 (reported as `{"message":"Unauthorized"}` in the public CLI issue stream; re-measure at implementation) | none | yes | [17] |
| npm registry token (classic / granular / automation) | GET `https://registry.npmjs.org/-/npm/v1/user` + `Authorization: Bearer <v>` — the endpoint the registry documents for authenticated callers; `GET /-/whoami` on the same host behaves equivalently (both probed: 401 elsewhere) | 200 with the authenticated username | 401 — measured: empty body on `/-/npm/v1/user`, `{}` on `/-/whoami` with a bogus token; a valid token answers 200 + username | none | yes | [10] |
| Contentful CMA token | GET `https://api.contentful.com/users/me` + `Authorization: Bearer <v>` | 200, user JSON | 401 with `sys.id:"AccessTokenInvalid"` envelope (measured unauth: message "An access token is required…"); a *wrong-but-present* body shape is unmeasured | none | yes | probe meas. |
| Airtable PAT | GET `https://api.airtable.com/v0/meta/whoami` + `Authorization: Bearer <v>` | 200 with user id + scopes | 401 | none | yes | [8] |
| Docker Hub PAT (plus org/SCIM keys in the same family) | introspection POST `https://hub.docker.com/v2/users/login` with Basic `username:<PAT-as-password>` → returns a JWT session token | 200 `{"token": …}` | 401 with a Hub error body (shape unmeasured) | **the account/username** — PATs do not encode it; verify only when the bundle context carries a hub username | no (introspection POST) | [9] |
| Railway token | introspection POST `https://backboard.railway.com/graphql/v2` + `Authorization: Bearer <v>`, body `{"query":"{ currentUser { id name } }"}` (the docs name the `backboard` endpoint; operator docs show the `.app` spelling too) | 200 + `data.currentUser` populated | GraphQL error envelope on wrong token (shape unmeasured — require an authentication-specific error string before decisive) | none | no (query POST — no mutation) | [23] |
| Fly.io token | GET against a token-authenticated REST surface, e.g. `https://api.machines.dev/v1/apps/<app>` per the machines API docs (every machine-row states "Send it as Authorization: Bearer <Fly API token>"); GraphQL POST `{currentUser}` at `api.fly.io/graphql` is the other operator route | 200 owner-scoped JSON | 401 | **org/app slug** must come from context for REST; GraphQL route unmeasured here | REST yes / GraphQL is a query POST | [24] |
| Okta API (SSWS) token | GET `https://{org-domain}/api/v1/users/me` + `Authorization: SSWS <v>` | 200, current-user JSON (a token belongs to an admin; the guide documents tokens as credentials for the org's API) | 401 with `errorCode":"E0000011","errorSummary":"Invalid Token provided"` (community-confirmed shape; not re-measured) | **the org domain** from the bundle | yes (host must be the found org) | [2] |
| Auth0 client secret + client id | introspection POST `https://{auth0-domain}/oauth/token` `grant_type=client_credentials&client_id=<v_id>&client_secret=<v_secret>[&audience=…]` | 200 with `access_token` | 401 `{"error":"invalid_client"}` = credential pair does not authenticate (decisive); `unauthorized_client` (grant not enabled) = credentials *real*, misconfigured — detail must say "authorized-no-grant", never "invalid" | client_id + tenant domain from context | no (token mint — no resource created) | [3] |
| Clerk backend secret key (`sk_live_`/`sk_test_`) | GET `https://api.clerk.com/v1/users?limit=1` + `Authorization: Bearer <v>` (backend reference; a minimal authenticated list read) | 200 item list | 401 in Clerk's error envelope (shape unmeasured — pin the body before calling it decisive) | none | yes | [4] |
| Harness token (`x-api-key`) | GET current-user endpoint — `GET {base}/ng/api/user/current-user` with `x-api-key: <v>` (+ the account identifier the API requires) | 200, user JSON | 401 | **account identifier** — Harness tokens live per account; verify only when context carries it | yes | [22] |
| Firebase ID token (identity toolkit) | introspection POST `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=<web-API-key>` body `{"idToken": "<v>"}` | 200 `{"users":[…]}` | 400 `INVALID_ID_TOKEN` ("the user's credential is no longer valid") — documented error class; **the web API key must come from the same bundle context or the check is meaningless** | web API key + any audience bound | no (lookup POST) | [1] |
| Firebase/Google service-account PEM | token mint: POST to Google's token endpoint with the JWT client assertion (page confirms the endpoint and the JWT-assertion grant) | 200 `access_token` | 400 `invalid_grant` = key no longer valid (decisive) — mint private to the process, nothing stored | service-account email + scopes from the JSON file context | no (token mint) | doc URL needed |

### Tier 2 — measured this round, primary doc not yet pinned

| Provider / credential | Mechanic | Measured | Note |
| --- | --- | --- | --- |
| Render API key (`rnd_…`) | GET `https://api.render.com/v1/owners` + `Authorization: Bearer <v>` (the workspace list endpoint still answering there; `docs/api` root validated 200 this round) | banned token → 401 `{"message":"Unauthorized"}`; `GET /v1/workspaces` is **not** the endpoint there — 404 "page not found" (anti-pin!) | a clear 401 envelope; pin the operation page URL before shipping |
| Codefresh API key | any listed GET against the API root with the API key in the Authorization header (root 200-validated; operation pages not opened under the source cap) | not probed | doc URL needed |
| Contentful — see Tier 1 | | | |
| DigitalOcean Spaces key pair | SigV4-signed GET at `https://{region}.digitaloceanspaces.com/` (S3-compatible endpoint per the official reference); region either read from context or walked over a fixed region list (misses are DNS failures, zero HTTP) | not probed; S3-class error surface (403 `InvalidAccessKeyId`) expected but **unmeasured for DO specifically** | already distinguishable from the account PAT verifier; keep the two rows separate |

### Tier 3 — doc URL needed (mechanic reported, no primary URL confirmed in this round)

- **GitBook API token** — developer documentation root validated 200 this round, operation page not opened; do not implement until the `GET /v1/…` self-read is pinned.
- **Mintlify tokens** — nothing confirmed this round.
- **Stoplight** — nothing confirmed; the docs-platform family here is ReadMe (below) and Stoplight stays no-verify until pinned.
- **Azure/AWS-style long-tail registries** (Packagist API tokens, PyPI non-upload scopes, npm publisher-only scopes) — see no-verify rows.
- **Okta failure-code citation** — the `E0000011` wording above comes from Okta's own support surface; the API-reference operation page for `/users/me` still needs a pinned link before the row ships.
- **Google service-account JWT-mint page** — the OAuth2 service-account page validated 200 this round; pin its URL when the row is implemented (not printed under the source cap).

### No-verify rows (state the reason, per `verify.go` discipline)

- **Slack incoming webhook, Microsoft Teams webhook, Zapier catch hook, generic `?wait=true` Discord mutation** — the only probes that confirm them mutate a third-party channel (Teams already carries the deliberate reason in code: a webhook answers a GET with an error whether or not it is live). The shipped `discord_webhook_url` metadata-GET stays the one exception.
- **PyPI upload tokens** — HTTP Basic with `__token__` as username against the *upload* endpoint ([21]): the only operation the token authorizes writes to the public registry. No read-only surface → no verifier.
- **Maven Central (Central Portal) user tokens** — the Publisher API is POST-shaped (`/api/v1/publisher/upload`, then a status POST bound to an upload id; see the Portal API doc [19]); no pure-GET self-check exists this round. Legacy OSSRH tokens are moot after the portal cutover.
- **RubyGems API keys** — the docs show the Authorization header usage, but no read-only `whoami`-class endpoint was confirmed; the readable surface is keyed to write-scope calls. Row stays no-verify until an endpoint is pinned ([20]).
- **Vercel deploy hooks & webhook signing secrets, Netlify deploy hooks** — POST-mutating by design.
- **Unnamed high-entropy strings** — no provider exists to ask; stays the standing low-severity triage flag.

## Rate limits / cost realities

Measured claims are scarce here; most providers publish per-endpoint caps but I did not extract every number — where the number is
not stated, **it is unmeasured**, and the row must not invent one.

- Confirmed: Airtable documents per-endpoint rate limits at the platform's own API level ([8] listing). Okta, PagerDuty, CircleCI,
  Contentful, Vercel and Supabase all publish rate-limit surfaces; none were enumerated to numbers this round — treat as unmapped.
- npm's public registry: no per-key cap I could document; the practical guard is pacing, not a published quota (unmeasured).
- The real economics: **one GET per candidate**, providerLimiter-paced, once per scan per distinct value. A 5,000-key corpus on
  one provider is 5,000 paced requests — budget that into the verifier stage's wall clock, and de-duplicate on value *first*
  (the store already keys secrets by value, and dedupe keeps the best-ranked occurrence).
- Authentication-class mints (Auth0, Google service-account, Docker Hub login) are technically *billable* nowhere, but they do
  create server-side session/token state on the provider — cap them at one per candidate value and never auto-cycle them.
- Terms check for the next session: several of these (Okta/auth0/etc.) restrict credential *abuse*, not credential *validation*;
  governance to keep: never verify against third-party stacks (the Grafana self-host case is the boundary — verify only hosts the
  bundle itself names).

## Table-driven design in Go

One file, one runner. The existing per-provider `check()` functions in `verify.go` are the pattern; the table replaces *shape*, not
semantics:

```go
// internal/secrets/verifytable.go
type AuthKind uint8

const (
    Bearer AuthKind = iota // Authorization: Bearer <v>
    SSWS                   // Authorization: SSWS <v>            (Okta)
    TokenHdr               // Authorization: Token token=<v>     (PagerDuty)
    RawAuth                // Authorization: <v> (+scheme field) (Bitrise, Codefresh)
    BasicKV                // Authorization: Basic <key>:<v>     (Docker Hub login, CircleCI, README, pypi-style)
    XAPIKey                // x-api-key: <v>                     (Harness)
    CircleToken            // Circle-Token: <v>
    SigV4                  // signed GET (DO Spaces key pair)
    None                   // public path (Schema probes only)
)

type Check struct {
    Types        []string    // detector type names this row verifies (must exist in the registry; discipline_test checks the split)
    Host         string      // constant provider host OR "context:" sentinel the runner resolves
    Method       string      // "GET" or "POST_IN" (introspection POST; runner refuses bare "POST")
    Path         string
    Auth         AuthKind
    AuthKey      string      // the username/client_id half where the credential is a pair
    Body         string      // literal template (Firebase lookup, GraphQL query, client_credentials form)
    SuccessShape string      // "200 users[].id" | "200 data.currentUser.name" | "200 token"
    FailureShape string      // decisive discriminator, e.g. "401 invalid_client" | "401 E0000011" | "401 AccessTokenInvalid"
    Context      []string    // corpus strings the row needs before it may run: org domain, region, account id, web API key…
    Note         string      // surfaced into verify_detail on inconclusive; also the docs line for the PR
}

func VerifyTable(ctx context.Context, cands []Candidate, t []Check) []Verdict
```

Runner rules the next session should hard-code:

1. Index by `Types`; a value attempts exactly one row; rows count as pinned tests — every new Check pairs with both a success and
   a failure fixture in the self-bench CSV (163-row floor maintained, bench asserts its own count).
2. Host is netguard-pinned before the request; a `context:` host that isn't resolved from the scan corpus means the row *doesn't
   run* (detail "needs context: okta-domain") — not a probe against a guess.
3. One attempt; 429/5xx/redirect/shape-mismatch → `Verified=false` with detail `probe failed/inconclusive` (this is exactly the
   distinction `verify.go` spells out between "rejected by the provider" and "probe failed"); never retry beyond one backoff tick.
4. Decisive-negative requires FailureShape **to match the error discrimator in the body** — a bare 401 is not enough for Auth0
   (`invalid_client` vs `unauthorized_client` mean revoked-vs-misconfigured) and not enough for npm (a 401 with an empty body vs a
   401 with a JSON user). That's the "never claim revoked/compromised without a decisive response" rule turned into code.
5. POST_IN bodies never contain anything but the credential under test and static strings; introspection POSTs (Firebase lookup,
   Auth0 mint, Docker login, Railway/Fly GraphQL query) are mounted per-provider in one place so the "no resource writes" bill stays auditable.

### Store and UI implications

- Today: `scan_secrets.verified INTEGER NOT NULL DEFAULT 0` + `verify_detail TEXT NOT NULL DEFAULT ''`
  (`internal/platform/store_migrate.go` / `store_secrets.go`). The table runner needs **no schema change** to ship — the tri-state
  lives in the detail's first token (see below), exactly the way the current 43 verifiers already write it.
- If the UI wants to *group* by verdict rather than parse text, that is the moment to add `verify_verdict TEXT NOT NULL DEFAULT ''
  ('confirmed'|'declined'|'inconclusive'|'')` in a migration — talk to the owner before doing so (the store is a hot path; §3.36/§3.65
  history). Detail prefixes remain the read-path truth either way.
- UI (`app.js` Secrets tab): NULL/unset `verified` renders **"unverified"**, never "dead" and never "invalid". The word "dead" is
  for the repo only when a provider refused with a decisive shape — house rule from changelog §3.52 ("a false verification verdict
  is not 'rejected'… never write 'dead' for an unconfirmed credential"). Rendering: confirmed-good → green pill + `detail`;
  decisive-reject → amber + the provider's own error text; inconclusive → grey + the exact HTTP reason; unverified → neutral.
- `verify_detail` never contains the secret value, never contains a provider-echoed credential fragment — the provider's error
  body may quote part of the key; trim to the error code only.

## Gaps this opens

- **Error-body pinning.** Tier-1 rows where the *decisive failure discriminator* is still unmeasured at the byte level: Buildkite,
  Clerk, Bitrise, Netlify, Vercel, Supabase, Grafana, PostHog, Railway (GraphQL envelope), Docker Hub, Airtable, Fly.io. Each needs
  one banned-token fixture captured into the bench CSV before `FailureShape` becomes a pin, not a comment.
- **Context-bound rows need corpus affordances.** Okta (org domain), Auth0 (client_id + tenant), Firebase (web API key / SA email),
  Grafana (stack host), Harness (account id), Docker Hub (username), DO Spaces (region). The scanner today has no
  "near-value context keys" pass — the enrich step would need a `contextKeys` facet on `scan_secrets`, which triage columns could
  carry (`token_meta_json` is already there for GA4 pairings; this generalizes it).
- **Docker Hub post-login flow** unmeasured: does Hub accept the PAT directly as a bearer on a read endpoint (skipping the mint)?
  One probe to answer, then the row can become GET-pure.
- **npm granularity**: does `/-/npm/v1/user` accept publisher-scoped granular tokens, or only install-scoped ones? Determines
  whether publisher-only tokens get their own row or join the no-verify set.
- **GraphQL POSTs (`Railway`, `Fly`) need an explicit "query-only" whitelist** in the runner — the `Method` enum above carries it,
  but the runner must refuse any POST_IN body that does not start with a keyword the table declares (`query|lookup|GET|introspect`).
- **Maven Central, RubyGems, Packagist, Mintlify, Stoplight, GitBook** — the six remaining doc-URL-needed rows; a single session
  that pins those six turns the whole Tier-3 set into Tier-1.
- **`internal/evidence` synergy:** the same provider-credential checks could annotate `scan_evidence` OpenAPI rows with
  "auth-bearing host present in bundle" — deliberately *not* designed into this note; keep the verifier layer and evidence layer
  separate until the bench proves a need.

## Pinned truths

- Probes measured this round (small, unauthenticated or bogus-token; targets were the providers' own public endpoints, not any
  configured target):
  - `GET https://registry.npmjs.org/-/npm/v1/user` unauthenticated → **401, empty body**; `GET /-/whoami` with bogus bearer → **401, body `{}`**.
  - `GET https://api.contentful.com/users/me` unauthenticated → **401** `{"message":"An access token is required. …","requestId":"…","sys":{"id":"AccessTokenInvalid","type":"Error"}}`.
  - `GET https://circleci.com/api/v2/me` unauthenticated → **401** `{ "message" : "You must log in first." }`.
  - `GET https://api.render.com/v1/owners` with `Bearer rnd_000000000000000000000000` → **401** `{"message":"Unauthorized"}`; `GET /v1/workspaces` on the same host → **404 "page not found"** (that path does not exist — do not reuse it).
  - `GET https://api.render.com/v1/owners` unauthenticated was not probed; only the banned-token variant.
- Store truth: `scan_secrets` carries `verified INTEGER` + `verify_detail TEXT`; `verify_status` is the evidence layer's column
  name, not the secrets layer's (`internal/platform/types.go`, `store_migrate.go`). Any new table/schema change is an owner
  conversation, not a subagent move.
- Webhook truth: Teams webhook is deliberately excluded in `verify.go` because a GET answers with an error regardless of liveness;
  Discord's metadata GET on Discord's own hosts is the only shipped webhook verifier; `?wait=true`-class probes are writes and stay out.
- Endpoint truth set: `GET /users/me` (`TOKEN token=` auth), Grafana `Bearer glsa_…` with a self-hosted stack host, PostHog
  `/api/users/@me/`, CircleCI `/api/v2/me` + `Circle-Token:`, Buildkite `/v2/user`, Bitrise `/v0.1/me`, Netlify `/api/v1/user`,
  Vercel `/v2/user`, Supabase `/v1/projects`, npm `/-/npm/v1/user`, Airtable `/v0/meta/whoami`, Docker Hub `POST /v2/users/login`,
  Railway GraphQL on `backboard`, Firebase `accounts:lookup?key=<web-key>`, Okta `SSWS /api/v1/users/me` (+org domain from context),
  Auth0 `/oauth/token` client-credentials, Clerk backend list read, Harness `GET /ng/api/user/current-user` + `x-api-key`.
- Visual Studio **App Center is retired** — March 31, 2025, with support through June 2026 for Analytics/Diagnostics only ([14]);
  `okta`-style verification there is historical; keep the detector row as no-verify with the retirement note.
- Round-2 README scope: this note deliberately re-researches none of round 1's measure work and only "statuses" the remaining 77.

## Sources

1. Firebase Authentication REST API — `accounts:lookup` operation and the `INVALID_ID_TOKEN` error class: https://firebase.google.com/docs/reference/rest/auth
2. Okta — creating/validating org API tokens (SSWS): https://developer.okta.com/docs/guides/create-an-api-token/main/
3. Auth0 — Client Credentials Flow (token-mint probe + its named error classes): https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-credentials-flow
4. Clerk — Backend API reference (secret-key auth surface): https://clerk.com/docs/reference/backend-api
5. PagerDuty — Get the current user (`Token token=` + `/users/me`): https://docs.pagerduty.com/developer/api/reference/rest/users/get-current-user
6. Grafana — service account tokens (`glsa_…`, permission check via the HTTP API): https://grafana.com/docs/grafana/latest/administration/service-accounts/
7. PostHog — personal API keys (the `/api/users/@me` self-read): https://posthog.com/docs/api/personal-api-keys
8. Airtable — Web API listing including `GET /v0/meta/whoami` and documented rate-limit reference: https://apis.io/apis/airtable/airtable-bases-api/
9. Docker Hub — API reference (the `POST /users/login` PAT-mint operation): https://docs.docker.com/reference/api/hub/latest/
10. npm-compatible registry endpoints (the `GET /-/npm/v1/user` authenticated self-read): https://pnpm.io/pnpr/endpoints
11. CircleCI — API v2 documentation (`GET /api/v2/me`): https://circleci.com/docs/api/v2/
12. Buildkite — REST API (the `/v2/user` get-current-user operation): https://buildkite.com/docs/apis/rest-api/
13. Bitrise — API user profile reference (`GET https://api.bitrise.io/v0.1/me`): https://docs.bitrise.io/en/bitrise-api/api-reference/user-profile
14. Visual Studio App Center — API documentation page, including the retirement statement: https://learn.microsoft.com/en-us/appcenter/api-docs/
15. Netlify — OpenAPI reference for the Netlify API: https://open-api.netlify.com/
16. Vercel — REST API Get the User: https://vercel.com/docs/rest-api/reference/endpoints/user/get-the-user
17. Supabase — Management API introduction (`api.supabase.com/v1`): https://supabase.com/docs/reference/api/introduction
18. DigitalOcean — Spaces API reference (S3-compatible endpoints, key pair auth): https://docs.digitalocean.com/reference/api/spaces/
19. Maven Central — Publish Portal API (user tokens, `POST /api/v1/publisher/upload`): https://central.sonatype.org/publish/publish-portal-api/
20. RubyGems — RubyGems.org API guide (API-key Authorization usage): https://guides.rubygems.org/rubygems-org-api/
21. PEP 694 — Upload 2.0 API for Python Package Indexes (PyPI Basic auth with `__token__` on uploads): https://peps.python.org/pep-0694/
22. Harness — Get Current User Info (`x-api-key`): https://apidocs.harness.io/user/getcurrentuserinfo
23. Railway — Public API (GraphQL on `backboard.railway.com/graphql/v2`): https://docs.railway.com/integrations/api
24. Fly.io — sample API reference page naming `Authorization: Bearer <Fly API token>`: https://docs.fly.io/reference/feedback-api
25. ReadMe — API authentication (Basic with the API key as username; v1 → v2 bearer migration noted in-tree): https://docs.readme.com/main/reference/authentication

In-repo grounding (not counted against the 25): `internal/secrets/verify.go` (webhook policy, providerLimiter, the
"rejected by the provider" vs "probe failed/inconclusive" contract, Supabase ref validation), `internal/platform/store_migrate.go`
and `store_secrets.go` (the actual column names), `internal/secrets/discipline_test.go` (every detector states a verifier status).

# Research loop — Tick 1 — 2026-11-18 00:40 IST

## DB state at tick start
- 70 scans, 28 domains
- Top unverified high-severity: access_token=272, api_key=70, jwt=64, slack_token=63, aws_access_key_id=61

---

## 1. Bug bounty findings — hardcoded secrets in JS (2025–2026)

**Real disclosed reports:**
- **1Password** (HackerOne, Jul 2025): API key in developer-site JS file
- **Medusa** (Medium): live OAuth `clientSecret` in JS bundle — `exposed-client-secret-in-javascript`
- **IBM** (HackerOne, Nov 2025): hardcoded private key inside JS file
- **8x8** (HackerOne, Aug 2025, $500): Google Maps key in `/index.js`
- **Glassdoor** (HackerOne): unrestricted Google Maps key in `jobSearch.bundle.js`
- **GraphQL unauthenticated access** (Enjin, Dec 2025, $500): `GET /graphql?query=__schema{...}` — prepending `__schema` to private fields bypassed auth

**Pattern:** every real finding is one of: (a) typed API key in a bundle, (b) `clientSecret` assigned in JS, (c) PEM private key, (d) Google Maps / AI provider key via `VITE_` / `NEXT_PUBLIC_` prefix.

---

## 2. New AI key formats — confirmed shapes

| Provider | Prefix | Verify endpoint | Header |
|---|---|---|---|
| Anthropic API | `sk-ant-api03-` (88 chars total) | `GET https://api.anthropic.com/v1/models` | `x-api-key: <key>` + `anthropic-version: 2023-06-01` |
| Anthropic Admin | `sk-ant-admin01-` | `GET https://api.anthropic.com/v1/organizations/api_keys` | same |
| OpenAI Project | `sk-proj-` | `GET https://api.openai.com/v1/models` | `Authorization: Bearer <key>` |
| OpenAI SvcAcct | `sk-svcacct-` | same | same |

**Cyble finding (2026):** ~3,000 live production websites exposing ChatGPT API keys in front-end JS. Most via `VITE_OPENAI_API_KEY` or `NEXT_PUBLIC_OPENAI_API_KEY` → `dangerouslyAllowBrowser: true`.

**New detection rule needed:** when a key is assigned to a variable with `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` prefix — that is a **definitive** exposure signal (not just "may be leaked" but "is public by construction"). Severity should escalate.

---

## 3. Missing verifiers — confirmed endpoints (all GET, idempotent)

| Type | Endpoint | Auth header | Success |
|---|---|---|---|
| `slack_token` (xoxb/xoxp) | `POST https://slack.com/api/auth.test` | `Authorization: Bearer <token>` | `{"ok":true}` |
| `anthropic_api_key` | `GET https://api.anthropic.com/v1/models` | `x-api-key: <key>` + `anthropic-version: 2023-06-01` | 200 |
| `datadog_api_key` | `GET https://api.datadoghq.com/api/v1/validate` | `DD-API-KEY: <key>` | 200, `{"valid":true}` |
| `cloudflare_api_token` | `GET https://api.cloudflare.com/client/v4/user/tokens/verify` | `Authorization: Bearer <token>` | 200, `"status":"active"` |
| `telegram_bot_token` | `GET https://api.telegram.org/bot<token>/getMe` | (token is in URL) | `{"ok":true}` |
| `discord_bot_token` | `GET https://discord.com/api/v10/users/@me` | `Authorization: Bot <token>` | 200 |
| `npm_token` | `GET https://registry.npmjs.org/-/whoami` | `Authorization: Bearer <token>` | 200 |
| `linode_token` | `GET https://api.linode.com/v4/profile` | `Authorization: Bearer <token>` | 200 |
| `digitalocean_token` | `GET https://api.digitalocean.com/v2/account` | `Authorization: Bearer <token>` | 200 |

**DB impact:** slack_token (63 unverified high-sev) would be cleared by adding the slack verifier.

---

## 4. New detector shapes needed

From bundle-secret-guard / snytch-nextjs / bbot AIApplicationExtractor:

| Shape | Detector id | Note |
|---|---|---|
| `VITE_*` / `NEXT_PUBLIC_*` / `REACT_APP_*` with secret value | `env_prefix_public_secret` | Definitive exposure — not just "looks like a secret" |
| `dangerouslyAllowBrowser: true` in OpenAI constructor | `openai_browser_exposure` | Signals an AI key is in browser code |
| `sk-ant-api03-` (93 chars ending in `AA`) | `anthropic_api_key` | TruffleHog regex: `sk-ant-(?:admin01|api03)-[\w\-]{93}AA` |
| `database-url` / connection string | `database_connection_string` | `postgres://user:pass@host/db`, redis, mysql |
| Supabase service-role JWT (`role: "service_role"` in claims) | `supabase_service_role_jwt` | Currently only anon suppression; service_role is critical |
| Firebase service account JSON `"type":"service_account"` | `firebase_service_account` | JSON blob detection, not key prefix |

---

## 5. GraphQL finding from bug bounty

HackerOne report (Enjin, Dec 2025, $500): **"Unauthenticated GraphQL access by prepending __schema to private query"**
- Attack: `GET /graphql?query=__schema{queryType{name}}` bypassed auth because the server checked the operation name but not the `__schema` introspection field.
- **Implication for jsscan:** the GraphQL probe in `graphql.rs` already does `{__typename}` first. This report suggests checking if `__schema` works even on "protected" endpoints that return 401 on normal queries. Worth adding a second probe attempt after a 401: retry with `{__schema{queryType{name}}}` only.

---

## 6. Source-map finding from FireCompass

12 client-side secret exposures across 10 programs:
- **JWT/HMAC signing secrets** in source maps — `sourcesContent` contained server-side signing keys
- **Source-map token disclosure** — `//# sourceMappingURL=...` leading to unprotected `.map` files

**jsscan already does this** (source-map fetching). The new angle: when a source map's `sourcesContent` contains a string with `HMAC`, `signing_key`, `jwt_secret`, or `HS256`/`HS512` near a high-entropy value — escalate severity (signing secrets are more dangerous than typical API keys).

---

## 7. `access_token` (272 unverified) — triage strategy

The 272 unverified `access_token` rows are the generic `bearer_token`/`access_token` detector — no prefix, no shape. They cannot have a verifier because there's no known endpoint. The right approach:
- If the access_token appears in a `Authorization: Bearer` header context AND the page it was found on has a known API domain → escalate and tag with the domain
- Otherwise rank down (they are already ranked below typed detectors)
- **New rule:** if an access_token starts with `ya29.` → it is a Google OAuth token (`google_oauth_token`) — add this as a typed detector with verifier `GET https://www.googleapis.com/oauth2/v1/tokeninfo?access_token=<value>`

---

## Action items for next implementation prompt

1. Add Slack verifier (`POST slack.com/api/auth.test`) — clears 63 high-sev unverified rows
2. Add Anthropic verifier (`GET api.anthropic.com/v1/models`, `x-api-key` header)
3. Add `google_oauth_token` detector (`ya29.` prefix) with tokeninfo verifier
4. Add `env_prefix_public_secret` signal: when a typed secret value is assigned to `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` variable — escalate severity by one level and add evidence note
5. Add Datadog, Cloudflare, Telegram, Discord, NPM, Linode, DigitalOcean verifiers
6. Add Supabase service-role JWT detector (separate from anon suppression)
7. GraphQL: retry `__schema` probe after 401 on `__typename`

---

*Next tick: 01:10 IST — Topic: new subdomain enumeration sources and DNS certificate transparency feeds*

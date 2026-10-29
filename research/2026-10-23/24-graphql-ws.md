# 24 — GraphQL over GET, and the one-shot Origin test for stored WebSocket endpoints

*Written 2026-10-23. Scope: (a) GraphQL probing beyond the crawler's existing
introspection feature gate, (b) cross-site WebSocket hijacking (CSWSH) testing on the
stored `ws-discovery` rows. Not re-researched: bundle secrets (notes 03/15), route/param
extraction (10/11/16), takeover fingerprints (04), DOM-XSS via render (21). Claims cite a
primary source or are stated unmeasured. Nothing here is an instruction to run a scan.*

## 0. Where this lands in the tree

| Shipped state (AGENTS.md / round 2 README) | This note |
| --- | --- |
| Crawl feature gates already open **GraphQL introspection** when the mode demands it | Keep the gate; add the *GET-tier* probes below as the gate's cheap half |
| `ws-discovery` rows stored `Unverified: true`, excluded from route verification; the optional realtime probe is the only thing that dials them (`realtime.go`) | The CSWSH one-shot joins the realtime-probe family behind the same flag — never the default path |
| Probing is GET/HEAD/OPTIONS where the route isn't fingerprinted as accepting more; netguard pinning, rate limits | GraphQL GETs are *reads*, so the letter of the default holds; the tier table in §1.4 says what each verb actually executes |
| Config probe ≈ 40 static GET paths per host (`config_probe.go`; round-1 note 02) | Add a GraphQL endpoint-path set to that list (§1.2) |

## 1. GraphQL: what is GET-probeable by documented behaviour

### 1.1 GET is a spec-sanctioned transport — with status-code fingerprints

The [GraphQL over HTTP guidance](https://graphql.org/learn/serving-over-http/) says a
server **must** accept POST and **may** accept GET for `query` operations only (mutations
must be POST); the document goes in `?query=`, variables as a JSON-encoded
`?variables=` string, and long documents are pushed into persisted queries precisely so
GET URLs stay short. Apollo's [requests doc](https://www.apollographql.com/docs/apollo-server/v3/requests)
adds fingerprints a scanner reads straight off status codes:

- `GET` with a mutation → **405**; any method other than GET/POST → 405
  ([Apollo error handling](https://www.apollographql.com/docs/apollo-server/data/errors)).
- Apollo's CSRF prevention (on by default, "highly recommended") rejects a headerless GET
  unless it carries a non-empty `X-Apollo-Operation-Name` or `Apollo-Require-Preflight`
  header — a GET that dies with 400 there is *evidence CSRF prevention is enabled*, and a
  GET that lives without them is evidence it is not
  ([requests doc](https://www.apollographql.com/docs/apollo-server/v3/requests)).
- Invalid variables → 400 — except the Apollo Server 4 regression where it is 200,
  fixed by `status400ForVariableCoercionErrors` (default true in v5)
  ([errors doc](https://www.apollographql.com/docs/apollo-server/data/errors)).

### 1.2 Endpoint detection without POST

[graphw00f](https://github.com/dolevf/graphw00f) is the reference: in `-d` (detect) mode it
walks a list of likely GraphQL paths and probes with benign + slightly malformed queries;
its 1.2.0 release notes add **"support for GET-based GraphQL APIs"**, i.e. detection needs
no POST at all, and `/rpc/graphql` was added to the probed path list in 1.1.15. That path
list is exactly the shape of our config-probe set — add `/graphql`, `/api/graphql`,
`/api`, `/gql`, `/query`, `/rpc/graphql` to `config_probe.go` and mark hits with
`source='config-probe'` as today. A `{__typename}` body confirms the engine's GraphQL
response shape (every GraphQL server supports `__typename` —
[Apollo APQ doc](https://www.apollographql.com/docs/apollo-server/v3/performance/apq)).

### 1.3 APQ: one GET that proves a whole negotiation

Wire shape ([apollo-link-persisted-queries README](https://github.com/apollographql/apollo-link-persisted-queries/blob/master/README.md)):
the client omits `query` and sends
`extensions: { persistedQuery: { version: 1, sha256Hash: <64-hex sha256 of the query string> } }`.
Apollo's [APQ doc](https://www.apollographql.com/docs/apollo-server/v3/performance/apq)
publishes the concrete scanner payload: the sha256 of `{__typename}` is
`ecf4edb46db40b5132295c0291d62fb65d6759a9eedfa4d5d612dd5ec54a6b38`, and it demonstrates the
whole handshake **over GET** with `curl --get … --data-urlencode 'extensions={"persistedQuery":…}'`,
including the `PERSISTED_QUERY_NOT_FOUND` first response. So the scanner probe is:

1. `GET <ep>?extensions={"persistedQuery":{"version":1,"sha256Hash":"ecf4ed…b38"}}`
   → `{"data":{"__typename":…}}` = APQ enabled and primed; `PERSISTED_QUERY_NOT_FOUND`
   = APQ on but not primed; `PersistedQueryNotSupported` = off (the client disables itself
   on that error or a 400/500 — README's `disable()`).
2. One request, GET, executes at most `__typename`. Safe for the default tier.

Cross-link to the value-scanning side: schemafull persisted-query manifests andbundles
carry 64-hex literals (`persistedQueryHash`, Relay `documentId`) — the entropy family
already flags those shapes. A deeper pass can replay *bundle-harvested* hashes via the same
GET APQ endpoint; a hit means **executing the app's own persisted operation** with our
variables, so that stays behind the introspection-consent option (§1.4), never on by default.

### 1.4 The tier table — what each verb executes

| Probe | Verb(s) | What it executes | Default? |
| --- | --- | --- | --- |
| `{__typename}` GET | GET | one read chosen by us, constant response | **on** (crawl, netguard-pinned, rate-limited) |
| malformed `?query=…` fingerprint (2–3 shapes) | GET | parse error only | **on**, capped ≤6 requests/endpoint |
| APQ probe with the documented hash | GET | lookup + at most `__typename` | **on** |
| `__schema` / `__type` full dump | GET (or POST if GET refused) | whole-schema read | behind the **existing crawl introspection gate** |
| introspection POST where GET was refused | POST | same, on a route POST was Designed for | gate + verified-route premise (auth-diff already POSTs verified routes) |
| batching detect (`POST [{query},{query}]`) | POST | two benign queries | gate |
| alias-overload detect (50 aliases of `__typename`) | POST | 50 resolver hits of `__typename` | gate, bounded |
| depth/complexity metering, full Clairvoyance runs | POST, hundreds of requests | arbitrary reads | **out of scanner default — operator tools** (§2.2) |

### 1.5 What the fingerprint buys

graphw00f identifies ~35 engines (Graphene, Ariadne, Apollo, graphql-go, gqlgen, Hasura,
graphql-java, Sangria, Strawberry, AppSync, GraphQL Yoga, Absinthe, Hot Chocolate, …)
by engine-specific error text, and prints the engine's
[GraphQL Threat Matrix](https://github.com/nicholasaleks/graphql-threat-matrix) row —
introspection default, batching default, DoS protections, CVEs. For the estate: store
`engine=<name>` as a scan field; keep the matrix a *link*, not a shipped copy of rows that
will rot.

## 2. Schema reconstruction and the aggressive checks, head-less

### 2.1 Field suggestions — the cheap 2-request cut vs the expensive tool

[Clairvoyance's wiki](https://github.com/nikitastupin/clairvoyance/wiki/Development)
documents the oracle precisely: a typo query returns
`Cannot query field "star" on type "Root". Did you mean "starship"?`; valid-but-childless
fields return a typed error (`Field "vehicle" of type "Vehicle" must have a selection of
subfields`); multiple candidate names in **one** document return one error per name —
"up to several thousand words per second with single thread". The technique works with
introspection **off**: Apollo auto-disables introspection when `NODE_ENV=production` but
suggestions survive ([escape.tech write-up](https://escape.tech/blog/graphql-verbose-error-suggestions/)).

- **Scanner cut (cheap):** one intended-typo probe per root type + one argument-shaped
  typo — ≤3 requests, no wordlist, yields "did you mean" field names we can store as
  route/param candidates. This is the only schema-recon tier that fits the general probes.
- **Operator tier (expensive):** full clairvoyance-style recursion over a wordlist
  ([Escape Technologies' wordlist is the reference; clairvoyance README names it](https://github.com/nikitastupin/clairvoyance)).

Tool status as of 2025/2026:

| Tool | Headless? | State |
| --- | --- | --- |
| [Clairvoyance](https://github.com/nikitastupin/clairvoyance) (pip) | yes | maintained: 2.5.4 Aug 2025, 2.5.5 Dec 2025 ([PyPI](https://pypi.org/project/Clairvoyance/)) |
| [InQL](https://github.com/doyensec/inql) | **no** — Burp extension; standalone CLI removed in v5 | v6.0 (Apr 2025) Kotlin/graphql-java rewrite; v6.1.0 (Nov 2025) added suggestion-based schema bruteforcer + engine fingerprinter ([Doyensec blog](https://blog.doyensec.com/2025/12/02/inql-v610.html)) |
| [GraphQLer](https://github.com/omar2535/GraphQLer) (pip, MCP) | yes | context-aware fuzzer; falls back to clairvoyance-style wordlist schema build when introspection is unavailable; paper: [arXiv 2504.13358](https://arxiv.org/abs/2504.13358) (ASE '26; +35% coverage avg). It is a fuzzer, not a quiet probe |
| "graphql-pathfinder" | — | **no maintained head-less security tool by this name found** as of 2026 — search resolves to Spotify's internal "Pathfinder" GraphQL API and [Grafbase's archived Pathfinder IDE](https://github.com/grafbase/pathfinder); the graph-walk tool in circulation is dee-see's `graphql-path-enum` (introspection JSON → paths to a type, listed on [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/GraphQL%20Injection/README.md)). Untested beyond this search |
| IntrospectMe (2026) | yes | measures the technique's ceiling: **27/34 fields recovered** on a test schema, short names (`id`, `pk`) missed ([README](https://github.com/bountyyfi/introspectme)) |

So: the head-less slot for *quiet* GraphQL probing (GET-only, bounded) is empty — it is
what a Go `internal/graphql` package would fill, leaning on the netguard dialer, not on
wrapping clairvoyance in a subprocess.

### 2.2 Batching, alias overload, depth — all POST, all gated

- Apollo Server **v3 batched by default** (`allowBatchedHttpRequests` default `true`);
  **v4+ defaults `false`** — a batched array then answers
  `Operation batching disabled` ([ApolloServer API ref](https://www.apollographql.com/docs/apollo-server/api/apollo-server)).
  A [GHSA](https://github.com/apollographql/apollo-server/security/advisories/GHSA-8r69-3cvp-wxc3)
  (batched requests merged `cache-control` across operations) shows the class of bug; the
  same advisory states: *valid batched requests must be POST — "there's no defined format
  for sending batched requests over GET"*.
- Impact evidence: [Checkmarx](https://checkmarx.com/blog/didnt-notice-your-rate-limiting-graphql-batching-attack/)
  sent 100 `login` mutations in one request against a per-request rate limiter and got one
  200 with 100 results including a live `sessionToken`; the
  [PortSwigger aliases-vs-rate-limit lab](https://portswigger.net/web-security/graphql/lab-graphql-brute-force-protection-bypass)
  is the same idea with aliases.
- Therefore detection of "batching on" / "alias overload on" is **two bounded POSTs**
  (§1.4), both behind the operator gate — GET cannot express them, so the GET-only default
  excludes them by construction, no additional rule needed.
- Query-depth/complexity probing needs a real schema and intentionally expensive queries —
  not defensible as a scanner default; read the engine's protections off the threat matrix
  row instead. Not measured here.

## 3. CSWSH — the one-shot Origin test on stored `ws-discovery` rows

### 3.1 The class and the one-handshake test

[PortSwigger's topic](https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking)
defines CSWSH as CSRF **on the WebSocket handshake**: the handshake rides HTTP cookies, has
no CSRF token, and unlike plain CSRF the attacker gets a two-way channel (their
[lab](https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking/lab)
exfiltrates a chat history with the injected `ws.send("READY")`). The
[SameSite sibling-domain lab](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-sibling-domain)
shows why a same-**site** (not same-origin) Origin also matters. The
[OWASP WebSocket cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html)
calls the fix set out exactly: strict Origin **allowlist**, CSRF token in the handshake,
SameSite cookies — and gives the real-world prototypes: Gitpod CSWSH full account takeover
([GHSA-f53g-frr2-jhpf](https://github.com/advisories/GHSA-f53g-frr2-jhpf), 2023) and Spring
STOMP RCE ([CVE-2018-1270](https://spring.io/security/cve-2018-1270)); classification
[CWE-1385](https://cwe.mitre.org/data/definitions/1385.html). The
[WSTG 4.11.10 black-box recipe](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/11-Client-side/10-WebSockets/)
is literally one handshake: *"attempt to connect to the remote WebSocket server. If a
connection is established the server may not be checking the origin header"* — same origin
test shape for cross-domain replay. Connection *establishment* is the test; no exploit
payload required.

### 3.2 The probe, against the tool's rules

Input: `ws-discovery` rows (today: stored `Unverified: true`, never verified as routes; the
optional realtime probe is the only dialer). Add the CSWSH one-shot to the same flag
family — `realtime-probe` or one toggle next to it. Per candidate, **bounded to 2
handshakes**, open ≤1 s, then `Close(1000)`:

1. **Control** handshake, `Origin: https://<scan apex>` — the legitimate app's origin; a
   101 here confirms the endpoint basics.
2. **Foreign** handshake, `Origin: https://cswsh-<canary>.invalid` — a TLD reserved as
   never-registrable ([RFC 2606](https://datatracker.ietf.org/doc/html/rfc2606)), so it
   cannot be a real trust-the-attacker-clone origin.

| Foreign outcome | Verdict row |
| --- | --- |
| **101** (with or without cookies) | `origin_not_validated` → **potential_cswsh** — a triage flag like `potential_bac`, never "confirmed": impact requires a victim session and message replay, which stays an operator action |
| 403 / 400 / 401 | `origin_restricted` — a *positive* estate finding (the host checks origins) |
| reset / timeout | `transport_blocked`, unknown |

Cookies ride the scan's `auth_config` jar exactly as the evidence verifier handles them, so
record `cookie_sent: bool` — 101-at-foreign-origin **plus** cookie capture is the closest a
one-shot gets to the PortSwigger precondition. **No frames are sent**: the missing check is
proven by the 101; message-level interaction ("READY") is the operator's exploit path, not
ours. Read-only headers stored per row: offered/server-selected `Sec-WebSocket-Protocol`
(server picking an unlisted value = lenient negotiation per
[RFC 6455 §4.2](https://datatracker.ietf.org/doc/html/rfc6455); evidence value unmeasured),
`permessage-deflate` accept (compression+secrets risk, OWASP), and any CORS headers on the
upgrade response — a wildcard `Access-Control-Allow-Origin` with credentials on the same
response is the "header-only CORS class" the round-2 README row reserves for this note,
harvested with zero extra requests. Whether that combination is common on hosts that also
speak WebSocket is **unmeasured**.

Rate budget: 2 handshakes per candidate on the existing ratelimit bucket and per-host
delay, netguard DNS pinning like the rest of the realtime probe — the "closing rate
bounded" guarantee is an implementation constant, so a host with 40 ws rows sees at most 80
one-second handshakes.

### 3.3 Fingerprint folklore — what does NOT work

`Sec-WebSocket-Accept` is `base64(SHA-1(key + 258EAFA5-…))` — computed **regardless of any
Origin validation** ([RFC 6455](https://datatracker.ietf.org/doc/html/rfc6455)). No public
source ties an "accept echo" or accept-anomaly to CSWSH vulnerability, and the one anecdote
class here (a server echoing the raw `Sec-WebSocket-Key` in `Sec-WebSocket-Accept`) is
not pinned to any write-up in this round's sources — stated unmeasured; do not build a
verdict on it. The *vulnerable* fingerprint in public material is the one the WSTG
recipe encodes: **foreign Origin, 101**.

### 3.4 Tooling precedent (and the empty headless slot)

Tooling today is interactive or Burp-bound: [wsrepl](https://github.com/doyensec/wsrepl)
(Doyensec, Textual TUI, curl-style Upgrade replay; listed with PortSwigger's
websocket-turbo-intruder and snyk's socketsleuth on
[PayloadsAllTheThings/Web Sockets](https://swisskyrepo.github.io/PayloadsAllTheThings/Web%20Sockets/)),
[WS-Strike](https://github.com/ShubhamDubeyy/WS-Strike) (Burp extension, Feb 2026: "Tests
for Cross-Site WebSocket Hijacking. Generates browser-ready PoC files", decodes Socket.IO /
SignalR / GraphQL-WS / Action Cable / STOMP / SockJS). No maintained head-less one-shot
CSWSH checker surfaced in this round's searches — unmeasured beyond those searches, but it
is the slot the Go implementation would fill.

## 4. Build-cut summary

| # | Change | Package | Gate |
| --- | --- | --- | --- |
| 1 | GraphQL endpoint paths into the config-probe set; `{__typename}` GET + ≤6-request engine fingerprint (GET shapes, per graphw00f 1.2.0) + 1-request APQ probe | `internal/crawl` (or new `internal/graphql`) | default crawl |
| 2 | `__schema` recon (GET then POST fallback) | `internal/graphql` | existing introspection feature gate |
| 3 | 2 bounded detection POSTs (array-batch, 50-alias `__typename`) | `internal/graphql` | operator option; verified-route POST premise |
| 4 | Typo-suggestion cheap cut (≤3 requests) → field-name candidates into param inventory | `internal/crawl` | default crawl |
| 5 | CSWSH one-shot (2 handshakes, close bounded, no frames) | `realtime.go` family | realtime-probe flag |
| 6 | Store `engine`, `apq`, `cswsh` fields on the scan estate view | `internal/signals` reporting | — |

## Gaps this opens

- **Operation manifests.** Persisted-query safelists exist as downloadable artifacts
  (Apollo's rover ships `manifest download`); whether a target exposes one publicly would
  hand over its entire operation list — needs its own measured look; unmeasured here.
- **ws-discovery rows do not store the Upgrade's original headers** (token/cookie
  location, offered subprotocols). Without them the CSWSH verdict degenerates to "open at
  foreign origin" and the CSRF-token-in-handshake check is impossible; a store-path change
  is implied.
- **Go WebSocket client dependency.** A bounded one-shot needs a WS client
  (gorilla/websocket or coder/websocket); the repo's "no new dependencies without asking"
  rule requires an operator decision — the handshake could be hand-rolled over the
  netguard dialer as a fallback.
- **`sec-websocket-accept` echo folklore** never pinned publicly; needs a lab target to
  measure whether any real server echoes the raw key.
- **GraphQL over SSE / graphql-transport-ws** (`connection_init` handshakes, GET upgrades
  of the subscription transport) not covered here; different header semantics.
- **CORS-on-upgrade yields** unmeasured: no measurement of how often a WS handshake
  response also carries wildcard ACAO + credentials.
- **Escape-Technologies wordlist freshness** for the operator-tier clairvoyance runs —
  not inventoried against our own wordlist hygiene (note 07's corpus work).

## Pinned truths

- GraphQL over HTTP: servers must POST-query; **GET is optional and query-only**;
  mutations can never ride GET ([graphql.org](https://graphql.org/learn/serving-over-http/)).
- Apollo GET fingerprints: mutation-on-GET → 405; CSRF-prevented headerless GET → 400
  unless `Apollo-Require-Preflight`/`X-Apollo-Operation-Name`;
  `status400ForVariableCoercionErrors` flags the AS4 200-on-invalid-variables regression
  ([Apollo docs](https://www.apollographql.com/docs/apollo-server/data/errors)).
- APQ wire = `extensions.persistedQuery{version:1, sha256Hash}` (sha256 of the query
  string) ([link-persisted-queries](https://github.com/apollographql/apollo-link-persisted-queries/blob/master/README.md));
  the documented universal first probe is the GET of `{__typename}`'s published hash
  `ecf4edb46db40b5132295c0291d62fb65d6759a9eedfa4d5d612dd5ec54a6b38`
  ([Apollo APQ doc](https://www.apollographql.com/docs/apollo-server/v3/performance/apq)).
- Apollo Server v3 batched by default; v4+ default off (`allowBatchedHttpRequests`);
  **no batching format exists over GET** ([API ref](https://www.apollographql.com/docs/apollo-server/api/apollo-server),
  [GHSA-8r69-3cvp-wxc3](https://github.com/apollographql/apollo-server/security/advisories/GHSA-8r69-3cvp-wxc3))
  — so batching/alias/depth tests are POST by construction and sit behind the gate.
- Suggestions leak schema with introspection off
  ([escape.tech](https://escape.tech/blog/graphql-verbose-error-suggestions/)); Clairvoyance
  is the reference headless implementation (maintained 2025); InQL v6.1.0 (Nov 2025) will
  do the same only inside Burp; measured suggestion-walk recall on a small schema is 27/34
  fields, short names missed ([IntrospectMe](https://github.com/bountyyfi/introspectme)).
- CSWSH = CSRF on the handshake; the documented detector is **one handshake with a foreign
  Origin** ([WSTG 4.11.10](https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/11-Client-side/10-WebSockets/),
  [PortSwigger](https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking));
  fixes = origin allowlist + CSRF token in handshake + SameSite
  ([OWASP cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html));
  real-world: Gitpod 2023 GHSA-f53g-frr2-jhpf.
- `Sec-WebSocket-Accept` is independent of Origin validation
  ([RFC 6455](https://datatracker.ietf.org/doc/html/rfc6455)) — it is never a CSWSH
  fingerprint, and the accept-echo/rotation folklore is unpinned.
- One-shot budget: 2 handshakes per `ws-discovery` row, ≤1 s open, zero frames sent;
  verdicts are `potential_*` flags (impact needs a victim session — operator action the
  scanner never becomes).

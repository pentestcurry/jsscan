# 23 — The agentic surface: MCP/agent discovery files, what a GET-only pass can see, and where they belong

*Written 2026-10-23; research-only. No scan ran and no configured target was dialled. Every
claim carries its public source or is marked unmeasured; nothing here re-covers the notes 01–19
territory (catalogue diff, exposure-path probe list, bundle credentials, detector shapes). The
config-probe context this note extends: **39 static paths per host** today (source
`config-probe`), VDP lookup already digests `security.txt` stored-first, and the registry is the
discovery-file consumer that anything agentic would sit beside.*

## Q1 — MCP discovery: the spec record, the server-card merge, and what internet-scale scans found

**The OAuth discovery we can already defend.** The 2025-06-18 MCP spec revision makes an HTTP
MCP server an **OAuth 2.1 resource server** that "MUST implement OAuth 2.0 Protected Resource
Metadata (RFC9728)", served from `/.well-known/oauth-protected-resource`, reachable after a 401
whose `WWW-Authenticate` names the metadata URL; the client then reads RFC 8414 metadata at
`/.well-known/oauth-authorization-server` on the authorization server
([MCP spec 2025-06-18, Authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)).
Two scanner-relevant facts from the same page: **"Authorization is OPTIONAL for MCP
implementations"** — so an unauthenticated MCP endpoint is spec-legal, not a misconfiguration
by itself — and the `resource` parameter (RFC 8707) means the metadata document names the
canonical resource URI, i.e. these documents are *self-describing host inventory*.

**The spec's own well-known-shelf status is split.** In the IANA Well-Known URIs registry
(updated 2026-10-07, checked 2026-10-23): `oauth-protected-resource` (RFC 9728) and
`oauth-authorization-server` (RFC 8414) are **permanent** registrations;
`agent-card.json` (Linux Foundation, A2A) became permanent on 2025-08-01;
[registry](https://www.iana.org/assignments/well-known-uris/well-known-uris.xml). There is **no
registered `mcp`, `mcp.json` or `ai-catalog` name**. The `.well-known/mcp.json` discovery
protocol PR (July 2025) closed unmerged and an early `.well-known/mcp/` directory discussion
preceded the current work — both shelved (stated unmeasured in this note; the merged work is
what carries).

**The merged one: MCP Server Cards (SEP-2127).** A standardized pre-connection discovery for
HTTP-based MCP servers, merging described server capabilities, supported transports, protocol
versions and advertised tools/prompts/resources — merged into the spec repo **2026-10-06**
([SEP-2127 PR](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2127)). The
shape that landed puts MCP cards under the emerging **AI Card** umbrella: a protocol-agnostic
catalog at `/.well-known/ai-catalog.json` points at richer documents under
`/.well-known/mcp/server-cards.json`, and a maintainer comment from Sep 2026 says the MCP
server card is "explicitly not at a generic well known URI, and requires an AI Catalog to point
to it" — while other contributors note IANA registration is still open and should route through
the AI Catalog reference. Practical reads: card payloads include `remotes[].url` plus transport/
auth details per remote and, in later revisions, tool listings (with an unresolved
`dynamic`-vs-named debate); hosting-platform constraints appear in the same thread (Wix/
Squarespace operators cannot place `.well-known` files at all); and by mid/late 2026 the merged
PR's cross-references show real sites serving cards (e.g. `/.well-known/mcp/server-card.json`
singular variants), so the file family is leaving paper.

**What scanning the internet found — the enumeration-vs-auth reality.** A Bitsight Groma sweep
built candidates from `mcp.*` subdomain heuristics, SSE/JSON content-type and `Server`-header
signals, then tested the **convention paths `/mcp`, `/sse` and `/`** performing the full
handshake and collecting tool lists: **~1,000 exposed MCP servers with no authorization in
place, all tools retrievable**, plus a big trap — **more than 1,100 `GET /sse` responders that
are honeypots** sharing one `session_id` with random content
([Bitsight](https://www.bitsight.com/blog/exposed-mcp-servers-reveal-new-ai-vulnerabilities)).
Their taxonomy is directly reusable: hostname shape, header shapes (`text/event-stream`,
`application/json`), and path conventions are the three DID-discovery signals, and the
`/sse` channel is the one that most punishes a naive prober (hangs and traps).

## Q2 — llms.txt, ai.txt, ai-plugin.json, and adjacent manifests

**llms.txt is real and now has tooling gravity.** The
[spec page](https://llmstxt.org/) is at **v2 (modified 2026-08-10)** and its adoption section is
self-citable: thousands of sites publish one; docs platforms (Mintlify, Wix per site) generate
them automatically; the AI labs publish their own (OpenAI, Anthropic, Gemini docs); and Chrome's
**Lighthouse audits sites for one as part of its agentic-browsing checks** — Google tooling
adopting it is the strongest recorded adoption signal. For the scanner, v2 adds exactly the
surface our §3.37 behaviour already consumes: pages advertise
`rel="alternate" type="text/markdown"` renditions plus a `rel="describedby"` link to the
covering llms.txt, by HTML `<link>` or **HTTP `Link:` header**, and the file lives at `/llms.txt`
or **any subpath** — cheap GETs, markdown content, and a link list of in-scope pages worth feeding
the crawl frontier or at least the report. (`llms-full.txt`, the all-in-one companion file of
v1-era deployments, can be huge — cap its body like any other fetch; size distribution unmeasured.)

**ai.txt (Spawning) is in limbo.** The protocol page
([spawning.ai/protocol](https://spawning.ai/protocol)) returned an "Under Maintenance" page at
write time (2026-10-23), so the convention — a robots.txt-like preference file by which a site
tells AI crawlers/trainers what it permits — cannot be confirmed current from its primary page;
treat `/ai.txt` as a best-effort, low-expectation path, not a committed addition.

**ai-plugin.json is abandoned but not extinct.** OpenAI's plugins platform retired in favour of
GPTs/Actions; the live docs host no longer serves the pages (404 at write time, redirecting
toward the developers.openai.com Actions docs), and the manifest format — served at
`/.well-known/ai-plugin.json` alongside an OpenAPI description — survives in the archived copy
([Wayback, platform.openai.com/docs/plugins, Mar 2023](https://web.archive.org/web/20230323174644/https://platform.openai.com/docs/plugins/)).
Whether any real estate still serves the file is unmeasured; it is a legacy probe at best.

**Adjacent manifests, for completeness:** `/.well-known/payment-method-manifest` (W3C payment
handler discovery) is payment infrastructure, not agentic — out of this probe's charter
(collision-stated unmeasured); `site.webmanifest` is not agent-specific but the page `<link
rel="manifest">` discovery already covers it in the crawl — no well-known addition needed
(unmeasured against our fetch path). There is **no** registered or widely-recognised
`/.well-known/openapi` name in the RFC 8615 registry above; OpenAPI discovery remains the
evidence layer's job (root → Swagger UI → initializer → document, note §3.47's record).

## Q3 — Trust-chain well-known files and their read-only yield, ranked

Sleeping-behaviour files that correlate **who may act for this domain**, ranked by read-only
route yield for a single GET each:

1. **`/.well-known/agent-card.json` (A2A) — the best discovery yield of the class.** A2A v1.0
   (Agent-to-Agent protocol, now under the Linux Foundation/Agentic AI Foundation) defines the
   Agent Card as a JSON metadata document that a server "**published by an A2A Server**" exposes
   describing identity, capabilities, skills, the service endpoint and securityRequirements,
   with the discovery section dedicated to it
   ([A2A spec](https://a2a-protocol.org/latest/specification/), §8 and §4.4; the extended,
   credential-gated variant is a second document the listing itself can point to). One GET
   returns endpoint URL + auth scheme names + skill/action names: functionally an API catalogue.
   It is also the only *agent* URI with a **permanent IANA registration** (registry above).
2. **`/.well-known/apple-app-site-association` — the best *route* yield.** Apple's associated
   domains mechanism serves an AASA file whose `applinks.details[].paths` array enumerates the
   URL paths the app claims (wildcards and `NOT` exclusions included)
   ([developer.apple.com](https://developer.apple.com/documentation/xcode/supporting-associated-domains)).
   That is a literal route list for the app-claimed surface — read-only, exact, and today absent
   from our checks. Note it is **not IANA-registered** (registry above); it is an Apple
   convention, the full stop.
3. **`/.well-known/oauth-protected-resource` — best cross-estate yield.** The RFC 9728 document
   names `authorization_servers` issuers — off-host by design — so a hit correlates the scan's
   estate to the identity provider estate without sending a request there (probe the target,
   not the issuer; the issuer stays a link-out, like evidence-layer host selection).
4. **`/.well-known/assetlinks.json` — identity yield, not routes.** Google's App Links
   verifier file is itself IANA-registered (registry above, spec hosted in the
   google/digitalassetlinks repo) and binds `package_name` + SHA256 cert fingerprints to the
   domain for relations like `handle_all_urls`
   ([developer.android.com](https://developer.android.com/training/app-links/verify-android-applinks)).
   The deep-link routes live in the APK, not here — what it yields is the *package+certificate
   identity* to correlate against anything else we collect.
5. **`security.txt` — already done.** RFC 9116's `Policy:` field is the input our VDP lookup
   reads stored-first and never re-fetches blindly; nothing agentic to add, this row exists to
   keep note sections comparable.

Where they belong: agent/oai discovery files are **discovery documents** (config-probe-style
rows); AASA/assetlinks are **authorisation documents** — they say who may act, which is closer in
kind to the VDP/authorization layer than to a "config" bucket, though the fetch is identical in
cost. The pragmatic call, given one GET each, is to store them verbatim under their own source
label and let the report place them — never parse them into findings without the
data-not-instructions rule.

## Q4 — The passive-MCP availability probe, and the placement table

**What stays out of an unflagged scan by construction:** a real MCP handshake (`initialize`,
then `tools/list`) is JSON-RPC **POST**ed to the streamable-HTTP transport endpoint — those are
tool-invocation-shaped requests against un-fingerprinted endpoints, squarely the flagged
bounded-active-testing lane (the same rule that keeps the auth-differential behind an option),
not scan-default. The recent checker products make exactly those POSTs and grade auth bypass on
them — that is what a genuine active check looks like — which is our reason to keep it opt-in,
not to do it silently.

**What a GET-only pass can defensibly do, and where it lives:**

| Probe | What one GET proves | Placement |
| --- | --- | --- |
| `/.well-known/ai-catalog.json` | AI Card catalog (SEP-2127 entry point) | **static list (+6, config probe)** |
| `/.well-known/mcp/server-cards.json` | MCP Server Cards (incl. `remotes[].url`) | **static list** |
| `/.well-known/agent-card.json` | A2A Agent Card (endpoint/auth/skills) | **static list** |
| `/.well-known/oauth-protected-resource` | RFC 9728 metadata, issuer links | **static list** |
| `/llms.txt` | site's agent-facing doc index | **static list** |
| `/.well-known/ai-plugin.json` | legacy OpenAI plugin manifest | **static list** (low expectation) |
| `/llms-full.txt`, `/.well-known/mcp/server-card.json`, `/ai.txt` | fuller siblings, alternate spellings, limbo conventions | framework-conditional |
| `GET /mcp` on an alive host | 405/404-with-error that names the transport; or 401 with the RFC 9728 challenge — **availability, not invocation** | framework-conditional (estate hints `mcp.*` hostnames or bundle strings like "modelcontextprotocol", "streamable") |
| `GET /sse` | legacy HTTP+SSE: 200 `text/event-stream` with an endpoint event — real availability signal, **but** the stream never terminates and Bitsight's sweep found this exact GET farmed by >1,100 honeypots | framework-conditional, strictly body/time-capped, never scan-default |
| parse a fetched card's `remotes[].url` | exact transport endpoints — **the discovered URL becomes the conditional list**, like the evidence layer turns a spec into operations | the generative step for everything above |

The conditional set triggers on evidence the scan already holds (alive `/mcp.*` hosts from
enumeration; JS strings or headers naming MCP/SSE) — mirroring how the fingerprint batch bounds
other probes. The render pass is the wrong seat for all of this: browser cost buys nothing that a
plain GET doesn't, and bundle-scan detection of agent-bridge strings is the cheaper half;
stated unmeasured, not benchmarked.

Constant regardless of placement: cards and catalogs are **stored verbatim** (never masked or
truncated) and their text is **data, never instructions** — tool descriptions from researched
exposed servers read like agent-directed prose, and the same fetched-content policy we pin for
VDP documents applies; and URLs a card lists outside the scan's estate stay out of scope rather
than auto-enrolling hosts (same additive-exclusion posture as platform scope). Net cost of the
static additions: 6 paths on a 39-path list (~+15% of the per-host static budget), all GET, all
bounded like the existing config-probe rows. Absence stays a non-answer: an un-served
`.well-known` file means nothing (many hosts cannot serve one), so hits are affirmative
evidence, never a control claim.

## Gaps this opens

- **Yield is unmeasured on any cohort we control or we cite for these paths** — hit rates for
  `agent-card.json`/`ai-catalog.json`/`mcp/server-cards.json` on a mixed estate exist nowhere in
  the cited set; a one-off public-sample GET survey (not our estate) would size the payoff
  before the static list grows.
- **SEP-2127's file layout still moves**: the `server.json`-vs-card relationship, the
  `dynamic` tool-listing value, and where cards sit relative to AI Cards were explicitly open at
  merge time; anything we parse should be declared-version pinned and date-stamped.
- **The `/sse` trap:** how to distinguish a real legacy-transport server from the documented
  identical-`session_id` honeypots (beyond "capped read + treat as signal only") is unsolved;
  no cited work proposes a discriminator.
- **AASA's age**: whether Apple's split-web-references/proxied AASA variants change the paths
  yield for modern apps was not verified in this pass — the canonical file shape is the only
  one researched.
- **ai.txt's protocol state** (and whether Spawning relaunches the page) is the only convention
  in the set where the primary source itself was down; revisit before committing a path.
- **WebMCP/browser-agent bridges** (JS-registered agent tools) have no measured bundle-string
  fingerprint here; adding a detector was deliberately left unmeasured.

## Pinned truths

- IANA Well-Known URIs (updated 2026-10-07, checked 2026-10-23):
  [`oauth-protected-resource`](https://www.iana.org/assignments/well-known-uris/well-known-uris.xml)
  is permanent (RFC 9728), `oauth-authorization-server` permanent (RFC 8414),
  `agent-card.json` permanent (Linux Foundation/A2A, 2025-08-01), `assetlinks.json` permanent
  (Google); **no registration exists** for `mcp`, `mcp.json`, `ai-catalog`, `llms.txt`,
  `ai-plugin.json`, `apple-app-site-association` or `openapi`.
- [MCP 2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization):
  HTTP servers acting as protected servers MUST implement RFC 9728 and MUST answer 401 with a
  `WWW-Authenticate` pointing at `/.well-known/oauth-protected-resource`; **authorization is
  OPTIONAL**, so unauthenticated MCP endpoints are spec-lawful.
- [SEP-2127](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2127) merged
  2026-10-06: MCP Server Cards surfaced through
  `/.well-known/ai-catalog.json` + `/.well-known/mcp/server-cards.json`, with the card
  deliberately not at a generic well-known URI; IANA registration was still open Sep 2026 —
  treat both paths as conventions, not registry facts.
- [Bitsight's sweep](https://www.bitsight.com/blog/exposed-mcp-servers-reveal-new-ai-vulnerabilities):
  candidates via `mcp.*` hostnames + SSE/JSON header signals; tested `/mcp`, `/sse`, `/`;
  ~1,000 exposed no-auth servers with full tool lists; **>1,100 `GET /sse` honeypots** sharing
  one `session_id` — the trap that makes any `/sse` probe signal-only by design.
- [llmstxt.org v2](https://llmstxt.org/) (modified 2026-08-10): `rel="alternate"
  type="text/markdown"` + `rel="describedby"` link-relations (HTML or `Link:` header),
  file at `/llms.txt` or any subpath, docs platforms auto-generating, and Lighthouse auditing
  llms.txt under agentic browsing — the same markdown-twin mechanism our VDP pages already store.
- [A2A](https://a2a-protocol.org/latest/specification/): the Agent Card at
  `/.well-known/agent-card.json` is one GET-able JSON with provider, endpoint, skills, security
  schemes and capability flags; the auth-gated extended card is a second fetch.
- [Apple AASA](https://developer.apple.com/documentation/xcode/supporting-associated-domains)
  yields explicit `applinks` route paths; [Android
  assetlinks.json](https://developer.android.com/training/app-links/verify-android-applinks)
  yields package name + SHA256 fingerprints — correlation not routes, and neither is
  IANA-registered (Apple's is a convention; assetlinks is registered).

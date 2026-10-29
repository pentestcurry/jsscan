# 22 — BAC, lightly: what the public record supports for one-request-per-route access-control probes

*Written 2026-10-23; research-only. No scan was run, no target was dialled, and nothing here
is measured against our estate unless it cites a repo note. Every claim carries its public
source or is marked unmeasured. This note extends note 13 — it does not re-cover the shipped
differential replay, its silent-when-empty hole or the verb-in-the-callee finding
([research/13-authdiff-and-idor.md](../../13-authdiff-and-idor.md); source data: 7,455 verified
routes on the one auth-diff-ON scan, 20 with a method, 60-skeleton replay cap).*

The shipped replay (`internal/crawl/authdiff.go`) is already a bounded checker: verified
routes, GET-first, two identities, one observed-identifier mutation to confirm, explicit
opt-in. The question for this note is which *additional* access-control checks the primary
2025–2026 record supports at the same traffic discipline — GET/OPTIONS only, netguard-pinned,
rate-limited, one request (or two) per route, and any probe that asserts an identity the
operator's account does not hold behind an explicit authorisation flag.

## Q1 — The 2025–2026 primary record on low-traffic BAC detection

Three shapes dominate the public record:

1. **The manual playbook, which is inherently one-request-per-concept.** The Access control
   topic of the [Web Security Academy](https://portswigger.net/web-security/access-control)
   (and its
   [IDOR sub-topic](https://portswigger.net/web-security/access-control/idor)) is the
   canonical technique list, and almost every technique is a single crafted request:
   URL-matching discrepancies (case differences, a trailing slash, a suffix — Spring noted
   `useSuffixPatternMatch` maps `/admin/deleteUser.anything` back to the endpoint),
   header-based URL override, method tolerance at platform rules, Referer-based controls,
   and IDOR via guessing or *finding elsewhere* identifiers — the page's own caveat that a
   GUID cannot be guessed but **is disclosed where users reference each other** ("user
   messages or reviews") is exactly the case the scanner's stored `observed` values cover
   before anything is invented.

2. **The replay pattern the industry settled on — one request per captured request.**
   [Autorize](https://portswigger.net/bappstore/f9bbac8c4acf4aefa4d7dc92a991af2f) monitors
   traffic from a high-privileged user, **automatically replays every request with a
   low-privileged or unauthenticated credential**, and marks each row `Bypassed` / `Enforced`
   / **`uncertain`**, with the enforcement decision configurable on status codes, response
   headers, body content, regex patterns and response length. That is the same shape as our
   replay (status + body length + top-level JSON keys), and the pinned lesson is the third
   verdict tier: a matching response is *uncertain*, not *bypassed*, until something else
   corroborates it — our `potential_bac → confirmed_idor` ladder already encodes this, and
   the unreproducible rows stay triage flags rather than verdicts.

3. **The 2025 academic state of the art is request-driven, not payload-driven.** BACScan
   ([CCS '25](https://yuanxzhang.github.io/paper/bacscan-ccs25.pdf)) intercepts all issued
   **modification** requests during a normalised crawl, replaces parameter values with unique
   tokens, then replays them one by one under a second identity — and devotes its hardest
   subsection to **identifying "status pages"** (responses that merely report a failed/redirected
   action), because mislabelling the status page is what generates false positives and false
   negatives in black-box BAC. For our read-only playback the transferable idea is not the
   mutation machinery: it is treating "both identities got *the same thing*" as a classification
   problem with three answers — object-like match, status-page match, or nothing — rather than
   one boolean. Our comparison keys (top-level JSON keys ± length) are crude versions of that;
   a deliberate status-page detector is the upgrade BACScan points at.

Unmeasured in our set: none of these tools publish request-cost figures for a large estate,
so "how many requests does a competent BAC pass really cost" has no cited answer; our replay's
own coverage numbers in note 13 remain the only measured baseline we hold.

## Q2 — Binding verbs to the verb-less fleet: OPTIONS → Allow, 405 → Allow

The protocol facts ([RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110#section-9.3.7)):

- **OPTIONS** is defined as requesting "information about the communication options available
  for the target resource", grouped with the other standard methods
  ([§9.3.7](https://datatracker.ietf.org/doc/html/rfc9110#section-9.3.7)); an origin server
  answering an unsupported method must produce **405 Method Not Allowed** *with* an `Allow`
  field listing supported methods
  ([§15.5.6](https://datatracker.ietf.org/doc/html/rfc9110#section-15.5.6)), and `Allow` is a
  response-context field generated by the origin server
  ([§10.2.1](https://datatracker.ietf.org/doc/html/rfc9110#section-10.2.1)). Both channels are
  **safe** — they cannot convey an unsupported method, and OPTIONS itself is not an action.

That yields a defensible ladder, in cost order:

1. **Zero requests** — harvest the verb evidence the scan already has: the callee in
   `candidate_type` for routes that have one (note 13's fix), 405 + `Allow` on responses
   already crawled, and the evidence layer's per-operation methods where an OpenAPI spec was
   collected. Store it on the route row.
2. **One request** — OPTIONS for routes still verb-less. Where the framework answers OPTIONS,
   `Allow` binds the method; where it answers 405/404/501, the *response itself* names or
   denies support, which is also a fact worth storing ("method-unknown", not GET-only).
3. **Never, by default** — deliberately sending a *wrong* verb to provoke a 405 (`DELETE`,
   `PATCH` guesses) writes nothing only by the server's grace; that is a probe of un-fingerprinted
   endpoints with non-GET methods and stays off the table at this discipline.

The arithmetic against note 13's measured estate: 60-skeleton replay universe → at most 60
OPTIONS; the unlimited crawl replays every verified route, so a full OPTIONS pass over 7,455
routes adds ~7,455 requests — a stage of its own size, hence: OPTIONS only inside the same
cap the replay uses, unless the operator lifts it.

**No public precedent found (stated unmeasured):** a `Prefer`-header-based verb negotiation
(on the order of "respond as if invoked with X") and the "PATCH-with-OPTIONS" shortcut family.
We found no primary writeup showing any server binds the request *method* from a client
preference header — treat both as non-techniques for our purposes until someone cites one.

## Q3 — The bypass-header class: CVE-2025-29927, path-override headers, path residuals

### CVE-2025-29927 — Next.js middleware bypass

[NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-29927): Next.js since 1.11.4, prior to
12.3.5 / 13.5.9 / 14.2.25 / 15.2.3, lets a client **bypass authorisation checks carried in
middleware** by sending the internal header `x-middleware-subrequest`; the NVD entry itself
recommends blocking requests that carry the header. Zscaler ThreatLabz's analysis shows why
the value differs by version — the runtime splits the header on `:` and compares against the
middleware's registered name, so the effective payload values (`middleware`, longer `:`-chained
forms, path-qualified for newer minors) depend on the branch
([ThreatLabz write-up](https://www.zscaler.com/blogs/security-research/cve-2025-29927-next-js-middleware-authorization-bypass-flaw)).

Design consequence: this is a *fingerprinted* probe, not a census probe. The stage should only
spend one header-variant per route on hosts the live stage already identified as Next.js, and
only on routes it verified 2xx in the same run. A differential that replays identical GETs
with and without the header — against the operator's **own** identity — proves "middleware
does not evaluate this route for this header" for one request. It must not auto-escalate into
identifier mutation; the escalation ladder belongs to the IDOR check, not to a header probe.

### The path-override header family — CVE-2018-14773 and later

[Invicti's advisory](https://www.invicti.com/web-application-vulnerabilities/url-rewrite-vulnerability/)
documents CVE-2018-14773 (Symfony / zend-http / zend-diactoros / zend-feed): those frameworks
**accept `X-Original-URL` / `X-Rewrite-URL` and process the rewritten path**, so controls in
front-end layers (WAFs, reverse proxies, caches) that decide on the incoming URL can be
walked around — exactly the shape the Academy page generalises ("if the website uses rigorous
front-end controls… but the application allows the URL to be overridden via a request
header", [Academy](https://portswigger.net/web-security/access-control)). The old CRLF-era
header remains alive in modern middleware stacks; it also justifies the probe's evaluation:
framework-level path override is a *supported, documented* behaviour, so a scanner sending the
header is asserting an alternate routing the operator did not explicitly bless.

### Path-coverage residuals

The Academy page pins trailing-slash, case and suffix-pattern residuals as first-class access
control defects; the 2024 PortSwigger research paper *Gotta Cache 'em all* demonstrates the
same class at the parsing layer generally — CDN/origin **delimiter and path-confusion
ambiguities** ("ambiguities in the RFC that lead to path confusion") are a live 2024–2026
research theme, with `;`-matrix-parameter handling (Spring truncates, caches mostly don't) as
the documented worked example
([Gotta Cache 'em all](https://portswigger.net/research/gotta-cache-em-all)). That gives a
defensible read-only probe family *inside the existing route space* — GET to the same verified
route behind one benign mutation (trailing slash, segment casing, `.js` suffix, `//` — each a
single request, no body, no invented identifiers) — and it captures *evidence of parser
disagreement*, not proof of bypass, until a differential between identities shows the route
materialising. `/./`, `//` and `;`-specific ACL-bypass-on-proxy *write-ups* were not found in
our cited set (the cache-side papers cover the parsing, not named ACL bypass cases): stated
unmeasured rather than asserted.

### The bounded set, and the flag line

| Probe (one per route, GET unless noted) | Identity used | Default tier |
| --- | --- | --- |
| OPTIONS → `Allow` (verb binding) | operator's | in-replay, no flag |
| Same-verb GET with one benign path mutation (case, trailing slash, suffix, segment) | operator's | in-replay, no flag |
| Stored-response passive aggregation (405 `Allow`, verb evidence, cache headers) | — | always, no requests |
| `x-middleware-subrequest` on Next.js-fingerprinted hosts | operator's | **explicit flag** |
| `X-Original-URL` / `X-Rewrite-URL` path override | operator's, GET-only | **explicit flag** |
| IP-allowlist spoof headers (`X-Forwarded-For` etc.) | spoofed network origin | **explicit flag** |

The line is identity: path-mutation and OPTIONS probes stay within the identity the operator
authorised and re-express a request the scan already made. Every flagged probe asserts an
identity or routing context the operator's account does not hold — a middleware skip, an
origin-rewritten path, a spoofed origin IP. Method discipline still holds (all flagged probes
are GET/OPTIONS, no body), but GET-only is not the authorisation test for an un-provisioned
identity; that is the flag's job, named, documented, default-off, never coupled into
`unlimited`.

## Q4 — Web-cache-deception patterns that stop short of poisoning

The [Academy topic](https://portswigger.net/web-security/web-cache-deception) is explicit
about the attack's *shape*: the attacker "persuades a victim to visit a malicious URL" so the
victim's own response gets stored under a cache key the attacker's later request hits — the
exploit is two identities plus social delivery, which makes deception itself **not our item**;
even its own method-selection note ("focus on endpoints that support `GET`, `HEAD`, or `OPTIONS`
… requests that alter the origin server's state are generally not cached") reinforces the
reason no legitimate write-shape probe belongs here. *Gotta Cache 'em all* frames it as
discovery of parser discrepancies first, exploitation second — the discrepancy discovery is
the scanner-shaped half.

So the defensible decomposition:

- **Read-only, no flag** — classify from what the scan already holds: `X-Cache` /
  `Cache-Control` override behaviour, no-store's presence on authenticated responses, and the
  extension-suffix cache rule's existence. Zero new requests possible; this is an evidence
  summary, not a probe.
- **Marginally probeable, one identity** — for a small, operator-flagged candidate list, send
  the same GET twice with a distinct cache-buster query and observe whether the second response
  switches a cache indicator. The cost is two GETs and the verdict is "the cache keys this
  extended path and would store a dynamic body here" — a premise for deception, not deception;
  the shared-deposit side effect (our own session content landing in a public cache) is why
  this cannot ride the default replay.
- **In the literature but out of scope** — anything that places a *victim's* or an
  unattended-authenticated body into a shared cache. Two identities plus a lure is
  exploitation-shaped, and the house's probing book does not have a lane for it.

## Gaps this opens

- No measured figure for "OPTIONS actually answers `Allow`" on a real modern estate — the
  method-binding ladder's yield is entirely unmeasured here, and `;`/`//`-style proxy-ACL
  bypasses lack a pinned primary write-up in this note's sources (stated unmeasured above);
  a bench target that implements known-good OPTIONS and known-different cache rules would
  close the yield question without touching a configured target.
- Whether the live stage's tech hints detect Next.js middleware deployments precisely enough
  to bound the CVE-2025-29927 probe set (and to pick the version-appropriate header value) is
  unmeasured against our fingerprints.
- The status-page identifier BACScan treats as the hard core of false-positive control is
  absent from the replay's comparator; defining "status-page match" for our stored rows is an
  open design problem, and note 13's `SecondID` coverage note explains how such a class would
  need to surface, silently-none not being an option.
- X-Custom-IP-Authorization / X-Forwarded-For-aware middleware stacks are folklore rather than
  citation in our set; no primary writeup for the -auth variant was found, only general
  X-Forwarded-For spoofing, so that row sits flagged but citation-free by admission.
- The two-request cache-key check needs an operator decision (shared-cache deposit is a real
  side effect) and possibly a minimum-no-store guard — the policy mechanics are unwritten.

## Pinned truths

- OPTIONS/`405`/`Allow` semantics are protocol-level, safe methods; the 405's `Allow` field
  and OPTIONS' verb disclosure are citable from [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110#section-9.3.7),
  not folklore (§9.3.7, §15.5.6, §10.2.1).
- [CVE-2025-29927](https://nvd.nist.gov/vuln/detail/CVE-2025-29927) affects Next.js 1.11.4 →
  <12.3.5 / <13.5.9 / <14.2.25 / <15.2.3 via `x-middleware-subrequest`, with version-variant
  header values ([Zscaler](https://www.zscaler.com/blogs/security-research/cve-2025-29927-next-js-middleware-authorization-bypass-flaw))
  — one static value cannot cover all affected branches; fingerprint first.
- [CVE-2018-14773](https://www.invicti.com/web-application-vulnerabilities/url-rewrite-vulnerability/)
  (Symfony/Zend) and the Academy's generalisation both document `X-Original-URL` /
  `X-Rewrite-URL` as an escape from front-end-layer access control, not origin-level access
  control — a scanner probe that sends them exercises front-end blindness only.
- Web cache deception is, per its own topic page, a **persuade-a-victim** attack; the scanner
  usable portion is discrepancy fingerprinting with our own session
  ([Academy WCD](https://portswigger.net/web-security/web-cache-deception),
  [Gotta Cache 'em all](https://portswigger.net/research/gotta-cache-em-all)).
- BACScan (CCS 25) shows black-box BAC hinges on identifying "status pages" before verdicts;
  Autorize's three-tier verdict table is the industry's answer to the same ambiguity
  ([BACScan](https://yuanxzhang.github.io/paper/bacscan-ccs25.pdf),
  [Autorize](https://portswigger.net/bappstore/f9bbac8c4acf4aefa4d7dc92a991af2f)).
- Our own extension's principle carries over unchanged from note 13: confirm with one identity
  mutation only when an observed value can be varied; otherwise leave the row as a triage flag,
  never as a verdict.

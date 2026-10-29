# 2026-10-23 — round 2: what round 1 did not touch

*Written 2026-10-23. Research-only: no scan was started, no configured target
was dialled, and no code was changed. Seven notes, each written by one research
subagent from primary sources; every external claim carries a link, and
everything measured is labelled with *what* was measured.*

Round 1 (notes 01–19, 2026-10-21) measured the secret corpus, the catalogue
delta against gitleaks/trufflehog, framework exposure paths, DNS takeover, JS
analysis depth, and priced a four-wave build plan in `19-the-build-plan.md`.
**This round deliberately re-researches none of that.**

## Scope carve-outs (not re-covered)

Notes 01–19 territory, plus already-shipped state: 120 detector types / bench
163 rows at 1.0/1.0 / 43 verifiers, one-mode unlimited crawl, config probe 39
static paths, the out-of-process render stage, JA3/JA3S + takeover DB,
ws-discovery store rows, and the `dom_sink`/`postmessage`/`proto` signals
themselves (this round researches *driving* those from the render pass, not
re-adding them).

## The notes

| File | One line |
| --- | --- |
| [21-dom-xss-render.md](21-dom-xss-render.md) | Driving DOM-XSS sink feeds from the shipped render pass without ever executing a payload; DOM Invader is the model, SWIPE (NDSS 2026) sets the interaction ceiling.groundwork: static signals find sinks, never flows |
| [22-bac-light.md](22-bac-light.md) | One-request-per-route access-control probes the primary record supports: OPTIONS verb harvest, URL-mutation discrepancies, flag-gated auth-bypass headers (CVE-2025-29927 family), BACScan's three-way status-page verdict |
| [23-agentic-modern.md](23-agentic-modern.md) | The agentic surface as of IANA 2026-10-07: `agent-card.json` is the only permanent agent URI; MCP Server Cards (SEP-2127, merged 2026-10-06) are real and served; Bitsight measured ~1,000 unauthenticated MCP servers and >1,100 `/sse` honeypots |
| [24-graphql-ws.md](24-graphql-ws.md) | GET-tier GraphQL: graphw00f path set for the config probe, APQ one-request probe, status-code fingerprints; CSWSH as a 2-handshake one-shot on stored ws-discovery rows (`sec-websocket-accept` is provably NOT a fingerprint) |
| [25-tls-ja4.md](25-tls-ja4.md) | **Found a bug:** the stored "JA3" is not JA3 (SHA-256 over our own config, not MD5 over the wire) and 4 of 9 extension labels are wrong per IANA. Replace with wire-derived JA4S/JA4X plus passive cert hygiene; licensing answers included |
| [26-verifiers-2.md](26-verifiers-2.md) | Table-driven verifier catalogue for the remaining detector types: Tier-1 rows measured/linked per provider, `[]Check` + one runner design, context-bound rows named; six rows still need a doc URL |
| [27-passive-dorks.md](27-passive-dorks.md) | Zero-target-traffic source entries; only GitHub REST is ship-now (free PAT, 10 req/min, cited caps); Bing retired 2025-08-11, Google CSE closed to new customers; the GHDB-anchored 20-template set needs operator keys and a `PathHints` seam |

## The shortlist — what round 2 would build next, in order

1. **Fix the TLS fingerprint bug (25).** The code is proven wrong against the
   primary spec: honest-name it, replace with a wire-derived JA4S, and add
   JA4X from `cert.Raw`. Highest correctness-per-line item in the folder.
2. **OPTIONS verb harvest (22).** One request per verified route, no flag —
   it attacks the 99.8%-verb-less route problem with exactly one extra request
   each, inside the existing replay cap.
3. **APQ probe + GraphQL path set (24).** ~8 GETs per host prove engine,
   APQ and CSRF posture; the path list slots straight into the config probe.
4. **The six agentic well-known files (23).** Spec-pinned as of 2026-10;
   the static list can grow the moment a hit-rate survey says so.
5. **The verifier table (26).** One `[]Check` table + runner closes whole
   provider families per batch; the store columns already exist.
6. **DOM-XSS two-canary feed (21).** Best value, biggest open measurement:
   the render action is the chassis, but the churn false-positive rate and
   the canary-consumption hit rate are both unmeasured.
7. **GitHub code-search source entry (27).** The only dork source that is
   buildable now; everything else in note 27 needs an operator key first.

## Transparency note (note 26)

Note 26's provider rows include small **unauthenticated** probe measurements
against provider hosts (2 requests each — no credentials, read-only), taken to
pin baseline response shapes. That went slightly beyond the pure-docs brief
every other note held. Treat those rows as measured-but-baseline-only; the
sender-side verifier implementation must re-measure with the real token shapes
at build time.

## House rule (unchanged from round 1)

A claim carries a link or a measurement; a number carries its source; anything
not measured is stated as unmeasured. Nothing in this folder is an instruction
to run a scan — the user runs scans.

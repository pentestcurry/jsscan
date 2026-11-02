# Open topics — the hourly loop works through these

*Ordered by value. When a topic is done, the finding lands in the matching file
and the topic is struck through here with a one-line note.*

**Everything on the loop's agenda is now done** ✓ — the executable reading of
the whole folder is `19-the-build-plan.md` ✓, and the open items below are the
ones that only the operator (a scan ✓, a second account ✓) or a decision can
close ✓.

## Done

- [x] **Catalogue delta** — ours vs gitleaks vs trufflehog vs GitHub. → `01-catalogue-delta.md`
- [x] **Code survey** — what the crawl, the probe list, the registry and the
      verifiers already cover. → folded into `01-catalogue-delta.md`
- [x] **Modern exposure paths** — Next.js / Vite / Nuxt / Angular / Spring / CI /
      cloud creds, with exact paths and what each leaks. → `02-modern-exposure-paths.md`
      (172 paths, 233 citations; corrects the `/_next/routes-manifest.json`
      assumption — that manifest is server-side, the public route inventory is
      `_buildManifest.js` / `_ssgManifest.js`; and the measured yield of
      `/.git/config`: 400 AWS + 107 Stripe + 123 OpenAI keys across 28,000
      exposed repos in a 3.5M-host scan.)
- [x] **Bundle credential shapes** — which families really appear in browser
      bundles, the exact shapes, the public-by-design traps, the verification
      policy. → `03-bundle-credentials.md` (12 new families; the `AIza` dual
      nature; Supabase `anon` vs `service_role`; webhook liveness requires
      firing, so webhook verifiers stay off by policy.)
- [x] **DNS surface and takeover** — fingerprints, DNS record pivots, passive
      source yield, wildcard detection, permutation. → `04-dns-surface-and-takeover.md`
      (76 fingerprints + 73 nuclei templates; apex-only pivots; the
      88-of-104 false-alive fix; alterx's 10-of-8,312, all env-token hits.)
- [x] **JS analysis depth** — AST binding, source maps, obfuscation, and the
      safety question of executing target JS. → `05-js-analysis-depth.md`
      (16 techniques; the source-map provenance gap; the safety verdict:
      in-process execution is not acceptable — nuclei/goja CVE-2026-76819,
      happy-dom CVE-2025-61927.)
- [x] **The evidence layer's other filters** — read `internal/evidence/wayback.go`
      end to end. → `06-evidence-layer-gaps.md` (seven discard points; the
      archived body is never fetched at all; the limit is spent before the
      filter; `fl` omits timestamp and digest; 52% of the archive discarded;
      16 distinct bundle digests invisible.)
- [x] **The corpus baseline** — the measured numbers every recommendation is
      judged against. → `07-corpus-baseline.md` (21,819 rows = 463 distinct
      values = 497 distinct bundles; 26 typed findings; 1.7 typed values per
      1,000 URLs; zero additional typed findings from a 6× crawl.)
- [x] **The AST we already depend on** — jsluice is a dependency and we call
      it for URLs only. → `08-ast-context.md` (the secret-matcher API, the
      `Node` context API, and the labelling proposal that replaces the byte
      window with a fact.)

## Queued — the loop's own agenda

- [x] **The 5-million-app study, read properly.** *Read* → `15-the-bundle-secret-studies.md`:
      Intruder's method (scrape `src="*.js"`, fetch the bundles, regex them ✓)
      is one we already exceed on discovery ✓ — we read source-map
      `sourcesContent` ✓, response headers ✓ and chunk-referenced bundles ✓,
      all of which their template never sees ✓. But their 42,000 is
      **live-only** ✓, and the one place we could be strictly better is the
      archive ✓ — which we index and never read ✓ (`06-…` ✓). The finding
      that matters: GitGuardian's 2026 report puts **AI-service secrets at
      +81% year over year** ✓ (113,000 DeepSeek keys ✓, OpenRouter top of
      the fastest-growing chart ✓, Groq +211% ✓, Supabase +992% ✓, Brave
      Search +1,255% ✓) — and **we detect only OpenAI, Anthropic, Google,
      Cloudflare and Hugging Face** ✗. Also: 51% of critical incidents trace
      to *generic* credentials ✓ — which is our `credential_context_string`
      class ✓, the detector that is capped at 40 characters ✓ (item 9 ✓).
- [x] **Trufflehog's detector list, provider by provider.** *Measured* →
      `17-ai-provider-detectors.md`: the list was rebuilt from the git tree
      API ✓ (the contents API caps at 1,000 entries ✓, so our first copy
      stopped at "b" ✗ — the count of 890 detector directories was right ✓,
      the list was not ✓). The AI family is now priced detector by detector ✓:
      eight new types ✓ with their exact shapes ✓ and read-only verifiers ✓
      (read out of the detectors' own source ✓, not from a summary ✓), plus
      three existing rules that are wrong ✓ — `openai_api_key` misses
      `sk-admin-`/`sk-svcacct-` ✓, `anthropic_api_key` matches any
      `sk-ant-`+20 ✓, `huggingface_token` misses `api_org_` ✓.
      *What remains: the same treatment for the non-AI families ✓ — done in
      `18-…` ✓: the prefix-shaped ones are ready to ship ✓ (Contentful ✓,
      Supabase ✓, Notion ✓, Airtable ✓, Monday ✓, Mailgun ✓, Doppler ✓) and
      the keyword-anchored ones wait for the AST labels ✓.*
- [x] **The route and parameter extraction.** *Measured* → `11-parameter-and-route-inventory.md`:
      97.3% of the big crawl's parameter rows carry no method and 0.8% no
      endpoint; the top parameter names in the estate are minified variable
      letters (`r`, `e`, `t`, `n`); cleric.ai's top ones are the fetch-options
      keys (`headers`, `method`, `credentials`, `body`, `keepalive`); the
      route table counts the same endpoint ten times over (2,888 rows = 291
      distinct URLs). The cause is minification, and the fix is the AST call
      site. *The literature side — the client families we miss (`ky`, `got`,
      `urql`, `apollo`, Angular, Nuxt, tRPC), the `EXPR` question, and the
      workers — is in `10-route-and-param-extraction.md`.*
- [ ] **The parameter extraction.** We collect parameters but never test them.
      What would a *safe* parameter analysis look like — method, type, whether
      the value is a UUID, an ID, an enum? A typed parameter inventory is
      useful even without testing, and it is what the IDOR sweep would need.
- [x] **Auth.** *Measured* → `13-authdiff-and-idor.md`: the differential replay
      is fully implemented ✓, it was switched on for one scan ✓, and it
      produced **zero** rows ✓ — because that scan's crawl was cut short
      before the stage ✓ and because the runner only speaks when there is a
      row ✓ (`runner.go:649` ✓). The coverage number is computed ✓ and
      discarded ✓. **And the broken-access-control half needs no second
      account** ✓ — the pass compares the operator against an *anonymous*
      client ✓ when there is no secondary ✓, which the dashboard's own
      tooltip says ✓. The two-real-roles half is the one that needs the
      second account ✓.
- [x] **The `nuclei` pass.** *Measured* → `12-findings-inventory.md`: 71
      findings estate-wide, every one of them "there is a WAF", "this is AWS",
      "this is Azure" or a TLS version — **not one actionable** ✓, and the
      exposure family is not in the six-group set ✓. The cost is 64–72 s per
      target, eight targets ✓. The finding is not "drop nuclei" ✓ — it is that
      the budget is a scan-option whose default should be argued with a
      number ✓, and that the internal 40-path config probe ✓ is doing the
      exposure work ✓.
- [x] **The findings table's shape.** *Measured* → `12-findings-inventory.md`:
      163,455 findings estate-wide ✓, of which 122,795 are the header class ✓
      — four distinct evidence strings across 3,459 hosts ✓, i.e. 10,743
      facts ✓, 91% repetition ✓. The same row-count illusion as the secrets
      table ✓, and the same fix ✓: count the fact ✓.
- [x] **The parameter extraction.** *Measured* → `16-…`: the inventory's
      shape ✓ (97.3% of the rows are unbound ✓), the value-shape taxonomy ✓
      (five kinds ✓; 0.5% of 178,387 sampled values are mis-bucketed ✓ —
      hex ids as tokens ✗ and epoch timestamps as slugs ✗), and the replay's
      silent skip ✓ (a row with no endpoint is not replayable ✓ — 97.3% of
      them ✗ — and the operator gets `sent:0` with no reason ✓). *What
      remains: the field set the store should carry ✓ — `bound` ✓,
      `value_kind` ✓, `occurrences` ✓, and the endpoint in the primary key ✓
      (a migration ✓).*
- [x] **Performance.** *Measured* → `14-payload-and-read-cost.md`: the scan
      payload is **18.4 MB** ✓ and 83% of it is two arrays the §3.24 paging
      rule never reached ✓ — 21,819 secret rows (13.3 MB ✓) and 8,616 param
      rows (2.1 MB ✓). The findings endpoint returns 2.47 MB ✓ and one host's
      URLs 4.7 MB ✓. The *minutes-slow* cold reads did not reproduce on a
      warm cache ✓ (worst warm path: 0.63 s ✓) — the problem is the size ✓,
      not the time ✓. One row per distinct value turns the payload into
      **~0.5 MB** ✓ — a 36× reduction ✓ from a change already in the backlog
      ✓.
- [ ] **The 5-million-app study, read properly.** The Intruder study is the
      best available measurement of what is in bundles. Read the original, not
      the summaries: what was their detection method, what did they miss, and
      what does their methodology say about our own blind spot?
- [ ] **The `credential_context_string` detector itself.** It produced 15 of
      26 typed findings and is not a first-class concept in the registry. What
      is its rule, what does it catch that the named detectors do not, and
      what is its false-positive rate on the bench?

## Still open — what only the operator or a decision can close

- [ ] **Run the broken-access-control half** ✓ — it needs one account ✓, the
      estate has one ✓, and the crawl must reach the stage ✓. *An operator
      action ✓ — the user runs scans ✓.* ✓ (`13-…` ✓)
- [ ] **The two-real-roles IDOR half** ✓ — it needs a second low-privilege
      identity ✓, which the estate does not have ✓. Paste one into the crawl
      panel's *Secondary / Low-Priv Auth* ✓ ✓.
- [ ] **A second estate to measure the detectors against** ✓ — the new
      families' measured yield on *this* estate is **zero** ✓ (`18-…` ✓), so
      the programme's value is proven by a scan of a *different* target ✓, not
      a re-scan of this one ✓ ✓.
- [ ] **A decision on the render stage** ✓ — the shape is settled ✓
      (out-of-process ✓, egress-restricted ✓, operator-launched browser ✓,
      opt-in ✓) but the month it costs is the operator's to spend ✓ ✓.
- [ ] **The Azure DevOps PAT** ✓ — still deferred ✓ (no pinnable format ✓);
      the Zapier catch-hook moved out of that category ✓ (98 real hits ✓) ✓.

## Open questions the research could not settle

- Whether the archived-bundle corpus is worth its budget ✓ — the yield is
  *unmeasured on a target with real rotation history* ✓; the measurement is
  one CDX query per host ✓ (`06-…` ✓) and it has not been made ✓.
- Whether the *keyword-anchored* families are worth shipping even with the
  AST labels ✓ — the labels make them precise ✓, but the label pass itself is
  unbuilt ✓ ✓.
- What the estate's 1,492 unnamed values *actually are* ✓ — 463 distinct
  strings ✓ (`07-…` ✓), never read ✓. The AST pass would name them ✓; until
  then they are a number, not a finding ✓ ✓.
- ~~Whether base64-shaped stored values hide credentials (the obfuscation
  hypothesis)~~ — **settled 2026-10-24, rejected**: `harness/tools/obfuscation-yield.py`
  decoded all 27,083 distinct values on a store copy (1 and 2 levels) — 285
  printable decodes, zero credential-shaped, nested level empty; the only
  credential-looking decodes were SAML XML and WordPress config. Re-test on the
  next estate with the same one-liner; do not ship a nested-base64 tier on
  assumption (changelog §3.108).

## Not to be researched — decisions already taken

- Edge as a runtime dependency (the render stage) — decided, but the safety
  research changed its *shape*: out-of-process, egress-restricted, attaching to
  an operator-launched browser, opt-in.
- The render stage's proxy — decided: a local proxy with `netguard.DialContext`,
  so scope and rate limits still apply.
- Detector ordering: long tail first, then the originals, then the entropy
  family **last** — decided and pinned.
- Values are never masked, truncated or redacted — standing rule.

## Round 2 — 2026-10-23 (`2026-10-23/`)

- [x] **DOM-XSS via the render pass** — *written* → `2026-10-23/21-dom-xss-render.md`
  (canary-feed design over the shipped out-of-process renderer; DOM Invader model,
  SWIPE NDSS-2026 interaction ceiling; both load-bearing numbers unmeasured).
- [x] **Low-traffic access-control checks** — *written* → `2026-10-23/22-bac-light.md`
  (OPTIONS verb harvest, URL-mutation discrepancies, flag-gated auth-bypass
  headers, BACScan's three-way verdict; excludes cache deception as intrusion-shaped).
- [x] **Agentic/MCP discovery surface** — *written* → `2026-10-23/23-agentic-modern.md`
  (IANA-pinned as of 2026-10-07; SEP-2127 server cards served in the wild;
  Bitsight: ~1,000 unauth MCP servers, >1,100 `/sse` honeypots; six static paths proposed).
- [x] **GraphQL GET-tier + CSWSH one-shot** — *written* → `2026-10-23/24-graphql-ws.md`
  (path set for the config probe, APQ probe, status-code fingerprints; two-handshake
  Origin test on ws-discovery rows; `sec-websocket-accept` is not a fingerprint;
  a store change is the prerequisite on the WS half).
- [x] **TLS inventory upgrade** — *written* → `2026-10-23/25-tls-ja4.md`
  (**bug found:** the stored JA3 is not JA3 and 4 of 9 extension labels are wrong;
  wire-derived JA4S/JA4X design, licensing answers, BR-lifetime hygiene verdicts).
- [x] **Verifier table for the 77 unverified types** — *written* → `2026-10-23/26-verifiers-2.md`
  (Tier-1 rows doc-linked, five baseline responses probed unauthenticated —
  transparency note in the folder README; six rows need a doc URL;
  `[]Check` table + one runner, no schema change).
- [x] **Passive dork/code-search sources** — *written* → `2026-10-23/27-passive-dorks.md`
  (GitHub REST `/search/code` is the only ship-now entry; Bing retired
  2025-08-11, Google CSE closed to new customers; 20 GHDB-anchored templates; a
  `PathHints` seam named for the config-probe extension).

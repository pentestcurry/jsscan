# 21 — Driving DOM-XSS sink feeds from the render pass, without ever executing a payload

*Written 2026-10-23 by a research subagent. No scan was started, no target was
probed, and nothing outside this file was edited. Sibling to `05-js-analysis-depth.md`
(which fixed the rule that the scanner must not execute target JS in-process) and to
the shipped render behaviours (changelog §3.47, §3.63): every "our code" claim below
cites `file:line`, every external claim carries a link, and every number about how
well *we* would do is stated as unmeasured, because it is.*

---

## 0. Where we actually are

Three pieces already exist, and this note only builds on them:

| Piece | Where | What it does today |
| --- | --- | --- |
| Out-of-process render | `internal/render/render.go:62-140` | One Chromium child per URL: `--headless=new --dump-dom --virtual-time-budget=5000`, netguard `--host-resolver-rules=MAP <host> <ip>` pin (the caller resolves; `render.go:59-61`), a fresh temp user-data-dir, an 8 MiB output cap (`render.go:24`), a 20 s budget (`render.go:28`), and a process-group kill (`render.go:98`). It returns the serialized final DOM as a string. It analyses nothing. |
| Operator render action | `cmd/serve/handlers_render.go:90-161` | `POST /api/scans/{id}/render` over **at most 10 in-scope alive hosts** (`maxRenderHosts = 10`, `handlers_render.go:20`). The URL rendered is always the apex `https://<host>/` (`handlers_render.go:120`). Every link extracted by `crawl.LinksFromHTML` lands in `scan_urls` with `Source: 'render'`; a host that produced no DOM is named in a warning so "nothing found" never reads like "nothing loaded". |
| Static JS-sink signals | `internal/signals/signals.go:353-467` | Three regex families over fetched JS bodies: `domSinkRe` (innerHTML, outerHTML, `document.write`, `dangerouslySetInnerHTML`, `insertAdjacentHTML`, `eval(`, `new Function`) at 30 hits capped per body; `postMessageRe` (a `message` listener whose next 400 bytes contain no `origin`) at 8 hit cap; `mergeCallRe` (a `merge/extend/defaults/assign` call with `__proto__` or `constructor` in the next 240 bytes) at 8 hit cap. Bundler runtime/HMR context within 500 bytes demotes one tier (`runtimeContextAt`, `signals.go:367-377`). The code is honest about its own limit: **"whether it is reachable is not established here"** (`signals.go:420`). |

The gap this note researches is exactly that last sentence: static hits exist, flows
do not. And the render pass already pays the cost of running the target's own JS in a
browser child — but then throws the DOM away after link extraction. Everything below
asks what can be recovered from that DOM if we feed the page a *canary* instead of a
payload.

---

## 1. What the 2025–2026 tool landscape actually does

Ten entries, ordered by how directly their mechanism maps onto `internal/render`.

| What exists | Mechanism | What it passes back to the analyst | Status, verified 2026-10-23 |
| --- | --- | --- | --- |
| **DOM Invader** (PortSwigger, Burp's built-in browser extension) | Injects a canary string into *every* DOM source and instruments the browser so the augmented DOM view shows exactly which sinks the canary reaches, in which context, and how it was sanitized. Canary behaviour is configurable (Burp 2024.12 added dedicated Canary settings). Closed source, ships inside Burp 2021.7+. The doc's own key-features line — "Test for DOM XSS like reflected XSS... instantly identify controllable sinks" — is the model our render pass would imitate. | Canary → sink-context mapping, per page. | [docs](https://portswigger.net/burp/documentation/desktop/tools/dom-invader) |
| **DOM Invader web-message analysis** | Logs every `postMessage()` the page sends; then **generates and sends its own messages** to each detected listener, injecting the canary via the `data` property, and **replaces the origin with a fake origin that starts and ends with the expected domain** — which is how it exposes listeners whose "origin check" is a flawed regex. | Message → consumed-or-not, plus the stack trace where `postMessage()` occurs. Design note: the origin-replacement trick demonstrates our §4 limit directly — a same-window origin check cannot be falsified from the page itself; you need a sender whose origin is *not* the page's. | [docs](https://portswigger.net/burp/documentation/desktop/tools/dom-invader/web-messages) |
| **domdig** (+ its engine **htcrawl**, same author) | Runs a recursive DOM crawl inside headless Chromium: tracks DOM modifications, captures XHR/fetch/websocket traffic, fires HTML events to reach event-handler code, fuzzes URL query *and hash*, and **detects execution by evaluating real payloads** — the payload templates call `window.___xssSink({0})`, a sentinel the tool installed. Four checks: DOM XSS (domscan + fuzz modes), stored DOM XSS, template injection, postMessage. Results carry a `confirmed` field ("confirmed when the URL contains the attack payload"). | Element CSS selector, payload, description, confirmed flag. | [domdig README](https://github.com/fcavallarin/domdig) · [htcrawl](https://github.com/fcavallarin/htcrawl) |
| **SWIPE** (NDSS 2026 — the strongest current academic line) | Two engines: a **user-action fuzzer** that generates interactions to trigger event handlers, and **dynamic symbolic execution** to synthesize URL parameters/fragments that instantiate previously-not-exercised code paths. Runs on **44,480 URLs from the Tranco top 30,000**: "SWIPE's fuzzer finds 15% more vulnerabilities" than the passive-navigation baseline (a replication of DOMsday), and the DSE engine "synthesize[d] previously unseen URL parameters and fragments that trigger 20 new vulnerabilities". The authors' diagnosis matters as much as the numbers: *a lack of parameters and fragments in URLs significantly hinders DOM-XSS detection*. | Taint-aware confirmed flows: source, sink. Top-line finding: interaction (clicking) is not optional — passive load misses handler-gated flows. | [paper page](https://www.ndss-symposium.org/ndss-paper/dom-xss-detection-via-webpage-interaction-fuzzing-and-url-component-synthesis/) · [slides PDF](https://www.ndss-symposium.org/wp-content/uploads/s1467-sabino-slides.pdf) |
| **Client-side prototype-pollution scanners** — `ppfuzz` (Rust, Chromium; last release Aug 2025) and `ppmap` (Go) | Both drive a real browser with benign hash/search pollution shapes (`?__proto__[x]=…`) and then check whether pollution took. **ppmap fingerprints known gadgets** by injecting via `location.hash`/`location.search` and checking for specific gadget variables in the *global context* — which requires script-side observation, not DOM diffing. Neither tool analyzes the code statically; both are feed-and-observe with a checker. | Pollutable or not; ppmap additionally names the known gadgets and prints an XSS payload (it does *not* fire one). | [ppfuzz](https://github.com/dwisiswant0/ppfuzz) · [ppmap](https://github.com/kleiton0x00/ppmap) |
| **Semgrep ecosystem** (the "rule" half of DOM-XSS statics) | `mode: taint` rules with JavaScript sources (`location`, `document.URL`) and sinks (`document.write`, `$JQ.html()`, `$ELEMENT.innerHTML =`, `location.href`). The community ruleset recently consolidated `insecure-innerhtml`/`insecure-document-method` into one rule with string-literal exclusions (issue #4038). These rules are per-source-file; a minified webpack bundle spanning dozens of concatenated modules is outside what any per-file taint rule resolves. | Source→sink edges per file. This is exactly the layer console `AnalyzeJS` sits half of: it has the sinks but no sources. | [repo](https://github.com/semgrep/semgrep-rules) · [consolidation issue](https://github.com/semgrep/semgrep-rules/issues/4038) · [Semgrep XSS docs](https://docs.semgrep.dev/learn/vulnerabilities/cross-site-scripting) |
| **Ostorlab DOM-XSS fuzzing PoC** (vendor engineering blog; the most readable map of the CDP plumbing) | Chrome DevTools Protocol orchestration: `Page.addScriptToEvaluateOnNewDocument` to instantiate **before the page's own code runs** (the moment monkey-patching is only safe), coverage collection via `Profiler.startPreciseCoverage`, sink instrumentation by wrapping, payload injection, then coverage-guided payload generation. Its taxonomy of the four implementation routes — on-the-fly source rewrite, engine instrumentation, debugger API, coverage+Proxy — is the checklist any in-render instrumentation design must position itself against. | Executed-path coverage + sink-arg traces. Note it *executes payloads*; it is cited here for the plumbing facts only. | [blog](https://blog.ostorlab.co/dom-xss-pt1.html) |
| **Chrome DevTools Protocol** (the primitive both DOM Invader-class tools and the Ostorlab PoC ride on) | `Page.addScriptToEvaluateOnNewDocument` is the documented hook for pre-load injection; the protocol surface (Runtime.evaluate, Profiler, Console) is what turns "--dump-dom" Chrome into an *observed* Chrome. Primary documentation, not an opinion. | Everything Tier-B below depends on. | [CDP Page domain](https://chromedevtools.github.io/devtools-protocol/tot/Page/#method-addScriptToEvaluateOnNewDocument) |
| **PortSwigger's manual method** (the reference for what "driving" means without tooling) | "Place a random alphanumeric string into the source (such as `location.search`), then use developer tools to inspect the HTML and find where your string appears" — then reason about the *context* of each occurrence, and refine. This is feed-and-observe in its pure form: inert canary, human reads landed-position. | Occurrence contexts. Our tier-A proposal below is literally a mechanization of this method, at strength = one shot per URL, no refinement loop. | [WSA page](https://portswigger.net/web-security/cross-site-scripting/dom-based) |
| **What I could not find** | I searched specifically for "JSGrep" as a DOM-XSS tool (given the brief) and for the "lemon"/"mark-down" DOM tooling by name: **no OSS DOM-XSS tool under those names was located in this search window** — the closest matching ecosystems are the semgrep rules above and jsluice's call-site linter (`05` §2). "Hashcat" from the brief is a password cracker, not a DOM-XSS tool, and was treated as out of the domain. If the owner meant a specific project, that pointer is not recoverable from this round's search; stated as not-found rather than "does not exist". Unverified either way. | — | — |

Three structural lessons emerge from the landscape:

1. **Every credible dynamic tool feeds a canary and diffs the DOM or wires an observer;
   they differ only in how far the observation reaches.** DOM Invader stops at
   "controllable sink identified"; domdig and Ostorlab go the next step and *execute*
   to prove it. Our standing rule — no payloads, no execution beyond what the page
   itself does — places the renderer on the DOM Invader side of that line by design,
   not by limitation [measured claim about us: unmeasured].
2. **The variable that separates tools is source coverage, not sink coverage.** SWIPE's
   headline result (fuzzing finds +15% over passive navigation, DSE synthesizes
   parameters no one guessed, slide deck numbers serve both) is entirely about getting
   *sources* to carry values. Sinks are static-list knowledge; sources are runtime
   behaviour. `signals.AnalyzeJS` currently has zero source modelling — it matches
   `domSinkRe` with no notion of what feeds the sink.
3. **Nothing in the landscape works from bodies alone.** DOM Invader and the PP
   scanners operate inside a built-in browser; domdig and SWIPE drive Chromium; the
   only tool family that operates on file text is semgrep — and its own ruleset does
   not survive module concatenation. The render pass is the only browser-adjacent
   thing our scanner owns, which is why this round fixes to its constraints.

---

## 2. Which DOM sinks and sources are worth driving — and what each one can prove

The render pass feeds one URL, gets one serialized DOM. That output shape decides
everything: a sink either changes the final DOM in a way an alphanumeric canary makes
visible, or it does not. The matrix says which combos are workable.

### 2.1 Sources reachable read-only from the client

| Source | Fed how | Purely client-side? (no new server request) | Notes |
| --- | --- | --- | --- |
| `location.hash` | The fragment itself; `Render()` is called again on the same URL with `#jsscan=…` appended. | **Yes** — the fragment is never sent to the server; the whole reason DOM XSS is its own class. The browser still refetches the page's own subresources on the second render, which is traffic the render pass already accepted for the baseline render. | The cleanest tier-A feed. Also: this is the source SWIPE instances with DSE — meaning the *shape* of the fragment matters (`#a/b/c` vs `#json`), a single canary only explores the code path the fragment's own parsing triggers. |
| `location.search` / params | Another render with `?jsscan=…`. | **No** — this URL is sent to the server; it is a second (real) request to the target, logged by the server and eligible for caching/CDN variance. The render action tolerates this traffic class (the baseline render already brought subresources), but it is a different *evidence* class from fragment feeding and should be a separate decision, not a default. | Worth having for the SWIPE reason: many apps consume query only. Keep it operator-toggled. |
| `localStorage` / `sessionStorage` | Feeding requires writing a value — that means script execution (`Runtime.evaluate` of a setter) in the target origin. | n/a | **Not feedable within the canary rule.** A canary string is inert, but the *act* of writing origin storables is state mutation that survives page renders, and any subsequent logic reading it belongs to the target, not ours. Read-only consumption is available in tier B (evaluate a getter), but that observes the page's own stored values, not a flow — out of scope for feeds. |
| `postMessage` | A pre-load init script (CDP `addScriptToEvaluateOnNewDocument`, the Ostorlab-verified hook) posts a benign object whose single key holds the canary. | The post itself is client-only; the page's handler does whatever it does. | Tier B — impossible from `--dump-dom` Chrome (no protocol channel). |
| `window.name`, `document.referrer`, opener flows | Init-script writes / a second navigation. | n/a | Out of scope for this round — these need either state that persists across navigations (name) or a second window (opener), and both balloon the threat model for marginal yield; listed so the decision is explicit. |
| Prototype-pollution sources (`?__proto__[x]=`, `#__proto__[x]=`) | Same mechanics as hash/query feeds, with the ppmap-style key. | Hash variant yes; query variant as above. | The *check* (`Object.prototype.jsscanflow === assertEquals`-style getter) needs Runtime.evaluate — tier B — but the *feed* itself is tier-A-able as a hash and its consumption may be visible in the rendered DOM when a gadget renders content. ppmap's heuristic (`location.hash`-driven scan) is the precedent [tool link above]. |

### 2.2 Sinks, and what each can show

| Sink family (the `signals` static list, plus the missing ones) | Observable from one extra `--dump-dom` render? | What the canary proves, exactly |
| --- | --- | --- |
| `innerHTML` / `outerHTML` / `insertAdjacentHTML` / `document.write` / `dangerouslySetInnerHTML` | **Yes** — the escaped/unescaped result is serialized into the final DOM. PortSwigger's manual method is built on this observability. | "Fragment-derived data was placed inside an *HTML-ish* context" — not "executes". An alnum canary inserted into innerHTML becomes a text node; execution of markup semantics is the unattempted step. |
| jQuery `.html()` / `.append()` / `.prepend()` / `.after()` / `.before()` / `$("<sentinel>")` and `$()` used with markup strings | Yes, same serialization path. | Same as above. **These sinks are missing from `domSinkRe` today** — a $()-selector sink and the traversal-family are the two highest-yield additions the static list could receive, independent of driving. |
| `setAttribute(k, v)` with user data; `element.src/href/action` assignment | Partially. An alnum canary assigned to `href`/`src` typically becomes a fragment or relative request the browser itself resolves (a same-host request the render pass already budgets for) — or, for hash values, nothing at all. The attribute value **is** serialized, so the landed-position is visible. | Same landed-context evidence. **Also missing from `domSinkRe`**: attribute sinks are a catalog gap in the static list. |
| `location = / location.href = / location.replace()` (navigation sinks) | Weakly: the reaction is usually a navigation, so the *final* DOM is the destination's — and if the canary became a path on the same host, that is a 404-ish page. Detection = "final DOM does not contain the canary AND differs sharply from the baseline" — i.e. an absence signal, which is exactly the shape §3.51 banned ("a tab that claims *no findings* for an unfinished pass is a false negative"), unless recorded honestly as `navigated` rather than `hit`. | Navigation reaction only; exploitability remains unlearned. Record as `no_flow_or_navigated`, never as a hit. |
| `eval()`, `new Function()`, `setTimeout/setInterval("string")`, script/src-controlled, `iframe.contentWindow` writes | **No.** Proving these requires executing attacker-shaped content — precisely the payload step this design forbids (05 §8's two CVEs: nuclei/goja `CVE-2026-76819`, happy-dom `CVE-2025-61927`, both linked there). | Only the static signal remains for these codes — with one exception below. |
| inline `on*` handlers assembled from data (e.g. `el.onerror = "…" + v + "…"`) | The string lands in the serialized DOM as attribute text when innerHTML is the route — so it is *visible*, but reading "our alnum canary appears in a textual attribute" as an exec signal is the context-judgement step, not a proof. | Same context-limit as markup: context visible, execution unattempted. |
| `postMessage` listeners (static finding `postmessage`) | **Not from dump-dom.** Needs the tier-B init-script feed. | "Listener consumed a message containing the canary" — and nothing about origin handling: the init script posts from the page's own window, so `event.origin` equals the page's origin, which any check accepts. Deserving the §1 lesson from DOM Invader, the origin-flaw test needs a sender with a *hostile* origin — out of our reach without a second window. |
| prototype-pollution merge helpers (static finding `proto`) | Hash feed is tier-A; the pollution *check* is tier-B (`Object.prototype.<canarykey>` getter). | "The page so constructed itself denominated the canary key" is only visible in the DOM if a gadget then renders through it. Treat as: feed recorded, check deferred. |

### 2.3 The one honest summary of this table

**A fragment canary can prove "data from a client-reachable source changed the
rendered DOM of a sink-named context" and nothing beyond that.** Every escape from
that boundary (execution, cross-origin postMessage, stored-state flows) requires
either executing payloads or additional windows/channels — both of which this
scanner has deliberately rejected or is not built to do. That is the ceiling of the
design, stated up front, before any code is proposed.

---

## 3. The safe design: feed-and-observe

### 3.1 Shape of the thing

It is an **extension of the operator render action**, not a new endpoint. Whoever
invokes `POST /api/scans/{id}/render` today gets link discovery; the driven pass adds
a fragment feed per host and reports consumption. The existing caps survive intact:
≤10 hosts (`handlers_render.go:20`), one browser child per render with the same pin
and kill (`render.go:90-98`), one 20 s budget each, one 8 MiB cap each, no new
network behavior beyond what either render of the same host already incurs. Nothing
here changes scan stages, options, or the `run()` pipeline — this stays the "browser
fetches at a rate the crawl's limiter never sees, so it never rides a scan" product
line (§3.63).

Per host, three renders and one decision:

1. **Baseline** — the existing `https://<host>/` render (already produced today for
   link extraction; reuse it, don't re-render it).
2. **Feed A** — same URL with `#jsscan=<canaryA>` appended.
3. **Feed B** — same URL with `#jsscan=<canaryB>`, where `<canaryB>` is a *distinct*
   alnum token. The reproduction requirement borrows the scan-dedup philosophy:
   a page whose DOM churns on every load (time widget, rotating content, session data,
   A/B) must not manufacture a hit. **A flow row is stored only when the canary is
   observable under both feeds**, in the same structural place; a single-render hit
   with no reproduction is not a row — it is a note ("not reproduced") in the
   warnings string, mirroring the rule that an unrepeated state is a triage flag and
   not a claim.

The canary tokens are pure `[A-Za-z0-9]` with a fixed prefix (`jsscan<4-hex>`). The
prefix makes accidental static collision on the target's own output unlikely but not
impossible — the baseline render is the collision check: a canary occurring in the
*baseline* DOM voids the fit and warns (the page contains the token or a token-shaped
value independent of feed). Unmeasured.

### 3.2 The observation step

For each feed render, the pass searches the final DOM for the canary and, on a hit,
stores three things: **the occurrence**, **its structural context**, and **its
relation to the page's static signal rows**. Concretely:

- **occurrence** — capped at 200 bytes around the canary, the same reduction
  `signals.lineAt` applies to sink hits (`signals.go:384-397`) so a 1 MB DOM cannot
  emit a 1 MB evidence cell.
- **structural context** — a small classifier over the canary's containing node and
  ancestor chain: `<text node of div#x>`, `<attribute src of img>`, `<inline
  script body>`, `<template content>`, `<textarea>`, `<a href>`. A canary inside
  `<template>` or an inert weak branch is *not* rendered-runtime HTML in the usual
  sense — the MDPI literature call-outs make the same point (execution looks on sink
  semantics and attached-ness, not just the string appearing) — but that reference
  is secondary; the primary design decision is ours: an occurrence inside an inert
  context is stored at severity `info` and described, never classified as markup
  execution. Unmeasured until a classifier exists and has been run against real
  DOMs.
- **relation to static signals** — one host-level correlation, not a URL-level one:
  the flow row is cross-referenced against the `signals.AnalyzeJS` rows *from this
  host*, and
  the flow's `detail` names those sink kinds (`dom_sink`, `postmessage`, `proto`) as
  *correlated*, never as provenance. The static row's URL is a bundle's; the flow
  row's URL is the page's; the two speak different languages. This is the decoy
  trap worth a paragraph in any design doc, in both directions: a flow row
  *without* a correlated static row is also plausible
  (the sink lives in code the crawl never fetched but the browser did — which is the
  exact case §3.47 names the render pass for), and a correlated pair is *still not*
  a source→sink proof because the sink's write could have come from another value.

### 3.3 What the feed is and is not, in one list

- It **is** another render of the same host, same pin, same browser child pattern,
  with a changed client-only fragment.
- It **is** (at the page's discretion, not ours) a hashchange or re-render-cycle in
  the target's own code — the *reactive* behaviour is the experiment; the passive
  render is the control.
- It **is not** a new request class at the server: the fragment never travels; only
  the same resources the prior renders already fetched are re-fetched. Verified
  against PortSwigger's DOM-XSS page's own statement that fragment-fed payloads make
  no server-side footprint, and against the render pass's existing budget model.
- It **is not** a payload: the feed value is inert alnum text that cannot enter any
  parser as markup or code, and no protocol is opened to the browser beyond the
  existing flag surface. (Tier B opens one — see 3.5.)
- It **is not** sufficient evidence of exploitability, ever. The row's `detail`
  carries that boundary in fixed text.

### 3.4 What the store row looks like

`scan_findings` is the right table: it already carries the kind/severity/host/url/
param/evidence/detail tuple used by every signals row, its PK
`(scan_id, kind, host, url, param, evidence)` (`store_migrate.go:126-137`) collapses
repeat feeds into one row rather than multiples, and the §3.56 fingerprint layer
already counts it, so adding rows invalidates cached payload readers honestly
(`store_scans.go:234`).

One new kind, two new severity rules, no new schema:

```json
{
  "kind": "dom_flow",
  "severity": "low",
  "score": 0,
  "host": "panel.target.com",
  "url": "https://panel.target.com/#jsscan=jsscana1f4",
  "param": "location.hash",
  "evidence": "<div id=\"greeting\">Hello jsscana1f4</div>",
  "detail": "Fragment canary observed under 2/2 feeds in an HTML-writing context (div#greeting); severity stays low because a text-node landing is not execution; correlated static rows (same host): dom_sink @ /assets/main.bundle.js. Exploitability not established."
}
```

Rules the row writer abides by:

- **severity: only `low` or `info`.** `info` = canary landed in an inert/display
  context (text node in a visible container, attribute value that is not
  execution-carried). `low` = canary landed in a markup/handler/URL context where a
  *different string* could mean execution. Nothing above `low` is reachable — higher
  would claim a proof the method cannot make, which is the exact sin §3.52 outlawed
  for nuclei claims.
- **`score: 0`** until an operator or the assigner says otherwise; a `dom_flow` row
  must not reorder the findings list ahead of evidence-backed rows.
- **`param` names the feed source** (`location.hash` now; `postMessage` once tier B
  exists), because the PK uses `param` and a page with two feedable sources must
  row twice, not once.
- **`evidence` carries the canary verbatim.** The no-masking rule exists so
  findings can be verified; this canary is ours to the host's own DOM, so the
  evidence string is a byte-accurate slice of the rendered output — same reason the
  secrets layer keeps values unmasked.
- **the `detail` fixed-text rule**: each row ends with the literal "Exploitability
  not established." — the same contract the static sink rows apply to themselves
  when they defer the reachability question (`signals.go:420`), now applied to the
  dynamic side.
- **fails named, not silent**: hosts that rendered baseline but failed on feed
  renders go into the same warning list `renderSummary` already writes
  (`handlers_render.go:68-81`), as `render-feed: <n> of <m> host(s) produced no
  fed-render comparison: ...`, and a host that produced no *hit* produces that
  fact in the same summary (`k hits at <param>`, with counts, never the phrase
  "no risk"). The §3.51 rule — no zero that says "checked" when it means
  "didn't happen" — transfers 1:1.
- **re-runs converge**: the PK dedupe means a second render-feed pass over the same
  host either re-stores the same row (no-op) or updates nothing. No history layer;
  the live DOM is the only maintained truth. If a later behaviour needs
  *when-was-this-observed*, the scan's own render warnings already carry that
  narrative via persistWarnings (§3.31), which the render handler uses today
  (`handleRender` appends to `sc.Warnings` and `SetWarnings`).

**One caution on the fingerprint column** (§3.56). New `dom_flow` rows raise the same
count the fingerprint contract exists to protect: `findings` counts `scan_findings`
rows, so they circulate to every caching reader of the scan payload. *That is a
meaning-change to those readers*, and it must be stated in the same PR note as the
store-side implementation, not discovered after.

### 3.5 Tier B — the postMessage and pollution *checks* (a design, not a plan)

Everything above works within the current `--dump-dom` Chrome. The two sink classes
it cannot reach (`postMessage` consumption, prototype pollution's checker, plus any
Runtime-side read) need the browser to run *our observer*, which means CDP:

- **The hook** is `Page.addScriptToEvaluateOnNewDocument` — the same hook Ostorlab's
  PoC and every DOM Invader-class tool use, and the only documented place where
  injected code precedes the page's own scripts.
- **The observer is a watcher, not a payload.** Its job list: (1) record `message`
  events on `window` and note whether a listener's handler read a key carrying the
  canary (a `console.log` the CDP Console domain reads after page settle — CDP's
  documented surface above); (2) it must not instrument every proxy-able accessor — signal
  rows already narrow *which* sinks matter on *which* host; the watcher targets only
  what static knowledge says is worth watching (this is the difference between this
  design and Ostorlab's coverage-guided fuzzer: fixed small feed, no feedback).
- **The transport**: `--remote-debugging-pipe` (Chrome's documented capability)
  keeps the control channel on FDs rather than a TCP port, which is what makes
  "the browser child remains operator-action-only" survive; the alternative
  `--remote-debugging-port` is the documented LFI-reaching surface (see
  PayloadsAllTheThings' headless-browser page, linked from the earlier body
  scan engine context) and should be explicitly rejected. The existing pinning
  (`--host-resolver-rules=MAP`), process-group kill, user-data-dir and 8 MiB cap all
  carry forward unchanged.
- **What tier B genuinely buys it cannot fake**: the same-origin postMessage
  limitation (the init script is the page's own window) means the feed proves
  *listener consumption*, while the **origin-handling** verdict stays exactly where
  `signals` leaves it — a static read of the handler source. That is not a design
  failure to paper over; it is the precise boundary. Reacting to a "wildcard origin"
  claim dynamically would require a second origin (a second window), and that has
  neither precedent in this scanner's behaviours nor a way to stay a lab rather than
  a tool.

### 3.6 Budget shape

Rough cost per host when existing transitive work is counted: 3 browser children ×
20 s wall budget each (they already run sequentially today, `handlers_render.go:116-146`)
+ 2 extra DOM diffs (string search) in the session process. Against the
capped-by-operator nature of the action, this stays "handful of minutes" territory,
and the ≤10-host cap is unchanged. Unmeasured on a real estate — the number that
matters (hits per feed render) is the subject of section 4, not a claim here.

---

## 4. Where static ends, and where driving is the only way to prove the flow

The two halves do not overlap in kind. The honest split:

**What `signals.AnalyzeJS` establishes, exactly**

- That a pattern that turns data into markup or code *exists in a fetched body*
  (`domSinkRe`, `signals.go:354`), with position (capped at 30 per body, demoted in
  webpack runtime/HMR plumbing per §3.25).
- That a `message` listener with no `origin` in its first 400 bytes exists
  (`signals.go:355-446`) — a *source-side* omission deduced from text shape.
- That a merge-family call sits near a `__proto__`/`constructor` walk
  (`signals.go:356-465`).
- None of these establish: that a **user-reachable source** reaches any of it, that
  the sink's write path ever executes in a real page, or that an *armed* gadget
  exists (the prototype-pollution equivalent: `proto` finds the weapon class, not
  the trigger).

**What driving establishes, exactly**

- That the page itself reads the fed source and reacts on *this* render — the
  reachability signal no static pass can produce, because the page owns it at a
  runtime state (logged in or not, a feature flag, a router mode, a piece of DOM
  that identity matters).
- That the reaction entered the DOM in a *classifiable* location, which is
  PortSwigger's manual method's step 1 (link in §1) mechanized once.
- **And nothing about**: which code did it (the DOM is the reaction's output, not
  its trace), what a different value would have done (canary ≠ payload, so the
  exec step is not measured), whether a listener ignores origins (same-window
  postMessage cannot answer that one), or what happens under interaction — SWIPE's
  measured finding is that *user-facing flows* constitute a large fraction of DOM
  flows and passive load misses them, and our render pass is a passive load. That
  limitation is load-bearing for the whole proposal: it says the render feed
  extends the static layer on *its own terms* (load-triggered flows), and is not
  a competitor to the interaction-fuzzing tree.

**The honest map of what each is for**

| Question | Static (`signals`) | Feed-and-observe (this design) | Driving with execution — deliberately not proposed |
| --- | --- | --- | --- |
| Is there a sink in this bundle? | Yes — the only layer that answers this. | — | — |
| Does a client-reachable source reach the sink on load? | No — no source model at all. | Yes, when the reaction lands in the DOM: **proven mode**. | Yes, plus the reaction of every branch/timeout. |
| Does a hostile *value* at that source execute? | No | No — canary cannot execute | Yes — the payload step, banned §05 §8 |
| Does the listener accept hostile origins? | Heuristic: "no origin in 400 bytes" | **No** — same-origin post proves consumption only | Unknown — needs a second window |
| Is the gadget armed (prototype pollution)? | Class only (`proto`) | Hash feed recorded; check needs Runtime.evaluate (tier B) | ppmap-style gadget fingerprinting [tool link] |
| Which specific line/bundle consumed it? | Yes (evidence = the line) | **No** — the DOM is the reaction, not the trace | Depends on engine hooks (Ostorlab's `addScriptToEvaluateOnNewDocument` line of thought) |

The "not proposed" column is the one to keep re-reading. The difference between
this design and the tool landscape's strongest members (domdig evaluates payloads;
Ostorlab's PoC coverage-fuzzes) is a **hard product boundary**: the scanner's own
host must not run target-shaped executable text — goja's `CVE-2026-76819` and
happy-dom's `CVE-2025-61927` (both recorded in `05` §8) are the two events that
actually set the rule, not a preference. A canary is text; a payload is code; the
rule is about the second, and the render feed never crosses it.

**Where the sequencing belongs in the product order.** Static `signals` mining
already runs crawl-side per body and rows up onto the findings list (§3.25's
Signals sections are Estate-wide/Findings/Hygiene/Changes). A `dom_flow` row joins
that list as a kind, sits next to its host's static rows, and gains nothing else —
its place in the *report* is "dynamic consequence of the static layer, on the
compare-step over ≤10 hosts the operator chose to render" — never "the scan found
DOM-XSS". The phrasing rule of the report is already standing: an empty result
says why (§3.51), a claimed result says which step proved it.

---

## Gaps this opens

1. **The yield measurement does not exist anywhere in the repo's states.** Nothing
   in the store has ever measured canary-consumption rate. Before this design gets
   implemented, an operator-hand run of three feeds across the usual ≤10 hosts on a
   real scan would price both the churn-false-positive rate (how often two
   consecutive renders *already* disagree) and the hit rate (how often the canary
   is *never* consumed) — the two numbers the whole design turns on. I cannot run
   that; no scan may be started by me. Until then, the design is being proposed on
   structure and precedent (DOM Invader's canary-into-sources dance, PortSwigger's
   manual method), not on our estate's behaviour.
2. **`domSinkRe` and `postMessageRe` static lists understate the DOM surface even
   statically.** jQuery `.html()/.append()/.prepend()/.after()/.before()`, the
   $()-selector-with-markup pattern, attribute sinks (`setAttribute(k, v)` with
   user data, `href/src/action` from user values), and early-navigation sinks
   (`location = / location.replace()`) are all absent from `signals.go:354-357`.
   A static-list upgrade is independent of feed-and-observe and should not be
   gated behind this round's dynamic work; the same §3.25 demotion needs to be
   replicated for any jQuery-family additions that might appear in runtime-plumbing
   contexts.
3. **The render action currently always renders the apex URL.**
   (`handlers_render.go:120`) That is the wrong landing for flows: the richest
   fragment-consuming pages are usually *routes* the crawl already holds (an
   admin-ish panel's list page, a search view), not the site landing. A feed pass
   must name which URL(s) get fed on a host — an operator-entry list of stored
   URLs, top-by-parameter-count or top-by-signal-row-estimates. Unmeasured until
   chosen; the choice matters more than the classifier terms.
4. **DOM instability is the primary false-positive engine and is unmeasured here.**
   The two-canary reproduction gate is a *design assumption*, not a measured fact.
   A page whose DOM contains any non-causally-changeable region (timestamps,
   microseconds-now widgets, view-count fetches, per-load session IDs) will defeat
   naïve string equality but not canary-presence search. The hit rule is written
   so that only the canary's own presence counts, which sidesteps most of it — but
   a *host whose canaryless baseline already contains `jsscan…*`-shaped strings*
   still must be caught (baseline-collision check in 3.1). Unmeasured.
5. **No trace-able link from flow to the specific static row.** When the feed hits,
   the `dom_flow` row has no pointer back to *which* `signals` row (which bundle,
   which sink *line*) fired the correlated kind — the host-level correlation in
   3.2 is reportable but not traceable. `scan_findings` holds both halves (a
   `dom_flow` row and a `dom_sink` row can be sibling rows under the same
   `scan_id`) but nothing in the schema links one to the other short of
   convention. A deeper link would need either a row-reference column or a
   documented convention the reader can follow. Surface it in the PR, not in
   ad-hoc SQL.
6. **Do not backfill the fed URL into `scan_urls`.** The finding row already
   carries the fed URL verbatim in its `url` field (per 3.4), which is enough for
   any export or report that needs "what feed proved this". Recording the fed URL
   as a `scan_urls` row with `Source: 'render'` — the natural-looking alternative —
   would quietly add rows to the URL-dedup estate and reshape what a §3.57 merge
   recomputes, for information the finding row already carries. Decision made at
   the design level so the implementation is not tempted twice.

---

## Pinned truths

- `MaxDOMBytes = 8 << 20` (8 MiB) is the render cap, enforced by reading one byte
  past it (`render.go:22-24`, `render.go:109-116`); a DOM over the cap is not a
  page we keep (`render.go:112-116`).
- `DefaultTimeout = 20 * time.Second` per render (`render.go:28`), the timeout is
  consumed by a partial-DOM means — whatever arrived before the deadline is still
  returned (`render.go:119-128`), which matters because a slow-but-fed page yields
  *some* DOM, not none.
- `--virtual-time-budget=5000` bounds the page's *simulated* clock to 5 s regardless
  of the outer 20 s wall budget (`render.go:86`); a sink that fires after the page
  settles past that budget produces a dump of the earlier state — the reason feeds
  cannot claim exhaustiveness.
- The netguard pin is a `--host-resolver-rules=MAP <host> <ip>` flag assembled by
  the *caller's* pre-resolution (`render.go:59-94`) — "The caller resolves; this
  function never does" (`render.go:61`) — so the browser-side DNS rebinding window
  is already closed, and any new render variant must keep that contract.
- The render pass is executed in a **process group** killed as one unit
  (`configureExecProcGroup`, `render.go:98`) — the exact mechanism §3.23 made
  mandatory on every browser/tool child; §3.63 repeated it for the render job
  specifically ("a browser is never one process, and its helpers hold the stdout
  pipe") because a kill that misses helpers leaks pinned-browser children
  holding the pass open.
- The render action caps at **10 in-scope alive hosts** and an **in-scope check**
  that refuses a host the scan does not hold (`handlers_render.go:20-56`); the
  render feed inherits both. It also renders no *route* URLs today — only apex
  `https://<host>/` (`handlers_render.go:120`).
- `signals.AnalyzeJS` is a **source scan**: "nothing is executed, and a hit means
  the pattern exists, not that it is reachable" (`signals.go:403-408`); the sink
  hit's own `Detail` is the fixed sentence "whether it is reachable is not
  established here" (`signals.go:420`).
- `signals` caps: 30 DOM-sink hits per body (`maxDOMSinksPerBody`,
  `signals.go:399-401`), 8 postMessage hits (`signals.go:429`), 8 proto hits
  (`signals.go:448`); runtime/HMR proximity (±500 bytes, `signals.go:367-377`)
  demotes each family one tier, per §3.25 — the demotion that any jQuery-family
  static-list extension in gap 2 must carry forward.
- `scan_findings` PK is `(scan_id, kind, host, url, param, evidence)`
  (`store_migrate.go:126-137`) — the natural dedupe key for re-run feeds, and the
  reason `param` (the feed source) must name *which* source was fed on a page fed
  via more than one.
- `handleRender` writes warnings via the same `SetWarnings` path as every other
  render-side warning (`handlers_render.go:105-106, 152-153`) and names in its
  summary any host that produced no DOM — the §3.51-style "say what happened"
  contract already binding here (`handlers_render.go:68-81`).
- **External, verified today (2026-10-23):**
  - DOM Invader (PortSwigger, docs) injects a canary into DOM sources and shows,
    in an augmented DOM view, both the XSS context and how the input was
    sanitized; closed-source, ships inside Burp's browser only.
    [doc](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
  - DOM Invader's message analysis generates its own messages to every detected
    listener and can *replace the message's origin* with a fake who begins and
    ends with the expected domain — the trick that exposes regex-flawed origin
    checks. [doc](https://portswigger.net/burp/documentation/desktop/tools/dom-invader/web-messages)
  - The manual reference method: "place a random alphanumeric string into the
    source... then use developer tools to inspect the HTML and find where your
    string appears." [WSA](https://portswigger.net/web-security/cross-site-scripting/dom-based)
  - SWIPE (NDSS 2026): 44,480 Tranco URLs; interaction fuzzing finds 15% more
    vulnerabilities than passive navigation (its DOMsday replication), and its
    DSE engine synthesizes URL parameters/fragments that trigger 20 new
    vulnerabilities; "a lack of parameters and fragments in URLs significantly
    hinders DOM-XSS detection".
    [paper](https://www.ndss-symposium.org/ndss-paper/dom-xss-detection-via-webpage-interaction-fuzzing-and-url-component-synthesis/)
  - domdig runs a DOM-crawl inside Chromium and *detects execution*: payload
    templates call `window.___xssSink({0})`, a sentinel the tool installed; the
    same-author engine is htcrawl. The tool proves things our canary design
    deliberately cannot by executing payloads.
    [domdig](https://github.com/fcavallarin/domdig) ·
    [htcrawl](https://github.com/fcavallarin/htcrawl)
  - `ppfuzz` (Rust; a client-side prototype-pollution scanner; last release Aug
    2025) and `ppmap` (Go; heuristic scan via `location.hash`/`location.search`,
    known-gadget fingerprinting against the *global context*).
    [ppfuzz](https://github.com/dwisiswant0/ppfuzz) ·
    [ppmap](https://github.com/kleiton0x00/ppmap)
  - The semgrep ecosystem's DOM-XSS rules run `mode: taint` with JS sources and
    sinks; the community ruleset recently consolidated `insecure-innerhtml` and
    `insecure-document-method` over `innerHTML`/`outerHTML`/`document.write`
    coverage. [repo](https://github.com/semgrep/semgrep-rules) ·
    [issue](https://github.com/semgrep/semgrep-rules/issues/4038) ·
    [docs](https://docs.semgrep.dev/learn/vulnerabilities/cross-site-scripting)
  - Ostorlab's DOM-XSS fuzzing PoC uses CDP
    `Page.addScriptToEvaluateOnNewDocument` as its pre-load injection point, with
    coverage collection and sink instrumentation — the plumbing facts this note's
    tier-B section leans on, and its taxonomy of four instrumentation routes.
    [blog](https://blog.ostorlab.co/dom-xss-pt1.html)
  - `Page.addScriptToEvaluateOnNewDocument` is the documented CDP hook that
    "evaluates given script every time whenever the document is loaded" — the
    documented guarantee behind pre-page-code instrumentation.
    [CDP](https://chromedevtools.github.io/devtools-protocol/tot/Page/#method-addScriptToEvaluateOnNewDocument)
  - Not found: "JSGrep" as a DOM-XSS tool and the "lemon"/"mark-down" tooling
    named in this round's brief; no OSS DOM-XSS tool under those names surfaced
    in this search window, and the statement is recorded as not-found rather
    than as evidence of absence.
- **Unmeasured, stated as such**: the hit rate and churn-false-positive rate of
  the feed design on this repo's own estate; the DOM-instability rate across two
  consecutive renders of the same hosts; the yield of jQuery/attribute static
  sink additions; whether canary-feed hits correlate with `signals` rows at any
  meaningful rate. Every design number in this note except the tool facts above
  is unmeasured by me, and the first operator-hand run of 3 feeds across ≤10
  hosts would close the largest of the gaps (gap 1).

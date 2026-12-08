# README — Dashboard UI (`crates/jsscan-server/ui-src`): architecture & data flow

How data travels between the browser SPA and the loopback API. The UI is a
**Svelte 5 SPA** (`ui-src/src/`, Vite build) whose output is synced into
`crates/jsscan-server/ui/` and embedded in the Rust binary at build time:

> After editing anything in `ui-src/*`, rebuild the UI (`pnpm build` +
> `node scripts/sync-ui.mjs`) **and** the server (`bash _start_serve.sh`).
> The index shell and entry files (`app.js`, `styles.css`) are served
> `no-store`; named chunks/fonts under stable names carry an ETag with
> `Cache-Control: private, max-age=0, must-revalidate` — clients revalidate
> on every navigation (304 when unchanged), so a rebuilt binary never
> leaves an open tab on yesterday's chunks. (Pre-fix builds served chunks
> as `immutable` for a year under stable names; one hard-refresh,
> `Ctrl+Shift+R`, evicts such a poisoned entry once.)

---

## 1. Files & loading model

| File | Role |
|------|------|
| `index.html` | Static shell **and app chrome** — no routing, no data: skip link, `.noise`, sticky `header.top` (breadcrumb `⌂` + platform brand `[data-brand]` + contextual nav — `#module-nav` outside the scanner, `#scan-nav` inside it — + **tool switcher** `#tool-switcher` [hidden while only one tool is registered] + **Agent pill** `#agent-pill`/`#agent-pill-text` [Pi active / working / offline] + `#theme-toggle` with `.theme-icon`/`.theme-text`), `<main id="app">`, `footer.foot`, `#toast-container`, `#shortcut-help-overlay` (a static shortcut table + `#close-shortcut-help`), an inline SVG data-URI favicon, Google Fonts (Inter + JetBrains Mono) and the two asset links. |
| `app.js` | All rendering, state, routing, and network. One IIFE, no framework, no build step. |
| `styles.css` | A design system, not a patch file: custom properties on `:root` plus a full `[data-theme=dark]` palette, glass header, cards, tables, badges, progress bars, modal/palette/toast surfaces, responsive breakpoints and `prefers-reduced-motion`. It has been replaced wholesale out-of-band before — **append new rules at the end rather than restructuring**, and re-check the tokens exist before referencing them. |

The server injects **nothing** — every page is a hash-route render that fetches
its own data through a small set of REST/SSE endpoints (§3).

## 2. SPA state & routing

`state` (module-scope object) holds cross-render selections so filters survive a
re-paint: `filter`, `urlFilter`, `urlSort`, `urlPage`, `urlPageSize`, `urlSearch`,
`urlPageData`, `nucleiSeverity`, `scanTab`, `paramTypeFilter`, `paramGroup`,
`paramVerifiedMethods`, `secretSeverity`, `authDiffFilter`, `authDiffRows`,
`authDiffDomain` (the auth-diff page caches its rows so the verdict chips re-paint
without refetching, and `signalRows`/`signalDomain`/`signalRollup` do the same for the
Signals sections (kind chips, estate table, changes list), `selectedScans`, `diffOtherId`, `compareOptions` (previous runs
of the same domain, used by the scan-page "Compare…" dropdown; refreshed on every
`renderScan`), `scanWarnings` (persistent, non-toast warnings for the scan being
viewed — e.g. the nuclei binary missing — re-rendered on every paint), `authData`
(the last `/api/vdp` payload, cached per domain so switching tabs or an SSE repaint
does not repeat the lookup), `evidenceData`/`evidenceSource` (the last
`/api/scans/{id}/evidence` payload and the client-side source chip),
`agentPaused`/`agentKind` (Agent-page poll state and filter, kept across its 2 s
repaints), `modules`/`brand` (the platform shell's cached `/api/modules` answer —
the picker, the header switcher and `[data-brand]` all read it, and one promise
guards the fetch so boot never asks twice), and `es` (the live SSE connection).

**The shell is module-neutral.** Nothing in `index.html` or `app.js` names a tool:
the brand text and the tool list arrive from `/api/modules`, and `updateChrome`
toggles `#module-nav` vs `#scan-nav` from the route. A new tool needs no markup
change — it appears in the picker and the switcher as soon as the server
registers it. The full platform contract is `docs/PLATFORM.md`.

Theme is **not** in `state`: it lives on `<html data-theme>` and in
`localStorage.theme` (`initTheme` → `toggleTheme` → `updateThemeToggle`, which also
keeps the `#theme-toggle` label, glyph and `aria-pressed` in sync). The command
palette keeps its own module-scope `paletteScans` array rather than a `state` key,
because the overlay is never re-entered across renders.

Routing is `hashchange`-driven — the router at the top of `app.js` splits the hash
at the first `?` so a query string survives as `?other={id}` on the diff route,
then parses the path into `parts` and dispatches:

| Hash | Page |
|------|------|
| (none) `#/` | **Tool picker** (`#tool-picker`, `#tool-grid`): one card per registered module from `/api/modules`, the scanner's marked `default`; a module with no `home_href` renders as "API only" |
| `#/scan` | Launch scan: hero, four stat cards (`#stats-strip`), form (`#start-form`), passive-source checkboxes (`#source-checkboxes`) and the tools panel (`#tools-panel`) |
| `#/history` | Run history (selection, bulk delete, quick links) |
| `#/scan/{id}` | Scan detail: counts, monitor editor, progress bar, tabs (Hosts `#app` default, Parameters, Secrets, TLS, Nuclei, Authorization, Evidence), actions |
| `#/scan/{id}/urls` | URI page: paginated URL table + crawl controls |
| `#/m/netvapt` | **Network discovery** (`#netvapt-view`): step one — interface/network picklist from `/api/m/netvapt/interfaces`, listen-window selector, start form, runs table and engagements list |
| `#/m/netvapt/engagements` | **VAPT Assistant** home: engagement/hypothesis/token/cache stats, the discover→scope→advanced-recon→hypotheses steps, unlinked finished runs with **Create engagement**, and the engagement table |
| `#/m/netvapt/{id}` | One discovery/deep run: status, device table (in-scope toggle, address, MAC, vendor, names, OS hint, ports/services with risk badges, evidence trail); mark exclusions, select in-scope hosts and run a profile-scoped deep scan or the one-click Advanced recon (top-1000 + versions); polls every 1.5 s while `queued`/`running` |
| `#/m/netvapt/engagements/{id}` | **VAPT engagement**: authorization gate, linked runs, token-budget meter, device table, run diff, hypotheses with safe-check execution and version/CVE leads, **Assess automatically** (false-positive gate → safe checks → findings), next-probe reason, intel lookup, **protocol-aware per-port coverage** (TCP/UDP, confirmed/tested/opaque/untested), chained dynamic endpoint checks, **Deep assess** (full TCP 1–65535 + top-100 UDP), findings with retest/resolve, check audit, compiled assistant context, rules/LLM ledger and three Markdown report modes (findings / findings + tests / tests) |
| `#/scan/{id}/diff?other={id}` | Scan diff: this run (newer) against `other` (older baseline) |
| `#/scan/{id}/authdiff` | Auth-differential replay results |
| `#/scan/{id}/signals` | Signals findings: estate rollup, findings, hygiene, changes |
| `#/scan/{id}/tls` | TLS analysis (loads its own endpoint) |
| `#/scan/{id}/nuclei` | Nuclei findings (severity filter re-fetches the page) |
| `#/agent` | Agent view: live Pi heartbeat/armed countdown, policy + scope summary, and the recorded prompt/tool/gate/policy/arm/scan-start log (polls while open) |

Re-painting **never parses HTML**: `paintX()` assigns `app.innerHTML = template`,
then wires event listeners onto the fresh DOM. All user data goes through `esc()`
before interpolation.

## 3. Data flow — reads

Everything flows through one helper:

```
async function api(path, opts = {})   // fetch + JSON.parse; merges custom headers over Content-Type; throws Error(msg) on !res.ok
```

| Page / control | Calls | Notes |
|----------------|-------|-------|
| Platform shell (every page, once) | `GET /api/modules` | `{brand, modules: [{id, name, summary, category, default, home_href}]}`. Fills `[data-brand]`, the header `#tool-switcher` (grouped with `<optgroup>` by category) and the `#/` tool picker (grouped sections). Cached in `state.modules` behind a single promise (`loadModules`); on failure the shell falls back to an empty tool list and the scanner's own hashes still work |
| Network Recon (`#/m/netvapt`) | `GET /api/m/netvapt/interfaces`, `GET /api/m/netvapt/profiles`, `GET/POST /api/m/netvapt/runs` | Interfaces plus the private CIDRs they carry prefill the form; the engine (netprobe/nmap/RustScan/Naabu) and the server-owned profile catalog choose the port strategy; starting a run returns 202 `{id}` and navigates to `#/m/netvapt/{id}`. Refusals (public CIDR, oversized prefix, network not on the interface, 409 in-flight) render inline in `#netvapt-error` |
| Network Recon run (`#/m/netvapt/{id}`) | `GET /api/m/netvapt/runs/{id}` | Run plus device rows; polled every 1.5 s while `queued`/`running`, stopping as soon as the hash moves. `DELETE` on the same path cascades through the run's tables |
| Build-drift watch (every page) | `GET /api/build` | polled every 60 s and on focus/visibility change. The shell carries the build it was served with (`<meta name="jsscan-build">`, plus a `build <stamp>` in the footer); when the server's stamp differs, a fixed notice appears — "the dashboard was rebuilt while this tab was open — the numbers on screen may be stale" — with **Reload** and **Dismiss**. The stamp hashes the embedded UI, so a restart of the same binary does not nag a current page |
| Header Agent pill (every page) | `GET /api/agent/state` | refreshed every 15 s at IIFE scope; renders `Agent: active` / `working…` / `armed Nm` / `read-only` / `no policy` / `offline` / `no session`, with session, policy hash/domain and heartbeat age in the tooltip. The heartbeat comes from the in-process Ollama loop (10 s ticker while the server lives); a legacy Pi session (`--pi-autostart`) reports through the same state. Clicking it opens `#/agent` |
| Stats strip (home) | `GET /api/scans` | compact history rows; the four cards (scans / running / names found / alive hosts) are summed client-side from the rows, then animated by `countUpStats` — on failure the strip is just emptied |
| Source checkboxes + tools panel (home) | `GET /api/tools` | **one endpoint, two views.** The payload is `{registry, kali, nuclei, passive, recommended, reliability}`: `passive` → built-in source checkboxes, `registry` → external-tool checkboxes, and `registry`+`kali`+`nuclei` render as rows into `#tools-panel`, which stays `display:none` until the call resolves. A checkbox is pre-checked only when its name is in `recommended` (the measured default set) **and** the source is not failing every recent run; `reliability` carries the observed `failed/runs` per source from the last 20 scans, shown next to the name. Kali tools get their own checkbox group so `knockpy` and `fierce` — the sources that uniquely find live hosts — can be selected |
| Scan detail | `GET /api/scans/{id}` **+** `GET /api/scans?domain=` | full detail: names, hosts (+exclusions applied server-side), scope, enum/live/crawl summaries, secrets, params (+ skeletons rendered at query time so old scans render too), progress, options (drive the crawl toggles + monitor editor). The enum summary carries the quality counters: `counts.confirmed` (names 2+ sources agree on), `counts.sole` (one source), `counts.dropped_unresolvable` (candidates DNS proved absent), `source_name_counts` / `source_sole_counts` per source, and `dropped` with the families. The domain-scoped list call only feeds `state.compareOptions` for the "Compare…" dropdown (same domain, newest first) |
| History list | `GET /api/scans` | statuses drive Stop/Resume/Rescan button visibility; each row carries `schedule_interval_min`/`schedule_paused` so the monitor badge renders without loading full scans; rows also carry `progress` (stage/pct/message), so a **running row renders live status** — `running · <stage> <pct>%` with the message in the tooltip — and self-polls the list endpoint every 5 s in place (`statusText`, `#scan-status[data-scan]`; `stopHistoryPoll` cancels the poll on repaint, navigation or terminal state) |
| Hosts tab | `GET /api/scans/{id}/hosts` (cached per scan visit via `rowsCache`; the shell carries only `host_summary` counts — §3.106) | client-side filter chips: all / in_scope / out_of_scope / takeover / per-status (`data-f` clicks flip `state.filter` and re-render locally — no new request); renders at most 500 rows with a **Show all** button |
| Params tab | same detail payload | filters by `state.paramTypeFilter`, grouped by host or type; **Verified Methods Only** chip (`#param-method-filter`) drops rows whose method was never determined (`""`/`?`); **Bound/Unbound** chips (`data-pbound`) and **value-kind** chips (`data-pkind`) narrow the same set, and the tables show Bound, Kind and Places (`occurrences`); the DOM renders at most 500 rows per list with **Show all** (§3.106 — the chips still count the whole set) |
| Secrets tab | `GET /api/scans/{id}/secrets` (cached per scan visit; the shell has no rows) | severity chips (`data-ssev` → `state.secretSeverity`), plus a `live (verified)` chip rendered only when at least one row has `verified === true`; the same predicate filters **both** the per-row list and the default grouped-by-value table (`visible` / `visibleDistinct`) — before §3.71 the grouped view ignored the chips. Values verbatim, **Verified column**: `live` badge (true), `dead` badge (false), `—` (never actively verified). Both views render-cap at 500 rows with **Show all** (§3.106) |
| Evidence tab | `GET /api/scans/{id}/evidence` (collection/verification are POSTs) | not part of the scan payload: `paintScan` calls `fillEvidencePanel` when the tab is active. A scan created with `archived_bundles: true` makes the next Collect add the off-by-default `archived-bundles` source (rows say `wayback-archive`), and the crawl stage runs those archived bodies through the crawler's own analyzer (routes/params/secrets/findings); the UI has no archive toggle, it is an API/scan option. Shows summary counts (OpenAPI ops **and unique ops**, specs, Wayback URLs, verified/not-found/pending), source chips, and per-source tables. **Collect OpenAPI + targeted Wayback** posts `/evidence/collect` (synchronous; `max_hosts: 25`, Wayback can take minutes); **Verify 20 unverified** posts `/evidence/verify` after a confirm (GET/HEAD/OPTIONS, 1 req/s, netguard + scan scope, templates skipped; non-GET operations use OPTIONS). **use scan auth** applies the scan's `auth_config` to target requests and is disabled with “none configured”; the **one-shot bearer token** field authenticates a single collect/verify request without storing the credential (it takes precedence over the checkbox); **Export evidence** downloads `export?format=evidence`. `state.evidenceData` caches the payload; the tab badge updates after a load |
| Authorization tab | `GET /api/vdp/{domain}` (stored-first; `?refresh=1` for **Check again**) | not part of the scan payload: `paintScan` calls `fillAuthPanel` when the tab is active. Shows the verdict (`platform` / `own` / `none` / `unknown`), security.txt, matched platform programmes (association kinds are registry leads, not scope claims), policy documents **verbatim**, own-site probe hits, cache freshness, and the **Draft policy for &lt;domain&gt;** box. `state.authData` caches the payload per domain so a tab switch or SSE repaint does not re-run the lookup. An `unknown` verdict means a discovery layer was blocked, never "no programme found" |
| URI page | `GET /api/scans/{id}/urls?offset=&limit=&filter=&q=&group=&sort=` | paginated in **subdomains** by default; paging/search/sort params live in `state`, refresh re-fetches. **Every chip is a server-side filter**, applied in SQL before paging: kind (`page`/`js`/`other`/`route`), verification state (`verified`/`unverified` — route rows the soft-404 check settled or not) and crawl-generated sources (`config-probe`, `ws-discovery`). Because the filter runs in the query, the page totals and subdomain paging describe the whole match set, not one loaded page. A `source=ws-discovery` row may carry a **handshake badge** next to its source (`connected` / `auth_required` / `refused` / `tls_error`) from the opt-in realtime probe |
| Scan diff page | `GET /api/scans/{id}/diff?other={id}` + `GET /api/scans/{id}` + `GET /api/scans/{id}/findings` | `ScanDiff` JSON (hosts/URLs/params/secrets/nuclei added+removed, `js_content_changed`, tech hints); the badge counts are computed client-side from array lengths — the endpoint returns no summary object. Each non-empty section is a `<details open>` table capped at 250 rendered rows, with the remainder behind a “Show all (N remaining)” button (rows are held in memory, so expanding costs no request). The findings fetch is filtered client-side to `kind === "delta"` and rendered as a **Delta findings** section plus a `Δ findings` badge — new hosts, verified routes and secret values against the previous completed run. That fetch is wrapped so a failure yields an empty list rather than breaking the diff |
| Auth diff page | `GET /api/scans/{id}/authdiff` + `GET /api/scans/{id}` (for the domain header) | rows sorted `confirmed_idor` → `potential_bac` → `auth_walls`; result of the opt-in differential replay. Verdict chips (`all` / `confirmed_idor` / `potential_bac`) re-paint from the cached rows — no refetch — and every row carries the same Copy cURL / Copy Raw HTTP / Replay ↗ actions as the Parameters tab. `confirmed_idor` rows render in red (`sev-critical`); the others keep `potential_bac`-high / `auth_walls`-low |
| Signals page | `GET /api/scans/{id}/findings` + `GET /api/scans/{id}` (for the domain header) | findings arrive already sorted by score descending, plus a server-computed `rollup` (each `(kind, evidence)` pattern sighted on ≥ 3 hosts, with its host list and distinct-URL count) cached in `state.signalRollup`. The page renders four sections: **Estate-wide** (the rollup, ordered by blast radius — `xN` hosts with the host list in the tooltip plus the URL count), **Findings** (score ≥ 50) and **Hygiene** (score < 50) from the collapsed rows, and **Changes** — `kind === "delta"` rows kept out of the tiers, each carrying the severity of the thing it reports. Kind chips (`data-sig` → `state.signalFilter`) re-paint all four from the cached rows — no refetch. Each row shows score, kind (with the parameter when there is one), a severity badge, host, the URL with its **verbatim evidence** beneath it, and the one-sentence detail. A **Markdown report** link opens `GET /api/scans/{id}/report` in a new tab. This is the only page that renders active findings — for a confirmed one the URL column *is* the exact GET that proved it |
| Render action | `POST /api/scans/{id}/render` | the scan page's **Render DOM** button (shown only with in-scope alive hosts) confirms the browser traffic first and reports hosts/rows/warnings; bounded to 10 in-scope alive hosts. `{"canary":true}` is the API-only fragment feed (max 5 hosts, two extra renders each) storing `dom_flow` rows shown in Signals. A browser fetches at a rate the crawl's limiter never sees, so this never rides a scan |
| TLS / Nuclei pages | TLS **tab**: shares the Hosts tab's cached `/hosts` fetch (`rowsCache`, §3.106 — the shell no longer carries `tls_info`); the standalone TLS **route** (`#/scan/{id}/tls`) still loads `GET /api/scans/{id}/tls`. Nuclei re-requests on severity filter | self-contained otherwise |
| Agent page | `GET /api/agent/state` + `GET /api/agent/events?limit=250`, re-polled every 2 s while open; chat via `POST /api/agent/chat` | state is the live heartbeat (memory-only, 30 s stale window; derived armed countdown), events are the bounded local log. The chat panel posts `{message, model?}` (model defaults to the stored selection) and renders `reply`; **Load policy** (`POST /api/agent/policy`) and **Arm/Disarm** (`POST /api/agent/arm`) are operator controls. **Pause live** stops re-fetching (the timer keeps running but skips the requests), the kind `<select>` filters client-side, **Clear log** calls `DELETE /api/agent/events` after a confirm. No tool result bodies or secret values are in this payload; prompt/tool argument summaries are log lines only |
| Exports | `GET /api/scans/{id}/export?format=…` | a plain `window.location.href` (download), formats: json, names, alive, alive-all, excluded, urls, urls-all, js, routes, takeovers, cnames, params, params-wordlist, skeletons, openapi, postman, evidence, routes-verified, secrets, secrets-high — the dropdown (`#export-select`) + quick action links both hit the same endpoint |
| Command palette | `GET /api/scans` | Ctrl/Cmd-K overlay lists scans; Enter navigates |
| Stream link | `GET /api/scans/{id}/stream` | raw JSONL history + live events, opened as a plain page. Findings arrive as `signal_found` frames (`data.finding`), alongside `secret_found` / `authdiff_finding` / `scan_warning` |

## 4. Data flow — writes

| Control | Calls | Semantics |
|---------|-------|-----------|
| Launch scan (`#start-form`) | `POST /api/scans` | the form is deconstructed into a `platform.Options`-shaped JSON: domain, **`policy_url` (optional VDP/policy link; fetched once and governing)**, live, auto_crawl, brute, unlimited, ignore_robots, fetch_external_scripts, auth_diff, verify_secrets, confirm_signals, allowed_external_hosts, **schedule_interval_min + webhook_url (Scheduled Monitoring section)**, dns_resolvers, probe_ports, deep, sources[], tools[], `auth_config` (cookies/headers parsed as JSON; form login with `content_type` (`form`/`json`), username/password + field names, `csrf_token`/`csrf_field`, `pre_login_url`, `csrf_selector`, `token_json_path`, follow_redirects; token refresh with client id/secret + `access_token_field`), and `secondary_auth` **only when auth_diff is ticked** (`bearer_token` and/or `cookies` JSON array and/or `headers` JSON object). The same request carries `X-JSSCAN-Auto-Policy: 1` (the `api()` helper merges it with `Content-Type`), so a fresh GUI start auto-drafts the read-only harness policy at live probing; a JSON `auto_policy` field is never sent/trusted. Response 202 → navigate to `#/scan/{id}` and attach the SSE watcher |
| Stop button | `POST /api/scans/{id}/stop` | fires cancel; the SSE `done` event triggers a re-paint |
| Resume | `POST /api/scans/{id}/resume` | continues from `stopped_stage`. A stopped **crawl** restores the pending frontier it saved (`crawl_frontier_json`) and shows `resuming — N pending URL(s)`, so the discovered-but-unfetched URLs continue instead of the stage restarting from the host seeds |
| Scan again | `POST /api/scans/{id}/rescan` | merge-re-run |
| Delete | `DELETE /api/scans/{id}` | then navigate to `#/history` |
| Bulk delete (history) | `POST /api/scans/delete` `{ids[]}` | running scans are skipped with a reason |
| Compare (2) (history) | — (navigation only) | enabled only at exactly two selections **of the same domain** — the button stays disabled with a “Both runs must be for the same domain” title otherwise, and clicking still toasts the reason. Sorts the pair by `created_at` and routes to `#/scan/{newer}/diff?other={older}` |
| Host exclusions | `POST/DELETE /api/scans/{id}/exclude` | `{text}` of hostnames/patterns |
| URL exclusions | `POST/DELETE /api/scans/{id}/exclude-urls` | `{text}` pattern list |
| Clear crawl | `DELETE /api/scans/{id}/crawl` | wipes URLs, secrets, params, URL exclusions |
| Crawl mode buttons (URI page) | `POST /api/scans/{id}/crawl` | body `{mode: mild|intermediate|max, unlimited, ignore_robots, fetch_external_scripts, auth_diff, verify_secrets, probe_websockets, confirm_signals}` — each toggle is a `<button data-on>` wired by `wireCrawlToggle`; **Saved on the scan when you start a crawl**. `confirm_signals` now also runs the Next.js `x-middleware-subrequest` probe (fingerprint-gated, 401/403 routes only, ≤10/run) and the status-page BAC classification |
| Monitor editor (scan page) | `PATCH /api/scans/{id}/schedule` | `#schedule-apply` sets `{schedule_interval_min, schedule_paused: false, webhook_url}`; `#schedule-pause` flips `{schedule_paused}`; `#schedule-clear` sends `{schedule_interval_min: 0}`. Works on terminal scans — findings and history are preserved, only the recurrence changes. The response is the updated scan, which is painted immediately |
| **Harness policy draft** (Authorization tab) | `GET /api/policy/proposal?domain=` then `POST /api/policy/approve` | **Draft policy for &lt;domain&gt;** renders an editable textarea with per-entry provenance and calls the proposal endpoint (which writes nothing). **Approve & write** confirms, posts `{domain, text}`, and reports the written path, byte count, sha256 prefix and any `.prev` backup. This is the operator's pen: the agent has no path to it, and a GUI auto-draft (server-side at live probing) never needs the browser. The Agent view's **Load policy** (`POST /api/agent/policy`) is the gate-open step; `--pi-auto-policy` loads the file at startup |
| Agent log (Agent page) | `DELETE /api/agent/events` (or `?session_id=` for a scoped clear) | **Clear log** removes every recorded prompt, tool call, gate block, policy event, arm and scan start; scans are untouched. The button is deliberately destructive-confirmed. Heartbeats and events are written by the in-process loop itself (or a legacy Pi extension) — the browser never posts them |
| **Verify Secrets Now** (Secrets tab) | `POST /api/scans/{id}/verify-secrets` | runs the bounded read-only provider probes against stored credentials on demand (GitHub, Slack, Stripe, Google, AWS **pair**, Twilio, OpenAI, Anthropic, SendGrid, Shopify, npm, plus the 2026-10 Tier-1 batch — Telegram (`getMe`), Discord (webhook URL, host-allow-listed), Mapbox, Hugging Face, Sentry, Brevo, Resend, Supabase (REST root with a charset-checked project ref) — and a **TCP-only** reachability check for `database_url`; `slack_app_token`, `google_oauth_client_secret` and `razorpay_key_secret` are detected but not verifiable). Returns `{checked, verified, rejected, scan}`; the toast reports the counts and the returned scan is painted in place. Opt-in by definition — the button is the only trigger on an existing scan; the crawl's `verify_secrets` flag runs the same pass automatically on every terminal path (start, URI crawl, resume, rescan) before the final status lands |
| **Proxy replay** (scan page) | `POST /api/scans/{id}/replay` | opens the themed replay modal (`.modal-backdrop` + `.modal`, `aria-labelledby="replay-title"`; Esc / backdrop / Cancel close it): proxy URL remembered in `localStorage.replayProxyUrl` (default `http://127.0.0.1:8081`), **Proxy URL** field, **Save Proxy URL** stores the value and closes with a toast without replaying anything, **Replay** runs. **The run set is constant now — the scan's verified routes plus its request skeletons — there is no "verified routes only" checkbox** (removed; `only_verified` is still accepted for older clients but the server ignores it). Posting `{proxy_url}` replays the whole scan; the server validates the proxy resolves **strictly to loopback** and returns `{sent, errors}`, surfaced as a toast |
| **Replay ↗** (per parameter, URI **and auth-diff** row) | same endpoint | posts `{proxy_url, skeletons: ["<row skeleton>"]}` for parameter/diff rows (matched by skeleton string) or `{urls: ["<that URL>"]}` for URI rows; `http_method` empty or `"?"` is resolved before building the payload. An empty `urls`/`skeletons` list keeps whole-scan behaviour. A parameter row whose stored endpoint is empty but which carries a recovered skeleton (graphql) is sent against the URL the skeleton names — the same URL the row displays. **Shift-click** opens the modal aimed at that single row (`payload` from the same data attributes) instead of firing immediately, so a one-off request can be pointed at a proxy deliberately |
| **Copy cURL** / **Copy Raw HTTP** (parameter, URI and auth-diff rows) | — (clipboard only) | `curl -X …` from `http_method`/`host`/`endpoint`/`body_shape` (JSON body stub from the shape, GraphQL stub for graphql rows), or the same request as a `METHOD path HTTP/1.1` block with `Host`, `User-Agent` and `Content-Length`. An unknown verb (`""`/`"?"`) falls back to **POST when a `body_shape` exists, GET otherwise** — a copied command never emits `-X ?`. Both use `navigator.clipboard.writeText` and toast `Copied …` (`ok`) or a clipboard failure (`error`) |

## 5. Data flow — live updates (SSE)

`watchEvents(id, onUpdate)` opens **one** `EventSource` per page to
`GET /api/scans/{id}/events`; `state.es` holds it and `closeES()` closes it at
every page transition (each `renderX` starts with `closeES()`).

Event frames are the runner's progress events `{stage, pct, message, done?, error?}`:

```
es.onmessage:
  ├─ update #bar width + class (progress/{stage}/pct)
  ├─ update #progress-msg text
  ├─ stage==="nuclei" && message matches /not found/i → addScanWarning(message)  // persistent banner
  ├─ stage==="crawling" && message startsWith "JS route candidates:" → scheduleRefresh() (never the hosts view)
  ├─ (nuclei|authdiff|verifying_secrets) && (pct ≥ 95 || message matches complete|done|finished) → scheduleRefresh()
  ├─ (probing|crawling) && pct ≥ 95 → scheduleRefresh()
  └─ done === true → closeES(); onUpdate()   // final re-paint of the whole page
```

A skipped nuclei pass (the binary is not on PATH) arrives as a normal `nuclei`
progress frame whose message says so; `addScanWarning` records it on
`state.scanWarnings` and `paintScan` renders a persistent yellow `.scan-banner`
directly above the tab strip — a toast would vanish, and a repaint would otherwise
lose it. The same banner is re-derived from `scan.progress` when a finished scan is
re-opened, so it survives a reload too. Since the runner also writes that warning into
the scan's stored warnings, it additionally shows up in the muted `scan.warnings` line —
two surfaces for the same fact, which is deliberate.

The "JS route candidates:" trigger is what makes the URI page fill in while the
crawl is still running; the post-crawl stage milestones are what make findings
appear as soon as nuclei / auth-diff / secret verification reach their end instead
of only on the terminal event. Those refreshes are **coalesced** (`scheduleRefresh`:
one per 4 s, one in-flight request, a trailing call), because the crawl emits a
route frame every few scripts and each refresh is the full scan payload plus a
paged URL query — re-reading on every frame is what stalled the dashboard against
the store's single connection. A terminal frame bypasses the window and refreshes
once immediately. Server restarts and page navigations re-derive
progress purely from `GET /api/scans/{id}` (`progress.pct` / `status`), so a
missed SSE event self-heals on the next paint.

A running scan whose stored progress has not moved for 10 minutes is **not** shown as
live: the history row appends `· no progress Nm` and the scan/URI pages render a notice
under the progress bar linking `/api/debug/goroutines` (`progressAgeMin`, `stallNotice`,
`STALL_MIN`). The status field alone is not liveness — a stop cannot reach a goroutine
stuck in a non-cooperative call, so `progress_at` is the honest signal.

## 6. Keyboard & UX plumbing

- **Ctrl/Cmd-K** — command palette (fuzzy jump to any scan).
- **T** — theme toggle; the header button `#theme-toggle` (`click` → `toggleTheme`)
  does the same thing, and both write `localStorage.theme` and flip
  `<html data-theme>` so the `[data-theme=dark]` palette takes over.
- **N / H / /** — new scan, history, focus URI search.
- **?** — shortcut help overlay (`showShortcutHelp` focuses `#close-shortcut-help`);
  it closes via **Esc**, a click on the overlay backdrop, or the Close button.
  `Esc` also closes the palette and the replay modal — all wired into the same
  `keydown` case.
- **Shift-click** — a per-row `Replay ↗` button opens the replay dialog aimed at
  that one row instead of sending immediately; the modifier is read off the click
  event, so no extra state is kept.
- `showToast(msg, type)` — `#toast-container` aria-live feedback for every
  mutation above; types in use are `info`, `error` and `ok` (successful clipboard
  copies). The replay dialog is a manually built `.modal-backdrop`/`.modal` pair
  appended to `document.body`, not a `<dialog>` — one listener set, removed with
  the node on close.
- Chrome listeners (`#theme-toggle`, `#close-shortcut-help`, the overlay backdrop)
  are attached **once** at IIFE scope, next to the document-level delegated
  listeners — they are part of `index.html`, so they survive every `#app` re-paint.

## 7. What the UI deliberately does not do

- No API traffic beyond loopback: exports/replays/links are the only
  cross-origin-ish actions, and replay is loopback-validated server-side.
- The one **non-loopback request the page itself makes** is the Google Fonts
  stylesheet in `index.html` (Inter + JetBrains Mono). Offline it simply falls back
  to the system stack `styles.css` declares, so the dashboard stays fully usable —
  but it does mean the browser may contact `fonts.googleapis.com`.
- `index.html` must stay free of **injected** remote code: an antivirus/proxy
  web-injection once shipped a `<script>` + stylesheet from a vendor domain
  (`gc.kis.v2.scr.kaspersky-labs.com`) into the served page — now removed. Such tags
  are re-added by the injector, so re-check `<head>` if the dashboard behaves oddly.
  Keep any new chrome self-contained (the favicon is an inline SVG data URI, fonts
  are the only external origin).
- No WebSocket: live progress rides SSE only; the JSONL stream is a server
  *page*, not a client connection. (The backend may *probe* a page-discovered
  WebSocket — `probe_websockets`, server-side and opt-in — but the browser never
  opens one.)
- No client-side persistence besides theme, `replayProxyUrl` and `state` — a
  reload refetches. Credentials entered in the form are never stored in the
  browser, and the API redacts `auth_config`/`secondary_auth` secrets
  (`***REDACTED***`) on every scan read, so a rendered page never shows a
  password it did not receive from the user.
- Notifications that must outlive a repaint are **not** toasts. A skipped stage
  (nuclei missing) is a `.scan-banner` above the tab strip, held on
  `state.scanWarnings` and re-derived from `scan.progress`; `showToast` stays for
  transient, one-shot feedback.
- **The policy file is operator-owned.** The browser never writes it implicitly:
  a GUI start sends one header and the runner auto-drafts server-side at live
  probing, while the only browser write is the explicit **Approve & write** on
  the Authorization tab. The agent has no write path at all (the Agent view's
  **Load policy** loads the file; it does not author it). `--pi-auto-policy`
  loads the file at startup, but that only loads it — it never authors it.
- **The Agent page is a local audit log plus chat.** It shows the loop's
  heartbeat and recorded events; the chat panel and Load/Arm controls are the
  operator's, and the agent itself cannot start anything beyond the gated
  scan start or extend its own window. Tool result bodies are never posted,
  so no secret value enters the Agent payload or UI.

## 8. Change checklist (adding UI for a new backend feature)

1. Render: add the control/table cells in the relevant `paint/render*` template
   (values via `esc()`; badges reuse `sev-*` classes).
2. Wire: add the listener in the same render function's wiring block
   (`?.addEventListener`). Two exceptions worth knowing, both used by the replay
   work: **row buttons that are re-rendered constantly** (per-row cURL/raw/replay
   actions, `copy-curl`, `copy-raw`, `replay-one`, `replay-url`,
   `verify-secrets-now`) are handled by **one delegated `document` listener** at
   IIFE scope, carrying the scan id and payload in `data-*` attributes; and
   **visibility toggles** (the secondary-auth block revealing itself when
   `auth_diff` is ticked) use a delegated `change` listener keyed off the input id.
3. Async writes that return the updated scan (schedule PATCH, verify-secrets)
   should `paintScan(res.scan)` in place rather than re-navigating, and toast the
   outcome — the scan page never needs a full reload after a successful mutation.
4. Build: changes are inert until `bash _start_serve.sh` rebuilds (`go:embed`).
5. Chrome (anything outside `#app` — header, overlays, toast container) belongs in
   `index.html`, with its listener attached once at IIFE scope; anything inside
   `#app` must be wired in the render function that paints it, because the next
   paint replaces those nodes. A **repaint-safe warning** (nuclei missing) goes in
   the render template too, driven from `state`, rather than appended imperatively.
6. New crawl-time toggles follow the `<button data-on>` + `wireCrawlToggle` pattern
   (add the id/label pair, then the field in the `POST /crawl` body). New URL
   columns render as a badge in the URI table's existing cell — e.g. `ws_status`
   beside the `source` value, `sev-critical` for the worst verdict.
7. Tests stay in the Go layer (contract_test.go); the SPA has no test harness —
   verify with `node --check cmd/serve/ui/app.js` and by reloading `/assets/app.js`.

## 9. Current state and remaining UI work (2026-10-23)

The precision/counting/parameter/source-map batch changed the **data shape**, not the SPA.
The dashboard was rebuilt and restarted with it; the views below already show the new
values where noted. Nothing here required an `app.js` change.

### Already visible without a UI change

- **Parameters tab** — the skeleton string now carries the request content type for body
  params (`POST /api/v1/orders [application/json] {…}`), and the tab renders `p.skeleton`
  exactly as before.
- **Signals** — header findings are now one row per `(kind, host, evidence)`, so the
  Estate-wide/Findings/Hygiene/Changes counts drop to facts without a template change.
- **Secrets** — publishable Stripe/Mapbox/GA4 values are suppressed at ingestion and the
  suppressed count is persisted as a scan warning (`suppressed N public-by-design
  value(s)`); the existing warnings panel shows that line.
- **History / scan pages** — `progress_at` and the `· no progress Nm` indicator are
  unchanged (earlier latency batch).
- **TLS tab** — shows `JA4S (wire)`, `Client config hash (not JA3)`, `ServerHello hash`
  and `ECH: advertised / not advertised`; rows written before the honest rename are folded
  on read, so an old scan still displays its values under the new labels.

### Available in the API, not yet surfaced

- ~~`bound`/`value_kind`/`occurrences` in the Parameters table~~ — **surfaced**: the
  Parameters tab carries Bound/Unbound chips (`data-pbound`), value-kind chips
  (`data-pkind`) and a Places column (`occurrences`), all client-side over
  `/params?all=1`; §3 documents them. `content_type` rides the skeleton string.
- ~~Source-map names and module bindings~~ — **surfaced** (§3.105): the scan page's
  **Modules** tab lazy-loads `/source-names` (identifiers grouped by map) and
  `/module-exports` (symbol → defined in → module → imported by) through the §3.66
  `rowsCache` pattern. Still unsurfaced: neither feeds the triage UI yet — the
  bindings are the data the triage pipeline can consume next.

### Remaining UI work from the plan

- **Wave 4** will need views for framework-conditional config-probe results, archived
  bundles, GraphQL/APQ, agentic well-known files, DOM-XSS candidates and GitHub
  code-search results. The TLS tab now shows JA4S and honestly named hashes (§3.81), so
  the old “JA3” label note no longer applies.
- **Wave 5** may need a verifier-status column in the Secrets tab for the table-driven
  verifier batch. The verdict pill is unchanged: `verify_detail` is shown verbatim,
  including “inconclusive (failure body unpinned)”, and is never rendered as dead.
- **Wave 6** (WAL readers) shipped in §3.94; it is backend-only and changes no UI
  behaviour.
- **Wave 7** is operator-only; if the anonymous BAC sweep or a second identity is exposed
  in the UI, it belongs in the scan page's Authorization/Replay area, not the Agent page.

### Verification for this batch

The scoped Go suites and the cgo AST tests are green. After any future UI change, run
`node --check cmd/serve/ui/app.js`, `node harness/tests/dashboard-smoke.mjs`, and the
stress rig (`harness/tests/stress/stress_ui.mjs`) — and rebuild/restart, because the UI is
embedded at build time.

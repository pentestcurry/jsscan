# Loop notes — upstox.com scan verify/fix cycle

Started: 2026-12-06 (loop: start scan → note what's broken → fix → re-run → repeat).
Scope rule: JS-scanner UI + scan flow only in fixes; VAPT/netprobe backend untouched.
Target: upstox.com (operator-named). Seeded-store probes only for GUI gates;
the upstox run itself is the operator's live target via the local dashboard server.

## Iteration 0 — pre-flight (before any scan start)

### N-0 (BLOCKER, pre-existing data loss): live store lost all scan rows
- Symptom: `GET /api/scans` → `[]`; History GUI (minutes earlier, old binary)
  showed 79 scans. Direct sqlite (mode=ro): integrity ok, WAL mode,
  `scans=0`, `scan_hosts=0`, `scan_names=0`.
- Survivors in same file: `scan_urls=46` (one orphan scan_id
  `b2b0ff0219704ef45b1c92a039a5d3c0`), `scan_secrets=4` (same id),
  `scan_params=10` (same id), `scan_findings=391` (orphan
  `3d1d9a2c57fa5bc9ab398c9c6c769c43`), `engagements=14`, `net_runs=47`,
  `agent_events=189`, `vdp_records=9`.
- Freelist: 222,905 / 226,288 pages free (~98%) on an 884 MB file —
  signature of MASS DELETE + VACUUM (or file replacement from a
  mostly-empty copy then vacuum). No `.backup`, no `~/jsscan-data`
  copy, `data/backups/` does not exist.
- Forensic copy preserved: `data/forensics-20261206/` (db+wal+shm, sha256 in shell log).
- NOT yet determined: who/what deleted the rows (candidates: an earlier
  session's cleanup, a store-open migration bug, manual sqlite ops).
  Do NOT start the upstox scan into this store until recovery options
  are assessed — a new scan would mix with orphans and mask the loss.
- Next checks queued:
  1. WAL-only recovery: copy db+wal aside, checkpoint into the copy,
     recount (are scans rows only in WAL frames not yet applied to
     the main file view? — python ro-mode already reads WAL, so likely
     truly gone; confirm formally).
  2. Freelist carving: sqlite `.recover` / lost-and-found on the
     forensic copy (note: `lost_and_found` table exists — check it).
  3. `lost_and_found`, `scan_findings` orphan provenance (which scan
     did 3d1d9a… belong to? maybe recoverable domain/status context).
  4. Any other estate copies: exports in data/exports? pi-agent.log
     hints? (checked: only small test DBs scan-live*.db.)

### Positive pre-flight signals
- Live server (fixed binary, build `59abf2cf1c7d`) healthy: WAL +
  reader pool on, `/api/health` ok, `/api/build` ok.
- CSS fixes from GUI audit are live in served bytes (0 mojibake,
  proper triangles, no negative-margin labels).

## Recovery assessment (forensic copy only)
- WAL checkpoint-in-copy: `wal_checkpoint(TRUNCATE)` → scans still 0.
  Rows are not hiding in the WAL; they were deleted + vacuumed.
- `lost_and_found` holds 46,819 carved rows across 39 scan_ids.
  Shapes: nfield=3 (20,017) = `scan_names` (scan_id, name, sources) —
  e.g. `cfd6bab…` upstox names intact; nfield=19 (1,009) =
  `scan_hosts` fragments (2 scan_ids only); nfield=2 (14,136),
  5 (7,658), 4 (1,516), 7 (1,245), 9 (1,238) = other tables/indexes.
  NO carved `scans` parent rows (17-col) found in top shapes.
- Live child orphans remain: urls/secrets/params for `b2b0ff…`,
  findings for `3d1d9a…` (391, upstox checkpoint hosts).
- Recovery options:
  A) Rebuild parents from carved children + known History metadata
     (id/domain/status/created_at were visible in GUI/API earlier)
     — partial, lossy (options_json/enum_json etc. unrecoverable).
  B) Accept loss; fresh upstox scan becomes the new baseline
     (this loop's run) — simplest, honest.
  C) Freelist raw carving beyond `.recover` (strings on freed pages)
     — diminishing returns, high effort.
- DECISION (operator, 2026-12-06): **B** — accept loss; fresh upstox
  scan is the new baseline. Forensic copy preserved regardless.
  Live store will now accumulate the new run alongside orphan
  child rows (harmless: no FK enforcement expected; verify on read).

## Fixes applied this iteration
- N-0 disposition: B chosen; no store mutation beyond the new scan
  itself. Root cause of the wipe remains undetermined (no bulk
  delete/vacuum path in store code; logs silent) — flagged as
  residual risk: take a `.backup` before any future store surgery.

## Scan runs
- Iteration 1: `scan-1796551874521229757` (upstox.com, live+auto_crawl,
  stall_pages=10). Enumerated 301 names (6,606 candidates), probed
  301 hosts (104 alive), crawled 296 URLs + 2,920 route rows +
  164 secrets shown in GUI, then **stopped at the stall gate**
  (10 consecutive pages, no new findings) — by-design self-stop,
  partial data kept. No stage errors; warnings=[].

### N-1 (GUI/backend mismatch): stall-stop presented as unexplained error, no Resume
- Backend (`pipeline.rs:938-943,1194-1202`): stall outcome logs to
  stderr only; persisted status = Stopped with error
  `"stopped — partial crawl kept"`, `stopped_stage="crawling"`,
  no warning naming the stall gate.
- GUI (`ScanView.svelte:81`): `canResume` explicitly excludes
  `stopped_stage === 'crawling'` → no Resume button, even though
  backend resume-from-crawl is implemented + tested
  (`app.rs:1688 resume_from_crawl_skips_enum_and_live_probe`) and
  UriView's crawl-resume allows it. Operator dead-end on the
  primary scan page.
- GUI duplicate: progress message AND error field both render
  `"stopped — partial crawl kept"` (two lines, screenshot).
- Fix plan (Task 9): backend persists stall reason as a warning +
  clearer stop message including stall_pages; ScanView allows
  Resume for crawling-stopped scans and dedupes identical
  progress/error text. Then resume THIS scan and re-run to
  completion (stall gate may re-fire — that is correct behavior,
  now explained + resumable).

### Resolution (Task 9, SDD-reviewed)
- Backend: stall-stop persists warning
  `crawl: stopped after 10 consecutive pages with no new findings
  (stall_pages=10)` via existing warnings path; stopped message
  quotes it. Status/stage frozen; non-stall message byte-identical
  (now test-locked, incl. new network-free cancel-token test).
- GUI: ScanView + UriView allow Resume for crawling-stopped scans
  and dedupe identical progress/error lines (single stop line).
- Live verification: scan resumed 296→339 pages, re-stalled at the
  gate — now explained in warnings/error and resumable again.
  Stall re-fire is correct gate behavior, not a hang/crash.
- Next loop iteration: watch whether repeated resume cycles keep
  making progress (new pages/secrets) or truly exhausted; check
  Secrets/Params tabs + URI lane on the resumed data in browser.

### Iteration 2 — deferred-minor sweep (operator: "out of scope why it not being done?")
Fair challenge: only VAPT was genuinely off-limits; the rest was my own
deferral. Audited all 14 deferred ledger items against current code —
12 were already closed by later tasks (verified by file:line). Two were
real and are now fixed:
- **N-2**: `scan-events.ts` scheduled-refresh gate had no generation
  counter, so an in-flight refresh from a discarded subscription could
  toast after an A→B→A bounce (the hash matches A again, defeating the
  id/view-only check). Added `subscriptionGen` + `stillCurrent()`; all
  five gates now require generation AND view. Probe shows stale A
  refresh silent, current failure still toasts.
- **N-3 (worse than "cosmetic")**: warning persistence used
  `store.warnings(id).unwrap_or_default()` then wrote the result back —
  a READ failure would have replaced the stored list with the stage's
  one new warning, ERASING earlier stage warnings. New
  `append_warnings()` returns without writing on read failure, dedupes
  by exact text, and logs write failures. 5 call sites, 3 unit tests.
Gates: runner 92/92, server 187/187, svelte-check 0/0, seeded smoke,
flow audit, Task 8 probe, Task 8b probe all PASS; live :8080 healthy.

### Iteration 3 — live upstox scan, three broken flows found and fixed

Scan 1 = `scan-1796559156437798107` (stall_pages=40), launched through the
GUI form. Scan 2 = `scan-1796560394659065096` (stall_pages=25), launched
after the fixes. Both completed with real data.

**B-1 (critical, silent): every server restart after a rebuild was a no-op.**
`restart8080.sh` started a second process; the old one still held `:8080`,
so the new one died with `Error: Os { code: 98, AddrInUse }` and the log
just happened to still answer health from the OLD binary. Evidence: server
PID start 16:41 vs binary mtime 17:32 — the "restarted" server was 51 min
older than the code. Every previous "verified on the live server" claim in
this loop was verified against a stale process. Fixed with
`restart8080-hard.sh`: kill every jsscan-server PID, wait for the port,
start, then assert zero `AddrInUse` in the log. NOTE: `/api/build` hashes
only `app.js`/`index.html`/`styles.css`, so a Rust-only change does not
move the stamp — process start time is the reliable check, not the stamp.

**B-2 (real data bug): every crawled `.js` was stored as `kind='page'`.**
`pipeline.rs` computed `javascript` only *after* `store_url(...)`, and
`store_url` hardcodes `"page"`. So for upstox: 317 `.js` URLs, `kind='js'`
count 0, `url_scope.js_in_scope` 0 — while the scanner was happily parsing
hundreds of bundles. Consequences: the URI tab's `js` filter matched
nothing (server predicate is `lower(kind)='js'`) and the "JS in scope"
number was a lie. Fix: compute `javascript` first, `store_url_as(..., kind)`
with `js`/`page`. Regression test
`a_crawled_script_is_stored_with_kind_js_not_page`. Proof on scan 2:
`js_in_scope` 0 → **252**, `?filter=js` returns rows, GUI click on the `js`
chip shows **252 rows** with correct pagination and no page errors.

**B-3 (cosmetic, UX): status and stage disagree in the live view.**
While enumerating, `status` says `enumerating` but `progress.stage` says
`crawling` with "crawling 1 in-scope host(s)"; during the probe→crawl
handoff, status says `crawling` while stage says `probing`. The GUI header
renders one and the progress line renders the other, so the user sees a
contradiction. Both come from the same runner, so this is a label/ordering
question, not data loss — logged, not changed (backend stage names are
frozen by the parity contract).

**Not bugs (probe artefacts, corrected here):** `GET /api/scans/{id}` has
no `hosts` field at all (hosts live on `/hosts` and in `host_summary`), so
the "hosts: 0" readings were my probe reading a key that does not exist.
`/history` renders cards, not a table, so a `table tbody tr` count of 0 is
expected.

**Flow walk on scan 1 (stale binary): all 8 lanes rendered with data, no
page errors, nothing stuck**: overview/hosts 310 rows, urls 3624, signals
400, tls/nuclei/authdiff correctly empty (those stages were not enabled).

Open item for the next pass: the stall gate stops a healthy crawl. Upstox
re-stalls at 25–40 consecutive pages with no *new findings* even while
still discovering, and each resume re-stalls. Worth checking whether the
counter should measure new URLs rather than new findings.

### Iteration 4 — finishing the open items (with the corrections that mattered)

**N-4 FIXED (real bug, confirmed against Go): `kind='js'` was never written
for crawled scripts.** `pipeline.rs` computed `javascript` *after*
`store_url(...)` and `store_url` hardcodes `"page"`, so every bundle was
labelled a page: `kind='js'` count 0, `js_in_scope` 0, URI `js` filter always
empty. Fixed by deciding the kind first and calling `store_url_as(..., kind)`.
Proof on a live upstox scan: `js_in_scope` 0 → **325**, `crawl.counts.js` 325,
URI `?filter=js` returns rows, GUI `js` chip renders them. Regression test
`a_crawled_script_is_stored_with_kind_js_not_page`.

**N-5 FIXED: enumeration emitted no progress for its whole duration**
(measured 186 s of a stale "crawling 1 in-scope host(s)" line). Cause:
`tools::run_selected` joins workers in spawn order, so results only appear
when the slowest tool exits. Added `run_selected_streaming`, which reports
each tool through a callback as it lands; pipeline now emits an
`enumerating` frame per tool and opens the scan in the `enumerating` stage
instead of falsely claiming `crawling`. Proof from a live run:
`assetfinder 19:37:20 → knockpy 19:37:36 → findomain 19:37:49 →
subfinder-json 19:37:57 → fierce 19:38:25`, then probing.

**N-6 FIXED: the stall predicate was inverted.** It read
`seen_bodies.insert(..) && (deltas)`; `HashSet::insert` returns true for a
body seen for the **first** time, so a productive page answered false and
counted as empty — the opposite of its own comment. Now `produced =
secrets_delta || route_delta || param_delta`, matching Go
(crawl.go:1600-1640). Two tests pin both directions:
`the_stall_gate_credits_a_page_that_yields_findings` and
`the_stall_gate_still_stops_a_crawl_that_cannot_produce_anything`.

**N-7 FIXED: config probes now exempt from the stall counter.** Go skips
`isProbeSource` entries (crawl.go:1626-1632) so a run of deliberate guesses
cannot trip the gate. The port's engine never saw an item's source; `Message`
now carries it and `note_visit` takes `is_probe`. Note: the port does not
currently enqueue config probes at all, so this is parity-by-construction and
future-proofing rather than a behaviour change today.

**N-8 RESTART WAS SILENTLY FAILING — the biggest process bug of the loop.**
`nohup ./target/release/jsscan-server ... &` from a WSL shell dies when the
step ends, and the previous `restart8080.sh` left the old process holding
`:8080`, so a new binary died with `Error: Os { code: 98, AddrInUse }` while
health still answered from the **old** process. Evidence: server start 16:41
vs binary mtime 17:32. Fixes: `restart8080-hard.sh` kills every
`jsscan-server`, waits for the port, and asserts zero `AddrInUse`; and
`restart8080-detached.sh` uses `setsid nohup ... < /dev/null & disown` so the
server survives its launching shell. Also note `/api/build` hashes only
`app.js`/`index.html`/`styles.css`, so a Rust-only change does not move the
stamp — compare process start time against binary mtime, not the stamp.

**Warnings could be ERASED — fixed.** Every warning site did
`store.warnings(id).unwrap_or_default()` then wrote the result back, so a
**read** failure would replace the stored list with just the new item. Now
`append_warnings()` (crate-level, used by pipeline/stages/live) returns
without writing on read error, dedupes by exact text, and logs write
failures. Three tests.

#### Correction to the "stall gate stops a healthy crawl" claim above

That earlier note was half wrong, and the evidence is worth keeping:

- A run with the gate effectively off produced **4,450 URLs / 388 fetches**;
  the run in the same session produced 463. Same target, same code — the
  difference was enumeration yield, not the gate. Discovery is not regressed.
- Non-200 fetches in the stopped runs were only 5 (404/503/530) of 63 pages,
  so failed fetches are **not** what trips it.
- 20 of the 33 visits were **bare host roots** (`https://<host>/`) from
  enumeration, all queued at `priority: 20, depth: 0`, so they drain as one
  indistinguishable block and 10–20 of them can consume the whole streak
  before any application page is reached.
- Both the pre-existing 4,062-URL scan and my runs report the **same**
  `stopped after N consecutive pages with no new findings` warning, and Go
  applies the identical rule. So the gate behaviour is faithful; what differs
  is how much a single pass finds before the gate closes.
- **Old vs new `page` counts are not comparable**: before N-4 every crawled
  script was counted as a `page` (old scan: `page: 339`), so the new
  `page: 63 / js: 325` split is the same work under correct labels, not a
  smaller crawl.

Consequence worth flagging to the operator rather than silently "fixing":
a full upstox pass is meant to be reached by **resuming** (the scan exposes
Resume; each pass continues the captured frontier). Deepening one pass is a
design change, not a bug fix, so it is left as an explicit open question:
should aggregate roots be deprioritised/merged, or should the streak measure
new *URLs* as well as findings?

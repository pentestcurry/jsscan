# Plan — finish the remaining roadmap + fix known code weaknesses

*Approved 2026-10-23. Working copy of the execution plan; status column is updated
as passes complete. The authoritative per-batch history remains
`docs/PROJECT-CHANGELOG.md` (§3.79+); `docs/STATE-OF-PLAY.md` stays the "what is
true now" page and is refreshed at the end (Pass E).*

## Goal

Improve the current code and finish the recommended/remaining roadmap items
(Waves 3.9–7, research round-2 shortlist, Tier A/B/E/F items from
`docs/STATE-OF-PLAY.md`), in an order that burns the fewest tokens.

## Token-efficiency strategy

1. **Package-batched passes** (A: small-package fixes · B: secrets only ·
   C: crawl+platform+UI · D: expensive optional items) — each big file is read and
   edited once per pass, not once per feature.
2. **No refactors that add no coverage** — the 43 working verifier switch cases
   stay put; only *new* providers use the new `[]Check` table.
3. Scoped `CGO_ENABLED=0 go test ./internal/<pkg>/...` during work; the full
   CGO-free suite runs once per pass. The cgo/`-tags integration` suites are
   WSL-only (they OOM on Windows) and stay with the operator.
4. One commit per pass = bisect point, no re-verification loops.
5. Operator-blocked items are documented as skipped, not researched.
6. Speculative items are sequenced last so they can be cut without touching
   earlier work.

## Verified starting state (greps, 2026-10-23)

- 120 detector types / 43 verifiers / 165 bench rows (floors 0.85/0.90 hold).
- Config probe = 39 unconditional paths (`configProbePaths`,
  `internal/crawl/config_probe.go:8`); caps 40/host, 600/run.
- No E1 detectors (deepseek/cohere/vercel/mistral), no OpenAI `sk-admin-` branch.
- `staticPrefixRe` still discards Wayback bodies (`internal/evidence/wayback.go:23`).
- Stored "JA3" was `computeJA3` = SHA-256 over hardcoded local lists
  (`internal/tls/tls.go`) — fixed in Pass A1.
- `scan_module_exports` exists with **zero** store methods
  (`internal/platform/store_migrate.go:287`) — Wave 3.9 input.
- No APQ probe, no agentic well-known paths.
- Research-22's OPTIONS verb harvest is already shipped (§3.74 `probeRoute`
  verbless arm) — only its remaining pieces are planned.

---

## Pass 0 — baseline + housekeeping — **DONE**

- [x] `CGO_ENABLED=0 go vet ./...` + `go test ./...` green baseline
      (23 packages; fixed 2 Windows-only `internal/render` failures by skipping
      the `.sh` stub tests there — Windows cannot exec a shell script).
- [x] Audit `git status` for `data/` leakage — clean; `.zcode/` gitignored.
- [x] Commit the uncommitted §3.73–3.78 batch as one commit (86 files,
      7,136 insertions) — the README housekeeping note asked for it; bisect
      point for everything below.

## Pass A — cheap correctness fixes (highest value per line)

- [x] **A1. TLS honesty (research 25)** — DONE, commit `86b4959`:
      `computeJA3` → `clientConfigFingerprint`, `computeJA3S` →
      `serverHelloFingerprint`, 4 mislabelled IANA extension numbers fixed
      (0x0016 encrypt_then_mac, 0x0017 extended_master_secret, 0x0018
      signed_certificate_timestamp, 0x0023 session_ticket), honest doc comments,
      tests renamed. JSON keys `ja3`/`ja3s` unchanged for stored-row compat.
      Wire-derived JA4S/JA4X deliberately deferred (needs a recording
      `net.Conn`; FoxIO 1.1 patent note) — documented, not half-built.
- [x] **A2. TLS tab relabel in `cmd/serve/ui/app.js`** — DONE (§3.104): labels were
      already honest from §3.81; the `handshake_time` → `handshake_ms` field bug is
      fixed (with the old key as a fallback).
- [x] **A3. Wayback mimetype out of `Title`** — DONE (§3.104): `Title` stays empty,
      the mimetype travels in `Note` (`mimetype: …`); no migration.
- [x] **A4. Truncation warning** — DONE (§3.104): `fetch` returns the reason (1 MiB
      non-JS, 8 MiB JS/HTML, aggregate budget); the crawl warns per URL (first 10)
      plus a count.
- [x] **A5. Render button** on the scan page — DONE (§3.104): confirms the traffic,
      POSTs `/render`, reports warnings; smoke asserts its presence, never clicks it.
- [x] **A6. Verify Pass A** — DONE: `node --check`, full Windows + WSL cgo suites,
      dashboard rebuilt/restarted, smoke green (incl. the render-button check). No
      commit, per the session's no-commit instruction.

## Pass B — secrets catalogue E1 + Wave 5 verifier table — **DONE (uncommitted)**

- [x] **B1. E1 detectors** — DONE (§3.95): `deepseek_api_key`, `cohere_api_key`,
      `vercel_api_key` (rejects `prj_` ids), `mistral_api_key`, HuggingFace `api_org_`
      (`patterns_keyword.go`); OpenAI `sk-admin-`/`sk-svcacct-` and the Anthropic shape
      handled in `secrets.go`. Registry is now **131 types** (was 120); every new type
      carries validator + bench rows + pinned tests (`verify_e1_test.go`).
- [x] **B2. Table-driven verifier** — DONE (§3.86–§3.93, §3.98–§3.99): `verify_table.go`
      owns **43 of the 53 verifiable types** as `Check` rows (plain GET/HEAD, 403-success,
      URL-carried, allowlisted, `RequireOKTrue`, `FailureBody`, context-bound shapes).
      Okta (§3.98), Netlify (§3.99), Grafana (§3.91), PagerDuty/PostHog/CircleCI (§3.90),
      npm/Contentful measured bodies (§3.93). Decisive-invalid is a pinned provider error
      body, never a bare 401; webhooks/passwords stay no-verify. The ten off-table types
      are the deliberate special shapes (signed AWS, Slack POST body, Stripe/Twilio basic
      auth, Google parsing, Shopify host, Supabase JWT, `database_url` TCP).
- [x] **B3. Bookkeeping** — DONE: `verifiableTypes` 43 → 53; discipline maps updated;
      bench **165 → 191 rows** (106 true / 85 noise), floors 0.85/0.90 hold;
      `go test ./internal/secrets/...` green. Commit held with the batch.

## Pass C — crawl/probe growth + UI chips — **DONE (uncommitted)**

- [x] **C1. Config probe additions** — DONE (§3.80/§3.82): base is **47 paths**
      (39 config + 2 GraphQL + 6 agentic well-known files incl. `agent-card.json`,
      llms.txt); caps 64/host, 600/run.
- [x] **C2. Framework-conditional probe expansion** — DONE (§3.80 "fingerprint-selected
      config probe"): git/spring/frontend/devserver/graphql sets are scheduled only after
      the root response and only when `fingerprintHost` names the stack; a non-matching
      host's cost stays at the base 47.
- [x] **C3. GraphQL APQ probe** — DONE (§3.82): `graphqlTypenameProbe` /
      `graphqlAPQProbe` GET-first; introspection only after fingerprinting;
      `PersistedQueryNotFound` = APQ enabled; `IsGraphQLEndpoint` matches the path.
- [x] **C4. Research-22 active items** — DONE (§3.97): the `x-middleware-subrequest`
      probe is fingerprint-gated (Next.js hosts only, 401/403 routes, ≤10/run,
      GET-only) and the status-page three-way verdict lives in `classifyAuthDiff`
      ("same 2xx status-page body (not a BAC signal)").
- [x] **C5. Wave 3.9** — DONE (§3.79): `module_binding.go` (`ExtractModuleBindings` /
      `ResolveModuleBindings`, one hop, same-host), `store_module_exports.go`
      (`InsertModuleExports`/`ModuleExports`), `migrateModuleExportsPK`. No HTTP read
      endpoint yet (README_UI §9 records that honestly).
- [x] **C6. Params tab chips** — DONE (§3.96): Bound/Unbound chips (`data-pbound`),
      value-kind chips (`data-pkind`), Places column (`occurrences`).
- [x] **C7. Verify** — DONE: full Windows CGO-free suite green, `go vet` clean,
      dashboard smoke green against the live current build (render action + binding-chip
      paths exercised). Stress rig not re-run this session (no handler-shape change since
      its last green run).

## Pass D — expensive Wave-4 half — **DONE (uncommitted)**

- [x] **D1. Archived bundles** — DONE (§3.100–§3.101): CDX `collapse=digest`, mimetype
      filter, `ArchiveHTTPClient` (`jsscan-archive/1.0`, never the target client),
      25-capture / 8 MiB budgets, bodies through `AnalyzeJSBody`, `wayback-archive` rows.
      Scan option `archived_bundles`, **off by default** — the egress decision stays the
      operator's.
- [x] **D2. DOM-XSS canary feed** — DONE (§3.103): `POST /render {"canary":true}`
      fragment-canary feed, two distinct tokens in the same structural context,
      baseline collision check, `dom_flow` rows, cap 5 hosts, never executes a payload.
      Query-string/state feeds deliberately unshipped.
- [x] **D3. GitHub code-search seam** — DONE (§3.97): `internal/enum/github.go`,
      `JSSCAN_GITHUB_TOKEN` required, no token = no request + a note, one query per
      scan, only names under the scan domain.
- Beyond the plan, same day: §3.83 (four DOM-sink classes + nuclei defaults re-measured),
      §3.84 (DoH NXDOMAIN quorum + refreshable takeover DB), §3.85 (ECH from HTTPS RRs).

## Pass E — Wave 6 + docs refresh

- [x] **Wave 6 (WAL concurrent readers)** — SHIPPED, not deferred (§3.94): `readDB()`
      returns a separate `mode=ro`/`query_only` pool (4 conns) when WAL is on; heavy
      readers use it, writes/migrations stay on the single writer; TRUNCATE fallback
      keeps `locking_mode=EXCLUSIVE` with a nil reader. Pinned by `store_wal_test.go`.
- [x] Changelog §3.79–§3.104 written; STATE-OF-PLAY gap list corrected (archived bodies,
      render button, mimetype, last-verified line); README/README_UI housekeeping
      refreshed (params chips surfaced; source-names/module-bindings honestly listed as
      API-only).
- [x] Final full `CGO_ENABLED=0 go test ./...` (23 pkgs) + `go vet` — green.
- [ ] Operator: run the WSL cgo + `-tags integration` suites (they OOM on Windows) and
      `bash _collect_logs.sh` if you want the full log set.
- [ ] Operator: one commit for the §3.79–§3.104 batch (~96 files) — intentionally held.

---

## Explicitly not done (documented, not silently dropped)

| Item | Why |
| --- | --- |
| Wave 7 operator-only inputs (second identity for two-real-roles IDOR, archive scope decision, keyed passive DNS) | needs operator credentials/decisions |
| Wire-derived JA4 client hash / JA4X | needs a recording `net.Conn` design + FoxIO 1.1 licensing; its own future batch (JA4S from the wire shipped in §3.81) |
| SecretBench labelled corpus | gated on the dataset agreement |
| Webhook firing / password verification / credential chaining | policy-prohibited (STATE-OF-PLAY §4a) |
| Auth0, Firebase, Docker Hub verifier rows | need pinned token shapes/context, and their probes need introspection POSTs the read-only `Check` contract forbids |
| Porting the *remaining ten* verifier switch cases to `[]Check` | they are the deliberate special shapes (signed AWS, Slack POST, basic-auth, response parsing, TCP dial); forcing them in would break the table's invariants |
| Source-map names / module bindings HTTP read endpoints + views | data + store readers exist; no consumer yet — recorded in README_UI §9 |

## Verification cadence (every pass)

Scoped package tests during work → full `CGO_ENABLED=0 go test ./...` +
`go vet` at pass end → `node --check` + dashboard smoke + stress rig for any
UI/handler change (UI is embedded at build time — rebuild before smoke) →
changelog entry → one commit.

## Progress log

| Date | What |
| --- | --- |
| 2026-10-23 | Pass 0 done (baseline green, 86-file batch committed); A1 done (`86b4959`); this file created |
| 2026-10-23 | Passes A2–E implemented (changelog §3.79–§3.104): E1 + verifier table (131 types / 53 verifiable / 191 bench), config-probe sets + APQ + agentic paths, research-22 probes, module binding, params chips, archived bundles, canary feed, GitHub source, WAL reader pool. Windows CGO-free suite + vet + dashboard smoke green; tree left uncommitted by instruction |
| 2026-10-24 | Verification sweep: every B/C/D item confirmed in code; three stale doc spots fixed (STATE-OF-PLAY §2.4/§2.5 + last-verified line, README housekeeping, README_UI §9); plan.md statuses reconciled with changelog §3.79–§3.104. Remaining: operator runs the WSL cgo/`-tags integration` suites and makes the batch commit |
| 2026-10-24 | **§3.105 gap-closer batch**: (1) the create/read sweep — two-real-roles IDOR evidence via a real created object (bounded 10, verified write verbs only, wall-aware, coverage fields + warning line); (2) `GET /source-names` + `/module-exports` endpoints (§3.60 404 rule) and the scan page's **Modules** tab (lazy `rowsCache`); (3) docs (changelog §3.105, README API table, README_UI §9, AGENTS.md block). Tests: 5 new sweep tests + endpoint test, full CGO-free suite green, vet clean |
| 2026-10-24 | **§3.106 dashboard-scale batch**: shell drops `hosts`+`names` arrays (carries `host_summary`+`name_count`), new `/hosts` + `/names` endpoints, Hosts/TLS tabs lazy-load through `rowsCache`, Hosts/Params/Secrets tabs render-cap at 500 with Show-all. Measured on the live store copy: worst scan-open **27 KB / 33 ms** across all 58 scans (was 11.0 MB / 0.61 s at §3.66); the 4 s SSE refresh reads the small shell by construction. Stress API 115/115, UI 199/199, smoke green on real data |
| 2026-10-24 | **§3.107 quality-loop batch**: `field-precision.py` (sample → label → per-type field precision, first run already surfaced visible noise); `triage dossier` + `triage record` (per-type field report; labelled rows into the bench corpus, duplicate-guarded); Secrets-tab Type telemetry (client-side, no fetch); `_start_serve.sh` pre-restart snapshot (backup+integrity+sha256, keep-10); URI-page watch baseline measured (worst cold 0.33 s, warm 15–70 ms — no work warranted). Held: DOM query/state canary feed (AGENTS.md operator gate); Auth0/Firebase/DockerHub verifier rows (need real token samples) |
| 2026-10-26 | **§3.109 write-path batch**: flush is one transaction (per-kind fallback preserves §3.67 semantics; 2 new pins), batch 100→500, JSSCAN_DATA ext4 lever in _start_serve.sh. Diagnosed live: 5 tx/flush × 9p WAL round-trips serialised the crawl behind the mutex; liveness confirmed (691 URL rows/min). Suite 24/0 green. |
| 2026-10-24 | **§3.108 hypothesis loop, iteration 1**: H5 (obfuscated values hide credentials) tested against the real store — 27,083 distinct values, 22,156 base64-shaped, 285 printable decodes, **zero credential-shaped, nested level empty** → REJECTED, no detector shipped; instrument kept as `harness/tools/obfuscation-yield.py` with the result in its header; negative result recorded in research/TODO. Next loop candidates need operator input (H1 toggle, H3 PAT, H4 scope decision) or a new target (H2 .git miner) |

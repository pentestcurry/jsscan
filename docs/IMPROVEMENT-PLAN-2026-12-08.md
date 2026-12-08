# Improvement plan — 2026-12-08

Scope: the whole `jsscan` workspace **except the VAPT module** (on hold). Ordered so each
phase leaves the tool usable, tested and committed. Every behaviour change ships a pinned
test; every batch updates this log and `docs/PROJECT-CHANGELOG.md`.

## Success measures

| Goal | Baseline (measured 2026-12-08) | Target |
| --- | ---: | ---: |
| Store file size | 926.9 MB (96.4% free pages) | < 100 MB |
| WAL size | 224 MB | < 16 MB steady |
| `/api/tools` warm | 149–569 ms | < 20 ms |
| URL page (50 rows) | 1.02 MB | < 250 KB or an explicit per-host cap |
| Replay without store | process abort | clean 404 |
| Crawl rate limiting | not wired | token bucket + penalties |
| WebSocket discovery | absent in Rust | `ws-discovery` rows + opt-in probe |

## Ground rules

- Keep: loopback-only, GET/HEAD/OPTIONS at unfingerprinted endpoints, no secret masking,
  traffic-monotonic scope, netguard pinning, no new dependencies without asking.
- Do not touch `crates/jsscan-netvapt/`, `netprobe/` or engagement code.
- The user runs scans; no scan starts without an authorised target and an explicit ask.
- One phase = one reviewable commit batch. Gates: `cargo fmt --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`,
  `scripts/smoke.sh`, dashboard smoke / stress rig where relevant.

---

## Phase 0 — Protect the work and establish truth (day 0)

- [x] 0.1 Working tree committed on `improvement-2026-12-08` in five batches
      (Rust tree + UI, docs, research/knowledge, harness/scripts, workspace
      tooling). `plan.txt` was left untracked on purpose.
- [x] 0.2 Baseline measurements recorded in this document.
- [x] 0.3 Doc truth: `AGENTS.md` opens with the Rust-only current state;
      `README_UI.md` was rewritten around the Svelte/Vite UI and its real
      router, stores and endpoint map.
- [x] 0.4 Green the non-code gates: CI workflow cleanup and the knowledge manifest
      regeneration (see Phase 6).

## Phase 1 — Storage and runtime performance

- [x] 1.1a `/api/tools` TTL cache (600 s, `?refresh=1`) in `jsscan-server`.
- [x] 1.1b `journal_size_limit = 64 MiB` set in the WAL pragma path and pinned by
      `the_wal_has_a_size_limit` (store 66 tests).
- [x] 1.1c Startup `wal_checkpoint(TRUNCATE)` with a 250 ms bounded wait (so a second
      process cannot delay a CLI for the writer timeout), a logged `busy` answer, and
      the reader pool opened only afterwards. Pinned by the leftover-WAL recovery test,
      which now also asserts the WAL is truncated after a clean open.
- [x] 1.2a Compacted copy built while the server ran: `VACUUM INTO` took 3.8 s and wrote
      **30 MB** (from 926.9 MB); `integrity_check` ok and `jsscan-parity store-diff` says
      **no differences**. Copy: `/home/kali/jsscan-data/scans-compact-20261208.db`.
- [x] 1.2b Swap and relocate: server stopped, a fresh copy rebuilt from the quiescent
      store (3.6 s, 30 MB), `integrity_check` ok and `store-diff` no differences, file
      0600 in a 0700 dir, dashboard restarted with `JSSCAN_DATA=/home/kali/jsscan-data`.
      The old DrvFS store (927 MB + 224 MB WAL) is untouched. New WAL after start: 25 KB.
      `/api/scans` went from 108–236 ms to **8.7 ms**; a scan shell is 16.6 ms.
- [x] 1.3a URL page: `max_urls_per_host` (API default 200, `per_host=` overrides, 0
      disables) with `host_totals` and `truncated_hosts` in the payload, so a cut
      host is visible. Store 67 + 30 integration rows, server 199.
- [ ] 1.3b UI: render the truncation notice and a per-host expand (the Svelte
      `UriView`; needs a UI rebuild).
- [x] 1.4 Agent tools push filters and `LIMIT` into SQL:
      `load_secrets_limited` (type/severity/q + honest stored/matched counts)
      and `load_params_limited` (host/type + offset/limit). Store 67,
      harnesspolicy 27.
- [x] 1.5 Overlapping agent chats serialised by a turn lock; pin:
      `a_second_chat_turn_waits_for_the_first` (server 199 tests).
- [x] 1.6 `PRAGMA user_version` fast path: **declined by measurement.** A full
      open + migration + status query on the 30 MB ext4 store is 93 ms warm; the
      risk of a stale version hiding a schema change outweighs that.

## Phase 2 — Crash and safety fixes

- [x] 2.1 Replay route: no `expect("store checked")`; clean 404 + test.
- [x] 2.2 Request body cap (4 MiB → 413) + socket test.
- [x] 2.3 Cookie expiry: `Max-Age`/`Expires` parsed, expired cookies not sent.
- [x] 2.4 Evidence archive byte budget enforced; one body limit (25).
- [x] 2.5 Live counts include `alive_restricted` and `wildcard_clone`.
- [x] 2.6 UTF-8-safe secret chunking.
- [x] 2.7 Okta/PostHog/Grafana context host pinning.
- [x] 2.8 Brute shuffle seeded (clock/pid, or explicit `seed`).
- [x] 2.9 Unknown VDP dump mtime is stale, not fresh.
- [x] 2.10 UI manifest test checks both directions.
- [ ] 2.11 Parked with VAPT: netvapt segment-claim leak; unpruned VAPT process state.

## Phase 3 — Crawl parity and politeness

- [x] 3.1 Wired `jsscan-net`'s `MultiLimiter` into the crawl through
      `jsscan-crawl::pacing::Pacer` (Go's 100 ms default recovered from history):
      FIFO per-host waits, `429` penalty with capped delta-seconds `Retry-After`, a
      first `403`-after-`200` penalty persisted as a `waf` finding, and one
      WAF-vendor halving per host. Pins: 5 pacer tests; runner 105 and crawl 236
      suites green.
- [x] 3.2a WebSocket discovery: `WebSocket`/`EventSource`/socket.io calls and bare
      `ws(s)://` literals become candidates; http(s) arguments are normalised to
      ws(s); the runner stores them as `ws-discovery` route rows, unverified, and
      the route verifier already skips that source. jsparse 16/16, runner routes 4/4.
- [x] 3.2b The opt-in upgrade-only handshake probe: `jsscan-crawl::realtime`
      (one guarded upgrade, no frames, 101/401-403/other/TLS mapped to
      `connected`/`auth_required`/`refused`/`tls_error`), the stored
      `probe_websockets` switch read back in the runner, a 100-endpoint cap, and
      `scan_urls.ws_status` written through the pinned store update. Pins: 4
      realtime tests + the runner stage test (runner 107).
- [ ] 3.3 Commit and document the untracked `route_verify.rs`; pin GET/HEAD/OPTIONS and
      soft-404 behaviour.
- [ ] 3.4 End-to-end fetch/TLS test with a local rustls fixture.
- [x] 3.5 Feed source-map `names[]` into the label pass: `apply_source_names`
      promotes/demotes the two label-owned families using the nearest original
      identifier in the context window. Pin:
      `a_source_map_original_labels_a_hit_the_ast_left_unnamed`.

## Phase 4 — Detection yield and precision

- [x] 4.1 Config-probe credential paths: the sets already existed (git, spring, frontend,
      devserver, ci, nextjs, graphql). The budget was still 64, below base 47 + sets 70 =
      117, so a matched host lost the tail of its set. Per-host cap is now 128 (run cap
      stays 600) with a test asserting every conditional path survives.
- [x] 4.2a Ingest AST enrichment restored: `ast_sink_type` and the property-path
      symbol are written at both `SecretRow` construction sites (the window
      classifier was ported but never called). Runner 108.
- [x] 4.2b The binding-name pass is wired: `jsscan-jsparse::walk::extract_labels`
      reads declarator and object-property names, and the crawl's `scan_js_body`
      feeds them to `extract_with_labels` for `.js`/`.mjs` bodies. A
      `masterKey`-named entropy value now becomes `labelled_credential`.
      jsparse 17, crawl scan 4, runner stages 5.
- [x] 4.3a Public-by-design deny shapes: Twilio Account SID, New Relic browser
      key, GA4 measurement id, Google OAuth client id (the secret stays detectable).
- [ ] 4.3b Id-not-secret allowlist (gitleaks stopwords / `is_likely_id_string`).
- [x] 4.4 Verifier coverage: Mistral and Cohere added on their documented
      `GET /v1/models` endpoints with unpinned 401 bodies, doc URLs and a pinned
      probe test (`VERIFIABLE` 65). Further providers need pinned samples or
      POST exchanges the read-only contract forbids.
- [ ] 4.5 Bench discipline for every new detector (validator + bench row + positive and
      near-miss test); keep the 0.85/0.90 floors.
- [ ] 4.6 Field precision with operator labels (`harness/tools/field-precision.py`).

## Phase 5 — Verification and parity debt

- [ ] 5.1 JA4S against a recorded ServerHello fixture.
- [x] 5.2 Audited: fixture tests already cover evidence collect/verify (5), render
      request building and its missing-browser warning, netvapt parsers/engines,
      LAN run guards and the SSE/JSONL streams. The remaining value gates are
      live-only operator runs (no netguard bypass for tests).
- [x] 5.3 Tests for the two CLI binaries: the repeatable `--source`/`--tool`
      flags and `--json` on `jsscan-enum`, the store default and the
      `dossier`/`record` defaults on `jsscan-triage` (5 tests, all green).
- [x] 5.4 Retired the `jsscan-parity` `corpus`/`extract` stubs: no second
      implementation remains to compare, and the self-bench harness is owned by
      the `jsscan-secrets` tests. `store-diff` stays (parity 7/7).
- [ ] 5.5 JA4X only with a pinned DER fixture and the documented string format.

## Phase 6 — Engineering health

- [x] 6.1 CI: removed the Go job and the parity job that called deleted scripts; the
      knowledge job runs `build.py --all --check`; `rust.yml` pins 1.95.
- [x] 6.2 Stress rig: the Go seed is now a Rust example
      (`crates/jsscan-store/examples/stress_seed.rs`) and `rig.sh` builds/runs the Rust
      server and seed. It caught a real bug: an enum-only (`live=false`) scan returned
      early without writing the terminal status, so the row stayed `crawling` and could
      not be deleted (fixed in `pipeline.rs`, pinned). Final: API suite **119/119**
      and UI suite **222/222** (Linux Chromium via `JSSCAN_EDGE`).
- [x] 6.3 `_collect_logs.sh` ported to Rust commands (fmt, clippy, workspace tests,
      netprobe, optional release suite and live enumeration).
- [x] 6.4 Knowledge gate: regenerated `data/knowledge/manifest.json`; `--all --check`
      exits 0.
- [x] 6.5 jsdetect registry parity: the Go-source scan is removed from
      `validate.py` (the Rust `knowledge_port` test owns it), `sync_registry.py`
      now reads `jsscan-triage registry --types` (139 types), and the knowledge
      build date is stable across rebuilds/checkouts instead of following
      mtimes. `validate.py --all` and `build.py --all --check` are green.
- [x] 6.6 One generated source for counts: `jsscan-triage registry` prints
      `detector_types=139 pattern_rows=148 verifiable=63 bench_rows=222` from the
      code; AGENTS, README, STATE-OF-PLAY and PROJECT_MAP cite it.
- [x] 6.7 `README_UI.md` rewritten around the real Svelte `ui-src` (see 0.3).

---

## Progress log

| Date | What |
| --- | --- |
| 2026-12-08 | Phase 2 batch implemented and verified: secrets 219, vdp 28, evidence 46, brute 8, live 29, runner live 8, server 198, auth 20; then the full workspace gate: **exit 0, 56 suites green**. CI and knowledge gates fixed; `_collect_logs.sh` ported; this plan saved. |
| 2026-12-08 | Store compaction prepared without downtime: 926.9 MB → 30 MB in 3.8 s, integrity ok, `store-diff` no differences. Config-probe per-host cap re-derived to 128 (base 47 + sets 70); tests 7/7. `model-battery.py` now defaults to port 8080 and labels its two schemas as representative. |
| 2026-12-08 | Crawl pacing ported: `Pacer` (100 ms default) around the fetch closure with 429, 403-after-200 and WAF halving, and the first block stored as a `waf` finding. Crawl 236 and runner 105 suites green. |
| 2026-12-08 | Store relocated to ext4: 927 MB + 224 MB WAL → 30 MB + 25 KB WAL, verified by integrity check and store-diff. Dashboard restarted on `JSSCAN_DATA=/home/kali/jsscan-data`; `/api/scans` 108–236 ms → 8.7 ms. Old DrvFS store kept untouched. |
| 2026-12-08 | WebSocket discovery (passive half) ported: parser classifies WebSocket/EventSource/socket.io and ws literals, normalises http(s) to ws(s), and the runner stores `ws-discovery` rows that stay unverified. The handshake probe is the remaining half. |
| 2026-12-08 | WAL size limit set and pinned (store 66), agent turns serialised (server 199), and four more public-by-design shapes gated (secrets 219). The WebSocket workspace gate passed exit 0. |
| 2026-12-08 | Tech-hint platform checks fixed: the Go-era exact-name lookups (`X-Goog-`, `X-Akamai-`, `X-Vercel-`, `X-Kong-`) never matched a real header; they are prefix checks now, recorded as an intentional post-cutover divergence. Live tech-hint tests 5/5. |
| 2026-12-08 | WebSocket probe completed: guarded upgrade with no frames, verdicts stored in `scan_urls.ws_status`, switch read from the scan row, 100 cap. Crawl realtime 4/4, runner 107. |
| 2026-12-08 | Startup WAL checkpoint added (bounded, best-effort, logged when busy) and pinned by the leftover-WAL test; the WebSocket round's workspace gate passed exit 0. CLI argv tests added (5). |
| 2026-12-08 | Ingest enrichment restored: `ast_sink_type` and the property-path symbol are written at both secret-row sites (runner 108). |
| 2026-12-08 | Nuclei visibility and cancellation: the pass now shares the scan's cancel token (Stop kills the process group instead of skipping one template group) and emits start/heartbeat/finish frames, so a long nuclei run is visible on the dashboard. Found while watching the live upstox scan sit silently in nuclei. |
| 2026-12-08 | Binding-name pass wired end to end (jsparse labels → `scan_js_body` → `labelled_credential`) and agent tools now filter/page in SQL (store 67, harnesspolicy 27). |
| 2026-12-08 | Phase 0 committed on `improvement-2026-12-08` (5 commits) with a verified bundle backup; workspace gate exit 0. Phase 1: counts instrument (`jsscan-triage registry`), URL per-host cap + metadata, and the `user_version` fast path declined after measuring a 93 ms open. |
| 2026-12-08 | Docs truth: `AGENTS.md` Rust-only banner and a full `README_UI.md` rewrite (Svelte tree, router, stores, endpoint map, SSE, checklist). Changelog §3.226. |
| 2026-12-08 | Phase 2: source-map originals feed the label rule; Mistral and Cohere verifiers added (`VERIFIABLE` 65, secrets 221); field precision still needs operator labels. |
| 2026-12-08 | Knowledge tooling: registry parity now reads the Rust registry (`jsscan-triage registry --types`), the dead Go scan left `validate.py`, and the build date no longer tracks mtimes, so `--check` is deterministic. |
| 2026-12-08 | Verification-debt audit: existing fixture tests already cover evidence collect/verify, render request building, netvapt parsers, LAN guards and the SSE/JSONL streams; only live value gates remain. The two dead parity stubs were retired. |
| 2026-12-08 | Stress rig ported to Rust (store example seed, Rust server). API suite 117/119 and it caught a real bug: an enum-only scan was left `crawling` forever because the early return skipped the terminal status write. Fixed with a pin; release rebuild pending. |

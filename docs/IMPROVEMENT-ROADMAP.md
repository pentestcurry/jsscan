# Improvement roadmap — what to do next, and why

*2026-10-31. Produced from a five-track research pass over the whole project (parity and
cutover, performance, security posture, product capability gaps, engineering health). Every
claim names its evidence; every item carries an effort estimate. The order is the argument:
what blocks what, what protects what.*

*Since writing: the LAN module's helper resolver bug was found and fixed (item 25's
process-group kill still stands), batch deletion and Scan again shipped, and the routed-run
OS hint ships from SYN-reply TTLs — see `docs/RUST_PORT.md`, wave 46 follow-ups.*

> **Historical document.** It was written while the Go tree was the oracle. The Go
> implementation was deleted in the 2026-12-05 cutover — Rust is the only implementation now.
> See `docs/IMPROVEMENT-PLAN-2026-12-08.md` for the current plan.

**State at the time of writing (2026-10-31).** The Rust port was at instrument parity with
the Go oracle and faster where measured (113 MB export: 3.3 s release Rust vs 7.4 s Go).
The Go tree then carried uncommitted work; both trees were superseded by the cutover.

---

## P0 — do before anything else

### 1. ✅ DONE (2026-11-03) — Port Go's access middleware to the Rust server (CSRF / DNS-rebinding class)
Shipped: `Request.headers` plumbing, `access_guard()` + `is_loopback_host()` ported verbatim
into `lib.rs`/`serve.rs`, run before every dispatch including the streaming routes.
Verified: foreign-Origin POST → 403, rebinding Host → 403, same-origin → 200.

### 2. ✅ DONE (2026-11-03) — Refuse non-loopback bind addresses in the Rust server
`main.rs` now rejects any non-loopback `--addr` with an explanatory error, matching Go.

### 3. ✅ DONE (2026-11-03) — Close the policy-approve hole
`jsscan-harnesspolicy::validate` rejects `allow_scan_start: true` with a clear message.

### 4. ✅ DONE (2026-11-04) — Commit the working tree
Split into two commits: wave 47 (the VAPT auto-flow — `create_for_run`, the two-phase assess
with the authorisation gate, background chain worker, live progress, the UI poller, and its
ledger) and the security/CI batch (access guard, loopback bind, policy-approve fence,
netguard prefixes, proxy TOCTOU, export header, domain charset, `.github/workflows/ci.yml`,
rust-version 1.95).

---

## P1 — the next three sprints

### 5. Fix the silent "done, 0 hosts" scan (Go create defaults)
Root-caused and reproduced: `handleCreateScan` (`cmd/serve/handlers_scans.go:73-96`) decodes
`Options` with no defaulting, `Live` zero-value is false, and a scan POSTed without
`"live":true` skips `runLive` entirely — then stamps `done`. A terminal scan that ran no
stage looks identical to a complete one. Also seen during reproduction: with default
sources, `anubis` returned 37,626 junk names for example.com and the estate ingested them.
**Fix:** default `Live=true` (or fail/warn when a terminal scan ran no stage), and cap
single-source mass-dropped names using the corroboration counts the enum already computes.
*Effort S. This changes what scans mean; do it before cutover so both engines agree.*

### 6. Crawler concurrency in the Rust port
The Go crawler runs **20 workers** over a job channel (`internal/crawl/crawl.go:31,610`);
the Rust engine is **single-threaded on purpose** (`crates/jsscan-crawl/src/engine.rs:3` —
"a later, deliberate step"). A scan that takes Go 20 minutes takes the port 20× the
per-page serial time on large estates — the single biggest real-world gap once cutover
happens. The design exists (the live stage already runs 64 scoped threads); the work is the
frontier/stop/budget interactions under concurrency, plus a two-response fixture suite.
*Effort L, but the highest operator-visible payoff in the port.*

### 7. Port the secrets detection-engine test suites
The detection engine is the product's core claim, and in Rust it is the hollowest crate:
`patterns/*.rs` (2,129 lines of detectors), `b64.rs`, `decode.rs`, `entropy.rs`,
`filters.rs` carry **zero tests** — Go's 124 secrets test functions (corpus, precision,
near-miss, context-label, 12 per-provider verifier suites) were never transcribed. The
191-row self-bench passes, but the corpus is curated; the provider suites are the precision
guard on real bundles. *Effort M; highest-value coverage debt.*

**2026-11-04 — 64/128 ported, all green** (`crates/jsscan-secrets/src/tests_port.rs`): core
extraction, the feature/precision rules (env fallback, signing call, bearer, keyword context,
design-token rejects, public-by-design cap, config floor, in-URL note, Slack/React/AWS shape
guards), base64 + the decode pass, the false-positive guards, note/filter helpers, the corpus
claims, the catalogue/near-miss tables, the tier1 smoke and the precision suite (OpenAI
strictness, SendGrid bound, GitHub case, PEM bodies, presigned keys, provider precedence).
The batch found three real bugs: the 200-hit generic cap was declared but never applied,
`ssh_private_key_pem` claimed RSA/EC keys before `private_key_pem`, and the PEM body check
could not see past PGP's blank line. The **193-row self-bench corpus** is now committed under
`crates/jsscan-secrets/testdata/` and passes at **precision 1.0000 / recall 1.0000 (TP 107,
TN 86, zero FP/FN)**, alongside the wiring test. The **binding-name rule** is now ported too
(`contextlabel.rs`, 7 tests): a named high-entropy value is promoted to `labelled_credential`,
a contradicted `credential_context_string` is demoted, and a typed finding never loses its
type. The entry point `extract_with_labels` is available; the AST label producer that feeds
it during a scan is still a separate wire-in. Remaining: knowledge, discipline (needs the
bench/validator lists), the external SecretBench run and the per-provider verify suites.

### 8. ✅ DONE (2026-11-04) — CI
`.github/workflows/ci.yml` committed: rust (fmt, clippy `-D warnings`, tests), netprobe,
go (vet + tests), RustSec audit, knowledge build check. Needs a real GitHub push to run.

### 9. ✅ DONE (2026-11-03) — Netguard: block 0.0.0.0/8
Both ports (`jsscan-net::netguard` and `internal/netguard/dial.go`) now block `0.0.0.0/8`
and `192.88.99.0/24`.
(Verified sound, no action: resolve-once dialing, the 60 s cache re-check, render's host
pinning, argv-only process spawning, `/assets` traversal, the harness scope-suffix
matching.)

### 10. ✅ DONE (2026-11-03) — Replay hardening
`send_through_proxy` dials the validated `SocketAddr` directly (TOCTOU closed) via the new
`jsscan-crawl/src/proxy.rs`; the export `Content-Disposition` sanitises CR/LF/quotes.

### ✅ DONE (2026-11-04) — The VAPT automated-scan flow (wave 47)
Discovery completion now auto-creates the engagement and compiles hypotheses
(`create_for_run`); assess answers 202 with the gate counts and runs the safe-check chain
in a background worker; an engagement without recorded authorisation parks in
`awaiting_authorization` and recording it starts the chain; progress
(`{phase, tested, findings, failed}`) is served on the detail endpoint and polled live by
the engagement page. Verified on the live LAN: 2 hosts → 212 hypotheses → 21 gate
dismissals → high findings (anonymous SMB, SMB signing) with no operator button pressed
beyond the authorisation stamp. Ledger: `docs/RUST_PORT.md` wave 47.

---

## P2 — the remainder, in value order

| # | Item | Effort | Notes |
|---|---|---|---|
| 11 | ✅ DONE (2026-11-04) — Security headers on every response: CSP (`script-src 'self'` is load-bearing and free — the SPA has no inline scripts), `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy` | S | `SECURITY_HEADERS` applies on both the buffered and streaming paths |
| 12 | ✅ DONE (2026-11-04) — Domain validation at scan creation and export-header sanitisation | S | Charset check at create; `attachment()` strips CR/LF/quotes |
| 13 | ✅ DONE (2026-11-04) — `crates/jsscan-cli`: `jsscan-enum` (discover/compare/tools with `--out`/`--names`) and `jsscan-triage` (status/correlate/dossier/introspect/record) | S–M | `--live` probing stays the server stage; the CLI wraps the offline libraries and works on a store copy |
| 14 | ✅ DONE (2026-11-04) — cross-host external scripts (`external.rs`, opt-in pass, 200 cap, host allow-list) + GraphQL (`graphql.rs`: path-not-substring detection, GET `{__typename}`/APQ fingerprint before the introspection POST, query/mutation fields → params, schema → signals findings; `confirm_signals` gate, 5 endpoints) | M | 7 probe tests + 3 stage tests |
| 15 | ✅ DONE (2026-11-04) — transport-backed form login (urlencoded/JSON, pre-login, dynamic CSRF, cookie capture, redirects, JSON-path token) and the periodic refresh thread; login cookies/bearer ride the crawl, robots and auth-diff via a POST seam on the queue | M | 7 new auth tests + an end-to-end runner test; `evidence_verify`/`collect` still require a bearer (they do not run a scan's form login) |
| 16 | Enum fabrication rules (245 lines) | S | `FilterUnresolvable` + the lookup budget; closes a recorded divergence from the recommended-source path |
| 17 | ✅ DONE (2026-11-04) — live provider model listing (`GET /api/agent/model?models=1`, ollama discovery + OpenRouter/Command Code pricing) and the headless Pi supervisor (`--pi-autostart`, heartbeat-gated spawn, backoff, policy re-ack, model-switch restart) | M | Six pure-helper tests; exercised with a fake `pi` binary (start + JSONL summary + clean child exit) |
| 18 | ✅ DONE (2026-11-04) — `scripts/parity-fixture.sh` seeds two scans, copies the store, and compares every id-scoped read/export by value (`harness/tests/stress/reads.py`); the mutation gate reads the scheduler back. CI runs both | M | The first run found three real gaps (params all=1, auth-diff `scan_id`/empty fields, options `knowledge_version`), fixed here |
| 19 | Secrets capability slices from `docs/JS_SECRET_RESEARCH.md` | M each | P5 is the highest-value: verify public-by-design keys live (Firebase realtime/Firestore REST) — the verifier shape already exists; P6 (archived bundles) shipped in wave 44 |
| 20 | ✅ DONE (2026-11-04) — Modules tab caps at 500 with `data-expand-rows`, the source-map names render in full inside their details, and the Secrets tab shows the `Where` attribution (`enclosing_symbol_path`/`webpack_module_id`) | M | No new endpoint or store read; the data was already on the wire |
| 21 | ✅ DONE (2026-11-04) — `rust-version = "1.95"` in the root Cargo.toml (oxc's floor) | S | CI pins the same toolchain |
| 22 | ✅ DONE (2026-11-04) — move-only splits: Go `runner.go` 2,595 → 515 (+8 `runner_*.go`), Rust `runner/lib.rs` 3,339 → 1,717 (+`pipeline.rs`, `stages.rs`, `auth_stage.rs`), `app.rs` 3,254 → 1,838 (+`app/routes_{scans,vdp,agent,verify}.rs`) | S–M | No behaviour change; Go package tests, Rust 82 runner + 150 server tests green |
| 23 | ✅ DONE (2026-11-04) — Store posture: `umask 077` + `mkdir -m 700` in the launcher, `hardenModes()`/`harden_modes()` on the db and WAL sidecars in both stores | S | `data/` remains the trust boundary; DrvFS ignores modes, so ext4 via `JSSCAN_DATA` is the protected deployment |
| 24 | ✅ DONE (2026-11-04) — Hygiene: `plan.md` archived to `docs/`, stale `query_scans.go` removed, the Elicit export and two research reports moved under `research/` and linked from note 15 | S | The stray `1`, `_attic` and the backup pile were already gone |
| 25 | ✅ DONE (2026-11-04) — Rust netvapt spawn takes its own process group | S | A cancelled run cannot leave SYNs in flight |
| 26 | ✅ DONE (2026-11-04) — `panic = "abort"` kept for release; a panic hook names the crash, netprobe states the same, and the stance is documented | S | Unwinding past the single SQLite writer is the worse failure; startup reconciliation covers the restart |

**Deliberate divergences (2026-11-04, historical).** The Rust netvapt module was the
reference. After the 2026-12-05 cutover the Go tree is gone: the Rust VAPT
assistant/engagement flow, restart recovery, prefix-overlap guard and stop/delete
cancellation are the only implementation, and the external-engine path requires the helper
for the attachment gate.

---

## What was verified sound (no action)

netguard's resolve-once dialing and the 60 s cache re-check (the re-check re-applies
`is_public` on every read); DoH confined to liveness classification; render's host pinning
and fresh-profile browsing; argv-only process spawning everywhere (no shells, so no
command injection); `/assets` traversal safety in both servers; the harness scope-suffix
matching (`*.example.com` requires the dot) and per-call policy re-hashing; the store's
WAL reader pool design; bundled SQLite 3.54.1 is current; the tree is dead-code clean
under `-D warnings`.

## The recommended order, as one sentence

Protect the dashboard (P0 1–3), commit the tree (P0 4), fix what "done" means (P1 5), make
the port fast (P1 6), guard the product's core claim (P1 7), let a machine watch all of it
(P1 8) — then the long tail in P2 by whatever the next scan needs.

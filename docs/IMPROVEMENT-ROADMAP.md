# Improvement roadmap — what to do next, and why

*2026-10-31. Produced from a five-track research pass over the whole project (parity and
cutover, performance, security posture, product capability gaps, engineering health). Every
claim names its evidence; every item carries an effort estimate. The order is the argument:
what blocks what, what protects what.*

*Since writing: the LAN module's helper resolver bug was found and fixed (item 25's
process-group kill still stands), batch deletion and Scan again shipped, and the routed-run
OS hint ships from SYN-reply TTLs — see `docs/RUST_PORT.md`, wave 46 follow-ups.*

**State at the time of writing.** The Rust port is at instrument parity with the Go oracle
and faster where measured (113 MB export: 3.3 s release Rust vs 7.4 s Go). The Go tree
carries **6,346 uncommitted insertions across 99 files** — complete and green (the full Go
suite passes; changelog §3.158/3.159 documents the battery) — which is the repo's only
backup of that work right now.

---

## P0 — do before anything else

### 1. Port Go's access middleware to the Rust server (CSRF / DNS-rebinding class)
The Go server wraps every route in `withLocalAccess`
(`cmd/serve/middleware.go:11-35`): reject a non-loopback `Host` header (kills DNS
rebinding), enforce strict same-origin when `Origin` is present (kills cross-site request
forgery — browser form POSTs always carry Origin), 403 `OPTIONS`. **The Rust server has
none of it** — `crates/jsscan-server/src/serve.rs` goes straight from `read_request` to
`App::handle`, and the `Request` struct (`lib.rs:12-22`) carries no headers at all, so the
guard is currently unimplementable without a plumbing change. Every mutating route
(50+ of them, `lib.rs:149-201`) is exposed to a web page in the operator's browser: create
or delete scans, proxy-replay (which ships the scan's live credentials to the proxy),
approve policy. The harness's own threat model leans on this guard
(`.pi/extensions/jsscan/index.ts:163`). **Fix:** extend `Request` with the parsed headers
(the head string is already in hand, only `Content-Length` is read), port `isLoopbackName`
+ the same-origin check verbatim as a parity contract, and add the guard to the parity
gates — `parity-routes.sh` covers routes, not middleware. *Effort M. This is the cutover
blocker: cutting over without it silently removes the only protection the dashboard has.*

### 2. Refuse non-loopback bind addresses in the Rust server
Go refuses them (`cmd/serve/main.go:47-49`); Rust binds whatever `--addr` says
(`main.rs:94`). One typo puts the unauthenticated dashboard — and the verbatim credential
store — on the LAN. *Effort S.*

### 3. Close the policy-approve hole
`POST /api/policy/approve` writes the agent's authorisation fence, and the validator
checks `allow_scan_start` for **type only**
(`crates/jsscan-harnesspolicy/src/lib.rs:546-548`) — a request body with
`allow_scan_start: true` validates, and `--pi-auto-policy` re-acks the file silently. The
operator flips that flag by hand, per the documented workflow; the drafting path should
reject it. *Effort S.*

### 4. Commit the working tree
99 files, +6,346/−1,749: the archived-bundles pass, the takeover fingerprint reload, the
ECH quorum, the WAL reader pool, the whole wave-46 Rust work — **all complete, all green**
(the full Go suite passes; the Rust battery is documented). Split into ~5 logical commits
(live/takeover; runner archived-bundles + middleware confirm; store WAL/shell perf; Rust
wave 46; UI + docs). Leaving six thousand lines uncommitted is the largest process risk in
the repo. *Effort S.*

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

### 8. CI
Nothing machine-verifies a 6,000-line wave today; the gates exist as local scripts.
Concrete design (all jobs fit free ubuntu runners; the estate-dependent gates stay local):
`rust` (toolchain 1.95 + `Swatinem/rust-cache`, fmt, clippy `-D warnings`, cargo test
--workspace, ~15 min), `netprobe`, `go` (vet + `CGO_ENABLED=0 go test ./...`, ~5 min),
`audit` (RustSec on Cargo.lock — `cargo audit` has never run here), optional nightly
`-tags integration`. Committing a small fixture store would make the smoke CI-able later.
*Effort S.*

### 9. Netguard: block 0.0.0.0/8
`0.0.0.0/8` is not in `BLOCKED_V4` (`crates/jsscan-net/src/netguard.rs:32`) —
`is_unspecified` covers only exactly `0.0.0.0`, and Linux treats any `0.0.0.x` destination
as local. A hostile in-scope target answering `A 0.0.0.1` walks past the guard into the
operator's loopback services. Go shares the gap (`IsGlobalUnicast` also admits `0.0.0.1`).
Add `([0,0,0,0], 8)` — and `192.88.99.0/24` while there — to **both** ports. *Effort S.*
(Verified sound, no action: resolve-once dialing, the 60 s cache re-check, render's host
pinning, argv-only process spawning, `/assets` traversal, the harness scope-suffix
matching.)

### 10. Replay hardening
`validate_loopback` resolves the proxy once, but `send_through_proxy` dials the *hostname*
again (`proxy.rs:47`) — a TOCTOU that ships the operator's cookies to whoever answers DNS
at dial time. Resolve once and dial the `SocketAddr`. Replay targets are also unrestricted:
pin them to hosts the scan holds in scope. Both sides for parity. *Effort S.*

---

## P2 — the remainder, in value order

| # | Item | Effort | Notes |
|---|---|---|---|
| 11 | Security headers on every response: CSP (`script-src 'self'` is load-bearing and free — the SPA has no inline scripts), `frame-ancestors 'none'` (clickjacking is possible today), `nosniff`, `Referrer-Policy` | S | Add on the streaming path too (`serve.rs:140`); move the four inline `style=` attributes to classes to drop `'unsafe-inline'` for styles |
| 12 | Domain validation at scan creation (Go lowercases; Rust accepts any charset, and the domain flows raw into the export `Content-Disposition` — CRLF can split the response) | S | Both fixes: validate at create, strip CR/LF/quotes in `attachment()` |
| 13 | Port the two CLIs | S–M each | Thin shells over ported libraries: `cmd/enum` = flags + enum/live calls + JSON out; `cmd/triage` = flags over the store (status/introspect/correlate/dossier/record — all the store pieces exist) |
| 14 | Crawl extras: GraphQL introspection probe (`graphqlTypenameProbe`/APQ/introspectGraphQLFull, `internal/crawl/graphql.go`) + cross-host external scripts | M | The GET-first fingerprint rule is already pinned in the ledger |
| 15 | Form login + token refresh (~190 Go lines) | M | Cookies/CSRF extraction already ported; needs a client the runner owns and a refresh thread shape |
| 16 | Enum fabrication rules (245 lines) | S | `FilterUnresolvable` + the lookup budget; closes a recorded divergence from the recommended-source path |
| 17 | Pi model listing (159 lines) + **the headless Pi supervisor** | M | The supervisor is the real cutover dependency for `_start_serve.sh` — check it before CLI work |
| 18 | Store-differential value gate (~3,550 lines) | M | Design: replay the stress suite's reads against a synthetic store + extend `parity-mutations.sh` to the scheduler/archive/blast paths |
| 19 | Secrets capability slices from `docs/JS_SECRET_RESEARCH.md` | M each | P5 is the highest-value: verify public-by-design keys live (Firebase realtime/Firestore REST) — the verifier shape already exists; P6 (archived bundles) shipped in wave 44 |
| 20 | The triage consumer: source-names + module-exports have readers and endpoints but no view | M | `docs/TRIAGE_PIPELINE.md`'s open consumer |
| 21 | Toolchain: `rust-version = "1.83"` → `"1.95"` in the root Cargo.toml (oxc's real floor); document the oxc-1.97 upgrade ladder (rustc first, then the five `oxc_*` deps in one commit) | S | Prevents an accidental `cargo update` from bricking the only parsing crate |
| 22 | Split the oversized files: `app.rs` 2,983, `runner/lib.rs` 2,524, `runner.go` 2,588 | S–M | Shared pagination helper in the server (clamped per-hand today); extract archived-bundles/middleware from `runner.go` |
| 23 | Store posture: `JSSCAN_DATA` on ext4 as the recommended deployment + `umask 077` in the launcher + best-effort `chmod 600` after store creation (DrvFS ignores modes today — document `data/` as the trust boundary) | S | sqlcipher/keyring are the wrong tools; the store is the secret |
| 24 | Hygiene batch: commit or delete `plan.md`, delete the stray `1` file, move tracked research scratch (`Elicit*.csv`, `codex_research.txt`, `notebook_llm_research.txt`, root `query_scans.go`) to `research/`, prune backup keep-count (three ~897 MB snapshots; `_attic/` is 12 GB) | S | Secrets-proliferation risk reduction, cheap |
| 25 | Rust netvapt spawn: port the process-group kill (`internal/netvapt/procgroup_unix.go`) | S | A cancelled run must not leave SYNs flying |
| 26 | `panic = "abort"` in release: one invariant slip kills the whole server. Consider `unwind` for the serve binary, or document the stance | S | ~119 non-test unwraps today, mostly justified const-regex expects |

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

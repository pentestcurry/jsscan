# JS Scanner — agent context

**State: Rust-only, under active development.** The Go tree was deleted in the
2026-12-05 cutover. `crates/` (26 workspace crates) is the implementation;
`crates/jsscan-server` is the dashboard binary and `crates/jsscan-cli` builds the
`jsscan-enum` / `jsscan-triage` CLIs. `docs/RUST_PORT.md` is the port ledger and
`jsscan-triage registry` prints the live detector/verifier/bench counts.

Local-first **authorised** security-testing platform: subdomain enumeration, live probing,
a JS-aware crawl (routes, params, secrets), an optional nuclei pass, a LAN discovery
module, and a loopback-only dashboard that hosts tools as modules. Linux/WSL is the
runtime. The user runs builds and scans; do not start scans yourself.

## Layout

| Path | What it is |
| --- | --- |
| `crates/jsscan-cli` | CLIs: `jsscan-enum` (`discover`, `compare`, `tools`) and `jsscan-triage` (`status`, `correlate`, `dossier`, `record`, `introspect`, `registry`) |
| `crates/jsscan-server` | Loopback HTTP server (REST + SSE + JSONL), routes (`src/app.rs`, `src/app/routes_*.rs`), embedded Svelte UI (`src/ui.rs` → `ui/`), vapt assistant + `src/netvapt_module` |
| `crates/jsscan-runner`, `jsscan-store` | Pipeline state machine / queue / hub; SQLite store (`rusqlite` bundled), migrations, BatchWriter |
| `crates/jsscan-enum`, `jsscan-brute`, `jsscan-net` | Passive sources, external tools, bruteforce/permutations, wildcard profiles; DNS/DoH/ECH, netguard DNS-pinned dialer, client profiles, rate limits, JA4S |
| `crates/jsscan-live` | HTTP/HTTPS probing, tech hints, takeover detection, ECH, check orchestration |
| `crates/jsscan-crawl`, `jsscan-jsparse` | Crawler, discovery, source maps, config probe, GraphQL, auth-diff, module bindings; AST walk, route/param extraction |
| `crates/jsscan-secrets` | Secret detectors (139 types today; `jsscan-triage registry` prints the live counts) + entropy/context tiers, decode pass, read-only provider verifiers; bench in `crates/jsscan-secrets/testdata/bench_self.csv` |
| `crates/jsscan-signals`, `jsscan-astsink`, `jsscan-policy`, `jsscan-correlate` | Passive findings; offline triage stack (AST call-site buckets, token decoders, two-tier verdicts, correlation) — `docs/TRIAGE_PIPELINE.md` |
| `crates/jsscan-evidence`, `jsscan-nuclei`, `jsscan-render` | OpenAPI/Wayback/archived bundles; external `nuclei` wrapper; out-of-process headless browser + DOM canary |
| `crates/jsscan-vdp`, `jsscan-harnesspolicy`, `jsscan-pimodel`, `jsscan-auth` | Authorisation lookup (security.txt, scope dumps + disclose.io, own-site probe); agent gate/tools/policy/scope; model config; cookie jar/CSRF/bearer |
| `crates/jsscan-netvapt`, `netprobe/` | LAN device discovery. Rust owns scope validation, persistence and the subprocess; the `netprobe` helper owns the wire (JSONL protocol v1, own crate/lockfile, excluded from the workspace). Private CIDRs only, `/22`..`/32` (a `/32` is one device), and only on an interface that carries the prefix |
| `crates/jsscan-module`, `jsscan-core`, `jsscan-parity` | Platform module registry; shared models/testtemp; store-diff/corpus instruments |
| `crates/jsscan-server/ui-src/` | Svelte 5 dashboard source (Vite) — synced to `ui/` by `scripts/sync-ui.mjs`, embedded at build time |
| `docs/` | Present-state and history: `STATE-OF-PLAY.md`, `RUST_PORT.md`, `PROJECT-CHANGELOG.md`, `PROJECT_MAP.md`, `PLATFORM.md`, `TRIAGE_PIPELINE.md`, `IMPROVEMENT-ROADMAP.md`, dated plans |
| `harness/` | Agent harness (`harness/README.md`): policy template, tests (dashboard smoke, stress rig), tools |
| `.pi/`, `.pi-runtime/` | Legacy Pi agent extension + pinned Pi runtime (`--pi-autostart` only); `node_modules/` gitignored |
| `scripts/` | Gates/helpers: `rust-gate.sh`, `smoke.sh`, `parity.sh`, `build-netprobe.sh`, `fetch_secretbench.sh` |
| `research/`, `data/knowledge/` | Research notes + authored knowledge (`research/knowledge/`); compiled tracked artifact (`data/knowledge/`); other `data/` is live and gitignored |
| `_start_serve.sh`, `start-scanner.bat`, `_collect_logs.sh` | Launchers / log collector (Rust-only launcher) |

Pipeline order: **enumerate → live probe → crawl → done**, with the nuclei pass parked by
default (`crawl` is the only stage that produces URLs, parameters and secrets).

## Commands

```bash
bash _start_serve.sh                        # runs target/release/jsscan-server on 127.0.0.1:8080
cargo build --release -p jsscan-server      # server/dashboard binary
cargo build --release -p jsscan-cli         # jsscan-enum, jsscan-triage
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
(cd netprobe && cargo clippy --all-targets -- -D warnings && cargo test)

bash scripts/rust-gate.sh                   # fmt + clippy + tests in one gate
bash scripts/smoke.sh <store-copy> [scan-id]
bash scripts/build-netprobe.sh              # helper → ./bin/netprobe (+ setcap hint)
python research/tools/knowledge/validate.py --all
python research/tools/knowledge/build.py --all --check
```

## Standing rules

- **Never mask, truncate or redact secret values** — store, API, JSONL stream, dashboard and
  every export (especially plain-text) carry them verbatim so they can be verified. The
  operator's own `auth_config`/`secondary_auth` are different: they are dropped from the
  read path (they stay in the store so the scan still runs).
- Secrets include **unnamed high-entropy strings** (`high_entropy_string`, low severity,
  capped at 200 per body); config shipped as base64 is unwrapped one level and labelled
  `(base64-decoded)`. The crawl probes config paths per host (`config-probe`), and
  `ignore_robots` / `fetch_external_scripts` are separate toggles from `unlimited`.
- **The UI is embedded at build time.** Edit `crates/jsscan-server/ui-src/`, then
  `npm run check` → `npm run build` → `node scripts/sync-ui.mjs` (writes
  `crates/jsscan-server/ui/`), then rebuild the server binary. `ui/` is generated — do not
  hand-edit it. The shell/entry files are served `no-store` (see `README_UI.md`).
- **The dashboard hosts modules; keep the seam.** The registry lives in `crates/jsscan-module`;
  descriptors are registered in `crates/jsscan-server/src/modules.rs`; the route table is
  `crates/jsscan-server/src/lib.rs` (`ROUTES`) dispatched in `src/app.rs` +
  `src/app/routes_*.rs`. The scanner is the **default** module and owns the root `/api/...`
  paths; every other tool mounts at `/api/m/<id>` and is listed by `GET /api/modules`
  (`docs/PLATFORM.md`). Never give a second module default status; adding a tool must not
  add columns to `scans` — a tool owns its own tables.
- **Knowledge has exactly two homes.** `research/knowledge/` is the authored source;
  `data/knowledge/` is the generated runtime artifact (`catalog.json` + `manifest.json`).
  Runtime reads `data/knowledge/` only — never hardcode port tables, scan profiles or CVE
  ranges in code, and never hand-edit the artifact. Only `status=implemented` +
  `safety=passive|safe` + an implemented tool/interpreter chain may run; `state_changing`
  rows are manual and need a rollback. Regenerate and gate with the two Python commands
  above.
- **Private space belongs to `jsscan-netvapt`, not netguard.** `jsscan-net`'s netguard
  refuses every non-public address by design; `jsscan-netvapt` is the only crate allowed to
  dial RFC1918, and only after `ValidateCIDR` (private, `/22`..`/32`) and
  `PrefixOnInterface`. Never relax netguard to make a LAN tool work. **Routed targets are
  allowed only when the request says `routed: true`** — ARP cannot cross a router, so that
  mode skips the ARP sweep and sends every SYN to the gateway's MAC; on-link targets keep
  the ARP path.
- **A net run reconciles on restart and claims its prefix, not its spelling.** At startup a
  `queued`/`running` run becomes `cancelled`; an authorised engagement's safe-check chain
  resumes; `192.168.1.0/24` and `192.168.1.5/32` conflict.
- **Release is `panic = "abort"` by decision.** Unwinding past the single SQLite writer
  leaves an unknown transaction state; `main` installs a panic hook first, startup
  reconciliation handles the restart, and netprobe matches. Debug tests never exercise
  abort semantics.
- **The `netprobe` helper is a subprocess, never linked in.** It speaks JSONL protocol v1
  (`crates/jsscan-netvapt` ↔ `netprobe/src/proto.rs`) and is killed by process group like
  every other external binary. It is deployed to `bin/netprobe` and real discoveries need
  `sudo setcap cap_net_raw,cap_net_admin=eip bin/netprobe` — re-applied after every helper
  rebuild.
- **Quiet is not evasive.** Passive-first, pacing and jitter are in scope; source spoofing,
  decoys, fragmentation and TTL games are not. Recon tables are `run_id`-scoped and must
  never gain a `scan_id`.
- Prefer the standard library; no new dependencies without asking.
- Probing stays safe: GET/HEAD/OPTIONS only, never POST at un-fingerprinted endpoints, and
  keep netguard pinning, rate limits and scope guards intact.
- `data/` (SQLite, exports) is live scan data, sensitive and gitignored — never commit it.
- Tests that write files use the Windows-safe temp dir helper in `jsscan-core` rather than
  a single-shot temp dir removal.

## State of play

- What is built / weak / left: `docs/STATE-OF-PLAY.md` (read before touching the pipeline).
- Port ledger and crate inventory: `docs/RUST_PORT.md`; change history with numbered
  behaviours: `docs/PROJECT-CHANGELOG.md`; map: `docs/PROJECT_MAP.md`; UI: `README_UI.md`.
- Server binary: `crates/jsscan-server` (`cargo build -p jsscan-server`; positional store
  path, `--addr` / `JSSCAN_ADDR`, `--policy`). The live probe pipeline + nuclei stage arm
  via process-level switches the binary sets.
- The two facts that matter most: **a re-crawl re-traverses** — the runner hands the
  crawler URL→body-hash pairs, so entry points are re-fetched and only changed bodies are
  re-analysed, while a *resume* refuses what the stopped run just fetched **and restores its
  pending frontier** (`crawl_frontier_json`, §3.70); and **the scanner does bounded active
  testing, behind flags** — auth-differential replay mutates path/body identifiers, query
  parameters are varied with a canary, and found credentials are verified read-only when
  `verify_secrets` asks. It is still not a bug finder: a mutation proves one request, and
  `potential_bac` rows that could not be mutated stay triage flags.
- The agent is the in-process direct-Ollama loop (`crates/jsscan-server/src/agent_loop.rs`)
  with the gate + nine `jsscan_*` tools in `crates/jsscan-harnesspolicy`; the legacy Pi
  path is opt-in (`--pi-autostart`, `harness/README.md`).
- **Behavioural contracts live in the history ledgers**: the per-batch "what must not
  regress" notes are recorded in `docs/PROJECT-CHANGELOG.md` (§3.x, each with its pinning
  tests) and summarised in `docs/STATE-OF-PLAY.md`. Read both before changing behaviour.
  This file previously carried the Go-era copies of those notes; with the Rust-only tree
  they are kept in those two documents rather than duplicated here.

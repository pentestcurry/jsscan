# JS Scanner — Project Map

> One-page map of the whole project: purpose, architecture, the pipeline, every component,
> the data model, the safety invariants, and where the docs live.
>
> This describes the **Rust-only tree**. The Go implementation was deleted in the
> 2026-12-05 cutover; `docs/RUST_PORT.md` records the port history. This is a navigation
> aid, not a replacement for `docs/STATE-OF-PLAY.md`.

![JS Scanner architecture diagram](architecture.jpg)

---

## 1. What the project is

`jsscan` ("JS Scanner") is a **local-first, authorised security-testing toolkit**:

- subdomain enumeration (passive sources + external tools + brute-force),
- live host probing (HTTP/HTTPS, tech hints, TLS/JA4S, takeover, ECH),
- a **JS-aware crawl** that extracts routes, parameters, secrets and findings,
- an optional external **nuclei** pass,
- independent evidence collection (OpenAPI, Wayback, archives),
- authorisation discovery (VDP / security.txt) and scope derivation,
- a **loopback-only dashboard** that hosts the scanner and other modules,
- a LAN discovery module (`netvapt`) driven by a Rust raw-socket helper (`netprobe`).

**Hard posture:** loopback-only server, RFC1918 refused by `netguard` except in `netvapt`,
GET/HEAD/OPTIONS-only probing, rate limits, DNS pinning, scope guards. It is not a bug finder;
active mutations prove one request at a time.

---

## 2. Implementation (Rust-only)

| | Rust tree |
| --- | --- |
| Status | **The implementation** (Go tree deleted 2026-12-05) |
| Location | `crates/` — 26 workspace crates (`Cargo.toml`, resolver 2, `rust-version = 1.95`) |
| Server | `crates/jsscan-server` → `jsscan-server` binary (61/61 routes registered) + embedded Svelte UI |
| CLIs | `crates/jsscan-cli` → `jsscan-enum`, `jsscan-triage` |
| LAN helper | `netprobe/` — own crate + lockfile, excluded from the workspace |
| Ledger | `docs/RUST_PORT.md` (port), `docs/PROJECT-CHANGELOG.md` (history) |
| Gates | `scripts/rust-gate.sh`, `smoke.sh`, `parity.sh`; CI in `.github/workflows/` |

```
                 ┌──────────────────────────────────────────────┐
                 │  crates/jsscan-server (61/61 routes)         │
   operator ───▶ │  loopback 127.0.0.1:8080 · embedded Svelte   │
                 │  SPA (ui-src → ui → include_bytes!)          │
                 └───────────────┬──────────────────────────────┘
                                 │ REST + SSE + JSONL
                                 ▼
                 ┌──────────────────────────────────────────────┐
                 │  Runner / Supervisor (jsscan-runner)         │
                 └───┬───────────┬───────────┬───────────┬──────┘
                     ▼           ▼           ▼           ▼
                enumerate → live probe → crawl → optional nuclei pass
                                   │
                                   ▼
                 ┌──────────────────────────────────────────────┐
                 │  Store (jsscan-store: SQLite, WAL + reader)  │
                 │  BatchWriter: 5 kinds, one tx per flush      │
                 └──────────────────────────────────────────────┘
                     ▲                       ▲
        per-module tables            netvapt ← netprobe (Rust raw socket)
```

---

## 3. Repository layout

| Path | What it is |
| --- | --- |
| `crates/` | 26 workspace crates: `jsscan-core`, `jsscan-store`, `jsscan-secrets`, `jsscan-crawl`, `jsscan-jsparse`, `jsscan-net`, `jsscan-enum`, `jsscan-evidence`, `jsscan-nuclei`, `jsscan-runner`, `jsscan-server`, `jsscan-signals`, `jsscan-live`, `jsscan-vdp`, `jsscan-auth`, `jsscan-policy`, `jsscan-harnesspolicy`, `jsscan-netvapt`, `jsscan-pimodel`, `jsscan-render`, `jsscan-module`, `jsscan-brute`, `jsscan-correlate`, `jsscan-astsink`, `jsscan-parity`, `jsscan-cli` |
| `crates/jsscan-server/` | Server binary, routes (`src/app.rs`, `src/app/routes_*.rs`), embedded UI (`src/ui.rs`), `src/netvapt_module/`, agent loop |
| `crates/jsscan-server/ui-src/` | Svelte 5 dashboard source (Vite) |
| `crates/jsscan-server/ui/` | Synced UI build embedded at compile time — generated, do not hand-edit |
| `crates/jsscan-cli/` | `jsscan-enum` (`src/bin/enum.rs`) + `jsscan-triage` (`src/bin/triage.rs`) |
| `crates/jsscan-secrets/testdata/bench_self.csv` | Self-bench corpus |
| `netprobe/` | Raw-socket LAN helper, **excluded from the workspace**, own lockfile |
| `harness/` | Agent harness (`README.md`): policy template, stress rig, smoke + tools |
| `.pi/`, `.pi-runtime/` | Legacy Pi extension + pinned Pi runtime (opt-in `--pi-autostart`) |
| `scripts/` | Gates/helpers: `rust-gate.sh`, `smoke.sh`, `parity.sh`, `build-netprobe.sh` |
| `docs/` | Roadmaps, changelogs, state of play, this map |
| `data/knowledge/` | Compiled, tracked knowledge artifact (runtime reads only this) |
| `data/` (rest) | Live SQLite + exports — **sensitive, gitignored, never commit** |
| `research/`, `wordlists/`, `testdata/` | Research notes (+ `research/knowledge/`), brute-force wordlist, fixtures |
| `.github/workflows/` | CI: `ci.yml`, `rust.yml`, `knowledge.yml` (plus `secret_scanning.yml`) |
| `bin/` | Deployed helper binary (`bin/netprobe`) |
| `_start_serve.sh`, `start-scanner.bat`, `_collect_logs.sh` | Launchers and log collector |

---

## 4. Pipeline

Order is fixed: **enumerate → live probe → crawl → done**; the nuclei pass is opt-in and
parked off by default. Only `crawl` produces URLs, parameters and secrets.

```
 enumerate ──▶ live probe ──▶ crawl ──▶ (nuclei, opt-in) ──▶ done
 (sources +    (HTTP/TLS/     (routes,   external
  tools +       takeover/      params,    binary)
  brute)        ECH)           secrets)
```

Stage facts worth knowing:

- **A scan probes its own apex**; the scope rules never exclude the apex.
- **A crawl is unlimited** (rate/per-host/scope guards stay; Stop remains).
- **Stop captures the pending frontier** → `scans.crawl_frontier_json`; resume restores it.
- **A re-crawl re-traverses** URL→body-hash pairs; only changed bodies are re-analysed.
- **Nuclei** defaults to six measured tags, 8 targets; results persist even on timeout.
- **Evidence and Render** are **operator actions**, never scan stages.

---

## 5. Component map (crates)

| Crate | Responsibility |
| --- | --- |
| `jsscan-core` | models, time, TLS info, Windows-safe `testtemp` |
| `jsscan-store` | schema, migrations, reads/writes, BatchWriter, vdp/netvapt/agent tables, WAL reader pool |
| `jsscan-secrets` | detector registry (139 types; `jsscan-triage registry` prints live counts), entropy/context tiers, decode pass, read-only verifiers |
| `jsscan-crawl` | fetch, HTTP/1, HTML, source maps, webpack/vite/Next chunks, config probe, GraphQL, auth-diff, module binding, robots/sitemap, TLS analysis |
| `jsscan-jsparse` | AST walk; routes; parameters (query/body/path/GraphQL) |
| `jsscan-net` | client profiles, DNS/DoH/ECH, netguard, JA4S, rate limits |
| `jsscan-enum` | passive sources, external tools, wildcard profiles, tool registry |
| `jsscan-brute` | wordlist + permutations |
| `jsscan-live` | HTTP/HTTPS probing, tech hints, takeover, ECH, Check orchestration |
| `jsscan-signals` | DOM sinks, postMessage, prototype pollution, JWT/claims, headers/cookies/WAF, leaks, OpenAPI |
| `jsscan-astsink` | AST call-site sink extraction |
| `jsscan-policy` | offline triage policy: `introspect.rs` (JWT/AWS/gh-soft decoders), `policy.rs` (two-tier verdicts) |
| `jsscan-correlate` | funnel, endpoint binding, blast radius, sink census |
| `jsscan-evidence` | OpenAPI discovery, Wayback, archived bundles |
| `jsscan-nuclei` | external nuclei wrapper, process-group kill, budget, result normalisation |
| `jsscan-render` | out-of-process headless browser, `--dump-dom`, DOM canary |
| `jsscan-vdp` | security.txt / platform scope / disclose.io / own-site probe → verdict |
| `jsscan-auth` | cookie jar, CSRF, bearer plumbing |
| `jsscan-harnesspolicy` | scope derivation, policy build/validate, gate + nine `jsscan_*` tools |
| `jsscan-pimodel` | agent model config (settings/models/auth) |
| `jsscan-netvapt` | LAN CIDR/scope validation, decoding, helper probe, persistence glue |
| `jsscan-module` | platform module registry, `/api/m/<id>` prefix |
| `jsscan-runner` | pipeline stages, queue, hub, live probe stage, auth-diff, verification |
| `jsscan-server` | HTTP app, routes, export, replay, streams, UI, vapt assistant + netvapt adapter |
| `jsscan-parity` | `store-diff` / `corpus` / `extract` store instruments |
| `jsscan-cli` | `jsscan-enum` and `jsscan-triage` CLI binaries |

---

## 6. Dashboard / modules

- **Root routes** belong to the scanner. Every other tool registers at `/api/m/<id>` and is
  listed by `GET /api/modules` (contract: `docs/PLATFORM.md`).
- **Tabs:** History, Launch, Scan (URLs, Secrets, Parameters, Findings, Hygiene, Changes, TLS,
  Modules, Nuclei, Evidence, Authorization, Diff), Agent, Modules.
- **Modules today:** scanner (default) and the VAPT assistant / Network Recon (`netvapt`).
  A tool owns its own tables; it must not add columns to `scans`.
- **Heavy reads** use the WAL `mode=ro` reader pool; the writer stays single. The scan-open
  payload is a **shell** (no row arrays); rows travel through `/secrets`, `/params`, `/hosts`,
  `/names`.
- **The UI is embedded at build time** — edit `crates/jsscan-server/ui-src/`, run
  `npm run check` → `npm run build` → `node scripts/sync-ui.mjs`, then rebuild the server.

---

## 7. Data model (SQLite)

One store (`data/scans.db`), WAL with TRUNCATE fallback, `BatchWriter` flushing five kinds in
one transaction.

| Table | Holds |
| --- | --- |
| `scans` | lifecycle, options, progress, warnings, enum summary, crawl frontier |
| `scan_urls` | crawled URLs, kind, status, source |
| `scan_hosts` | host status, TLS info, tech hints, ECH |
| `scan_secrets` | one row per `(scan, type, value)`, triage columns, verify detail |
| `scan_params` | keyed by `(scan, name, verb, endpoint path)`, content type, bound/value kind |
| `scan_findings` | hygiene/signals findings, rolled up server-side |
| `scan_authdiff` | identity pair, verdicts (BAC/IDOR), create-read sweep counters |
| `scan_evidence` / `scan_evidence_runs` | OpenAPI/Wayback rows + collection attempts |
| `scan_nuclei` | nuclei rows (one per template+host) |
| `scan_source_names` | source-map `names[]` (cap 5,000) |
| `scan_module_exports` | one-hop export→import bindings |
| `scan_exclusions`, `scan_names`, `scan_schedule` | scope, enumeration names, scheduling |
| `vdp_records` | authorisation records (verbatim) |
| `net_runs`, `net_hosts`, `net_ports` | LAN recon, keyed by `run_id` (**never** `scan_id`) |
| `agent_events` | agent log (memory-only heartbeat) |

---

## 8. Safety & scope invariants (do not regress)

- **Loopback only.** The dashboard refuses non-loopback addresses.
- **`netguard` (`jsscan-net`) refuses every non-public address**, by design. `jsscan-netvapt`
  is the only crate allowed to dial RFC1918, and only after `ValidateCIDR` (`/22`..`/32`) and
  `PrefixOnInterface`. Never relax `netguard` to make a LAN tool work.
- **Routed LAN scans** require `routed: true`; ARP cannot cross a router, so that mode sends
  SYNs to the gateway MAC. On-link keeps the ARP path.
- **Safe verbs only** at unknown endpoints: GET/HEAD/OPTIONS. No POST ladder.
- **Scope is derived automatically** from the authorisation record (traffic-monotonic:
  patterns can only remove requests). No opt-in checkbox.
- **Secrets are never masked/truncated/redacted** in store, API, stream, dashboard, exports.
  (The operator's own `auth_config` is dropped from the read path.)
- **The agent cannot rewrite its own policy.** The harness gate fences the policy file.
- **Recon tables are `run_id`-scoped** and must never gain a `scan_id`.
- **`data/` is live and sensitive** — gitignored, never commit.

---

## 9. Harness (direct Ollama loop; Pi legacy)

- The agent is an in-process loop (`crates/jsscan-server/src/agent_loop.rs`) driving a
  local Ollama model; the gate and the nine `jsscan_*` tools live in
  `jsscan-harnesspolicy` (`gate.rs`, `tools.rs`) and run against the store directly.
  The Pi extension (`.pi/extensions/jsscan/index.ts`) and RPC supervisor remain as the
  legacy `--pi-autostart` path and are no longer the default.
- Every tool is GET-only (plus the gated scan start), fails closed without a loaded
  policy, and re-hashes the policy on every call. Chat is `POST /api/agent/chat`;
  policy load/arm are `POST /api/agent/policy` / `POST /api/agent/arm`.
- `jsscan_scan_start` is the only write action: three independent locks (policy
  `allow_scan_start`, an operator-armed window, domain in scope). Agent-started scans
  skip nuclei until its stage budget is sane again.
- `harness/tests/` holds the dashboard smoke, stress rig (`stress/`), and the legacy
  extension smoke; `harness/tools/` holds field-precision and model-battery instruments.

---

## 10. Build / run / test

```bash
# Rust-only (the Go tree was deleted at the 2026-12-05 cutover)
cargo build --release -p jsscan-server
cargo build --release -p jsscan-cli
bash _start_serve.sh                       # runs target/release/jsscan-server on 127.0.0.1:8080
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# LAN helper
bash scripts/build-netprobe.sh
sudo setcap cap_net_raw,cap_net_admin=eip bin/netprobe   # after every rebuild

# gates
bash scripts/rust-gate.sh
bash scripts/smoke.sh <store-copy> [scan-id]
bash scripts/parity.sh 0 left.db right.db
```

CI (`.github/workflows/`): `ci.yml` (rust fmt/clippy/tests, netprobe, RustSec audit, knowledge
check), path-filtered `rust.yml`, and `knowledge.yml`.

---

## 11. Docs index

| Doc | Read it for |
| --- | --- |
| `README.md` | Project overview, status (under active development), build/run |
| `README_UI.md` | Dashboard UI architecture and data flow |
| `docs/STATE-OF-PLAY.md` | **The single page** — what is built, what is weak, what is left |
| `docs/PROJECT-CHANGELOG.md` | Detailed change history, §3.x numbered behaviours |
| `docs/RUST_PORT.md` | Rust conversion ledger, one wave per commit, crate inventory |
| `docs/PLATFORM.md` | Module registry contract, `/api/m/<id>`, table ownership |
| `docs/TRIAGE_PIPELINE.md` | AST sinks, token decoders, verdicts, SQL correlate |
| `docs/IMPROVEMENT-ROADMAP.md` | Earlier improvement roadmap (kept as a decision record) |
| `docs/ENUM_STAGE_PLAN.md`, `docs/JS_SECRET_RESEARCH.md`, `docs/PLATFORM_*_PLAN.md` | Historical plans / research |
| `docs/plan-2026-10-23.md` | Archived execution plan and its progress log |
| `research/knowledge/README.md` | Knowledge packs: authoring → compiled artifact → runtime |
| `research/knowledge/schema.md`, `lifecycle.md` | Row contract and propose → retire lifecycle |
| `harness/README.md` | Agent harness (direct Ollama loop, policy gate, tools) |
| `AGENTS.md` | Standing context/rules for any agent working here |

---

## 12. Querying the map (graphify)

The knowledge graph was historically built offline from the tree and is not committed
(`graphify-out/`). Rebuild it on the current Rust tree with `graphify update .` before using
queries such as:

```bash
graphify query "how does secret verification work?"
graphify explain "Crawl"
graphify god-nodes --top 15
```

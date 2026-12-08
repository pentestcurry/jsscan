# JS Scanner — Project Map

> One-page map of the whole project: purpose, the two implementations, the pipeline, every
> component, the data model, the safety invariants, and where the docs live.
>
> Generated 2026-10-31 from the tree plus the graphify knowledge graph
> (full corpus: 781 files → `graphify-out/graph.json`: 8,459 nodes · 24,611 edges ·
> 392 communities, from 654 code files + 126 docs + 1 paper).
> The graph output is local build output and is not committed; the 2026-11-03 size
> cleanup removed the 73 MB snapshot. Rebuild it before using §12.
> This is a navigation aid, not a replacement for `docs/STATE-OF-PLAY.md`.

---

## 1. What the project is

`jsscan` ("JS Scanner") is a **local-first, authorised security-testing toolkit**:

- subdomain enumeration (passive sources + external tools + brute-force),
- live host probing (HTTP/HTTPS, tech hints, TLS/JA3S/JA4S, takeover, ECH),
- a **JS-aware crawl** that extracts routes, parameters, secrets and findings,
- an external **nuclei** pass,
- independent evidence collection (OpenAPI, Wayback, archives),
- authorisation discovery (VDP / security.txt) and scope derivation,
- a **loopback-only dashboard** that hosts the scanner and other modules,
- a LAN discovery module (`netvapt`) driven by a Rust raw-socket helper (`netprobe`).

**Hard posture:** loopback-only server, RFC1918 refused by `netguard` except in `netvapt`,
GET/HEAD/OPTIONS-only probing, rate limits, DNS pinning, scope guards. It is not a bug finder;
active mutations prove one request at a time.

---

## 2. Two implementations (Go is the oracle, Rust is the port)

| | Go tree | Rust tree |
| --- | --- | --- |
| Status | **Oracle** — every behaviour is defined here | Port, crate per subsystem, still being cut over |
| Location | `cmd/`, `internal/` | `crates/` |
| Size | module `jsscan`, Go 1.26 | **25 crates, 62,656 lines, 844 tests** |
| HTTP server | `cmd/serve` | `crates/jsscan-server` (61/61 routes registered) |
| CLI | `cmd/enum`, `cmd/triage` | Go-only for now |
| Ledger | `docs/PROJECT-CHANGELOG.md` | `docs/RUST_PORT.md` |
| Gates | `go test`, dashboard smoke | `scripts/parity-routes.sh`, `parity-mutations.sh`, `rust-gate.sh` |

The Rust server serves the same embedded UI and reads the same SQLite store. Still Go-only per
`README.md`: the two CLIs, form login/token refresh, the GraphQL introspection probe, enum
fabrication rules, and the cutover itself.

```
                 ┌──────────────────────────────────────────────┐
                 │             cmd/serve  (Go)                  │
   operator ───▶ │  crates/jsscan-server (Rust, 61/61 routes)   │
                 │  loopback 127.0.0.1:8080 · embedded SPA       │
                 └───────────────┬──────────────────────────────┘
                                 │ REST + SSE + JSONL
                                 ▼
                 ┌──────────────────────────────────────────────┐
                 │  Runner / Supervisor (pipeline state machine)│
                 └───┬───────────┬───────────┬───────────┬──────┘
                     ▼           ▼           ▼           ▼
                enumerate → live probe → crawl → nuclei pass
                                  │
                                  ▼
                 ┌──────────────────────────────────────────────┐
                 │  Store (SQLite, WAL + reader pool)           │
                 │  BatchWriter: 5 kinds, one tx per flush      │
                 └──────────────────────────────────────────────┘
                     ▲                       ▲
        per-module tables            netvapt ← netprobe (Rust raw socket)
```

---

## 3. Repository layout

| Path | What it is |
| --- | --- |
| `cmd/enum` | CLI: `discover`, `compare`, `tools` (no HTTP server) |
| `cmd/serve` | Loopback HTTP server, embedded SPA, REST + SSE + JSONL |
| `cmd/triage` | Offline triage CLI (AST sinks, policy status, dossiers) |
| `internal/` | Go packages — the oracle (25 packages) |
| `crates/` | Rust port — 25 crates |
| `netprobe/` | Rust raw-socket helper, **excluded from the workspace**, own lockfile |
| `harness/` | Pi agent harness (7 read-only GET tools + policy/scope gate), stress rig, tools |
| `.pi/`, `.pi-runtime/` | Harness extension + pinned Pi runtime (npm, node_modules ignored) |
| `scripts/` | Build, parity, verification, stress helpers |
| `docs/` | Roadmaps, changelogs, state of play, this map |
| `data/` | Live SQLite + exports — **sensitive, gitignored, never commit** |
| `research/`, `wordlists/`, `testdata/` | Research notes, brute-force wordlists, fixtures |
| `bin/` | Deployed helper binary (`bin/netprobe`) |

---

## 4. Pipeline

Order is fixed: **enumerate → live probe → crawl (ends with the nuclei pass) → done.**
Only `crawl` produces URLs, parameters and secrets.

```
 enumerate ──▶ live probe ──▶ crawl ──▶ nuclei ──▶ done
 (sources +    (HTTP/TLS/     (routes,   (external
  tools +       takeover/      params,    binary)
  brute)        ECH)           secrets)
```

Stage facts worth knowing:

- **Ascan probes its own apex** (`withTargetHost`); the scope rules never exclude the apex.
- **A crawl is unlimited** (rate/per-host/scope guards stay; Stop remains).
- **Stop captures the pending frontier** → `scans.crawl_frontier_json`; resume restores it.
- **A re-crawl re-traverses** URL→body-hash pairs; only changed bodies are re-analysed.
- **Nuclei** defaults to six measured tags, 8 targets; results persist even on timeout.
- **Evidence and Render** are **operator actions**, never scan stages.

---

## 5. Component map

### 5.1 Recon / enumeration

| Go | Rust | Responsibility |
| --- | --- | --- |
| `internal/enum`, `brute`, `dns` | `jsscan-enum`, `jsscan-brute`, `jsscan-net` | passive sources (certspotter, github, urlscan, wayback, ct, …), external tools, permutations, wildcard profiles, DoH |
| `internal/netguard`, `ratelimit` | `jsscan-net` | DNS-pinned dialer, token buckets |
| `internal/auth` | `jsscan-auth` | cookie jar, 401 recovery, form login |

### 5.2 Live probing / TLS

| Go | Rust | Responsibility |
| --- | --- | --- |
| `internal/live` | `jsscan-live` | HTTP/HTTPS probing, tech hints, takeover, ECH |
| `internal/tls` | `jsscan-tls`, `jsscan-net::ja4s` | certs, JA3/JA3S, wire-derived JA4S |

### 5.3 Crawl / JS analysis

| Go | Rust | Responsibility |
| --- | --- | --- |
| `internal/crawl` | `jsscan-crawl` | fetch, HTTP/1, HTML, source maps, webpack/vite/Next chunks, config probe, GraphQL, auth-diff, module binding, robots/sitemap, pooled TLS analysis |
| `internal/secrets` | `jsscan-secrets` | 139 detector types + entropy/confidence, decode pass, 63 read-only verifiers (`jsscan-triage registry` prints the counts) |
| `internal/signals` | `jsscan-signals` | DOM sinks, postMessage, prototype pollution, JWT/claims, middleware |
| `internal/astsink`, `introspect` | `jsscan-astsink`, `jsscan-policy` | AST call-site buckets, token decoders, two-tier verdicts |

### 5.4 Active / external passes

| Go | Rust | Responsibility |
| --- | --- | --- |
| `internal/nuclei` | `jsscan-nuclei` | external nuclei wrapper, process-group kill, budget, result normalisation |
| `internal/evidence` | `jsscan-evidence` | OpenAPI discovery, Wayback, archived bundles |
| `internal/render` | `jsscan-render` | out-of-process headless browser, `--dump-dom`, DOM canary |
| `internal/vdp` | `jsscan-vdp` | security.txt / platform scope / disclose.io / own-site probe → verdict |
| `internal/netvapt` + `netprobe/` | `jsscan-netvapt` + `netprobe` | LAN discovery; scope validation in Go/Rust, wire in the Rust helper |

### 5.5 Platform, orchestration, storage, UI

| Go | Rust | Responsibility |
| --- | --- | --- |
| `internal/platform` | `jsscan-runner`, `jsscan-store` | pipeline state machine, supervisor, hub, SQLite store, BatchWriter |
| `internal/module` | `jsscan-module` | tool registry, `/api/m/<id>` mounting |
| `cmd/serve` | `jsscan-server` | HTTP app, routes, export, replay, streams, UI |
| — | `jsscan-parity` | Go↔Rust store diff (Rust-only instrument) |
| `internal/pimodel`, `harnesspolicy`, `policy`, `correlate` | `jsscan-pimodel`, `jsscan-harnesspolicy`, `jsscan-policy` | agent model config, policy build/validate, offline triage |

### 5.6 Shared

| Go | Rust | Responsibility |
| --- | --- | --- |
| `internal/platform/types.go` etc. | `jsscan-core` | models, time, TLS info, test temp dirs |
| `internal/testtemp` | `jsscan-core::testtemp` | Windows-safe temp dirs |

---

## 6. Dashboard / modules

- **Root routes** belong to the scanner. Every other tool registers at `/api/m/<id>` and is
  listed by `GET /api/modules` (contract: `docs/PLATFORM.md`).
- **Tabs:** History, Launch, Scan (URLs, Secrets, Parameters, Findings, Hygiene, Changes, TLS,
  Modules, Nuclei, Evidence, Authorization, Diff), Agent, Modules.
- **Modules today:** scanner (default), Network Recon (`netvapt`), plus new tools via the
  registry. A tool owns its own tables; it must not add columns to `scans`.
- **Heavy reads** use the WAL `mode=ro` reader pool; the writer stays single. The scan-open
  payload is a **shell** (no row arrays); rows travel through `/secrets`, `/params`, `/hosts`,
  `/names`.
- **The UI is embedded at build time** — after editing `cmd/serve/ui/*`, rebuild the server.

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
| `agent_events` | Pi agent log (memory-only heartbeat) |

---

## 8. Safety & scope invariants (do not regress)

- **Loopback only.** The dashboard refuses non-loopback addresses.
- **`netguard` refuses every non-public address**, by design. `netvapt` is the *only*
  package allowed to dial RFC1918, and only after `ValidateCIDR` (`/22`..`/32`) and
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
# Rust (the server since the Go cutover; Go remains only as history)
bash _start_serve.sh                      # build + run dashboard (in-process Ollama loop) on 127.0.0.1:8080
cargo build --release -p jsscan-server
cargo test -p jsscan-server -p jsscan-store -p jsscan-harnesspolicy
JSSCAN_ADDR=127.0.0.1:8080 ./target/release/jsscan-server data/scans.db \
  --policy harness/policy/jsscan.policy.md
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo fmt --all -- --check

# LAN helper
cargo build --release --manifest-path netprobe/Cargo.toml
sudo setcap cap_net_raw,cap_net_admin=eip bin/netprobe   # after every rebuild
```

CI: `.github/workflows/rust.yml` runs fmt + clippy (`-D warnings`) + tests on changes under
`JS_SCANNER/crates/**`.

---

## 11. Docs index

| Doc | Read it for |
| --- | --- |
| `docs/STATE-OF-PLAY.md` | **The single page** — what is built, what is weak, what is left |
| `docs/PROJECT-CHANGELOG.md` | Detailed change history, §3.x numbered behaviours |
| `docs/RUST_PORT.md` | Rust conversion ledger, one wave per commit, parity gates |
| `docs/PLATFORM.md` | Module registry contract, `/api/m/<id>`, table ownership |
| `docs/TRIAGE_PIPELINE.md` | AST sinks, token decoders, verdicts, SQL correlate |
| `docs/ENUM_STAGE_PLAN.md` | Enumeration reliability work |
| `docs/JS_SECRET_RESEARCH.md` | What the secret scanner misses, ranked |
| `docs/PLATFORM_MODULES_PLAN.md`, `PLATFORM_NETVAPT_PLAN.md` | Module and LAN plans |
| `docs/IMPROVEMENT-ROADMAP.md` | Forward roadmap |
| `docs/plan-2026-10-23.md` | Archived execution plan and its progress log |
| `research/knowledge/README.md` | Knowledge packs: authoring → compiled artifact → runtime |
| `research/knowledge/schema.md`, `lifecycle.md` | Row contract and propose → retire lifecycle |
| `harness/README.md` | Pi harness, tools, policy gate |
| `AGENTS.md` | Standing rules for any agent working here |

---

## 12. Querying the map (graphify)

The knowledge graph was built code-only and offline. `graphify-out/` is generated,
not committed; rebuild it with `graphify update .` before running these queries:

```bash
graphify query "how does secret verification work?"
graphify path "ExtractSecrets" "verify.rs"
graphify explain "Crawl"
graphify god-nodes --top 15
graphify affected "ExtractSecrets" --depth 2
graphify update .            # incremental, no API cost
```

Top hubs in the graph (architectural choke points):
`Dir() 102`, `Crawl() 87`, `server 85`, `Response 81`, `OpenStore() 80`,
`ExtractSecrets() 77`, `App 72`, `writeJSON() 60`, `writeErr() 52`, `esc() 48`.

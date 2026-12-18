# JS Scanner (jsscan)

> **Status: under active development.** This is a Rust-only rewrite of the original Go-era scanner and it is still changing — CLI flags, REST endpoints, store schema and behaviour can change between commits. Use it only against systems you are authorised to test.

Local-first, authorised security-testing platform for web / JavaScript attack-surface recon:

- **Subdomain enumeration** — passive sources, external tools, DNS brute-force/permutations, wildcard detection, source health and DNS record pivots.
- **Live probing** — HTTP/HTTPS, tech hints, takeover detection (DoH quorum), TLS / JA4S / certificate / ECH analysis, port sweep, DNS-pinned dialing (`netguard`).
- **JS-aware crawl** — discovery via robots, sitemaps, links, scripts, webpack/vite/Next chunks, source maps and archived bundles; route and parameter extraction (query / body / path / GraphQL); config-path probing; one-hop module bindings; auth-differential replay; re-crawl and resume.
- **Secret detection** — typed detectors, entropy and context tiers, decode pass, read-only provider verifiers, a pinned self-bench corpus.
- **Evidence & authorisation** — OpenAPI / Wayback / archive collection, security.txt and platform scope lookups (VDP), harness policy and scope derivation.
- **Nuclei pass** — optional external `nuclei` stage, bounded and opt-in.
- **Network / VAPT module** — LAN discovery through the `netprobe` raw-socket helper and an engagement VAPT assistant (hypotheses, safe checks, chain planner, reports).
- **Dashboard** — loopback-only (`127.0.0.1:8080`) embedded Svelte 5 SPA with REST, SSE and JSONL streams; hosts tools as modules.
- **Agent harness** — in-process direct-Ollama loop with nine `jsscan_*` tools behind a fail-closed policy gate (the legacy Pi path is opt-in).

The scanner is not a bug finder: active testing is bounded, read-only by default, and proves one request at a time.

## Architecture

![JS Scanner architecture diagram](docs/architecture.jpg)

The one-page component and data-flow diagram (also see [`docs/PROJECT_MAP.md`](docs/PROJECT_MAP.md)).

## Status: under active development

The Go implementation was deleted in the cutover on 2026-12-05. **Rust is the only implementation**:

- 26 workspace crates under `crates/` plus the standalone `netprobe` helper crate (`netprobe/`).
- At the cutover: ~95k lines of Rust, 846 tests, 61/61 API routes registered (one deliberate deferral: `/api/debug/goroutines`).
- Work continues — see the live ledgers before relying on any detail:
  - [`docs/STATE-OF-PLAY.md`](docs/STATE-OF-PLAY.md) — what is built, what is weak, what is left
  - [`docs/RUST_PORT.md`](docs/RUST_PORT.md) — the port ledger and crate inventory
  - [`docs/PROJECT-CHANGELOG.md`](docs/PROJECT-CHANGELOG.md) — change history
  - [`docs/IMPROVEMENT-ROADMAP.md`](docs/IMPROVEMENT-ROADMAP.md) · [`docs/IMPROVEMENT-PLAN-2026-12-08.md`](docs/IMPROVEMENT-PLAN-2026-12-08.md) — roadmap and current plan

Historical documents (`docs/PROJECT-CHANGELOG.md`, `docs/RUST_PORT.md`, dated plans and research notes) record the Go era; this README and the present-state docs describe the current Rust-only tree.

## Requirements

- **Rust 1.95** (`rust-version` in `Cargo.toml`; CI pins 1.95.0)
- A C compiler (bundled SQLite via `rusqlite`)
- **Linux / WSL** is the primary runtime (the launcher is bash)
- Optional, for full scans: the external tools the pipeline can shell out to (`nuclei`, `subfinder`, `assetfinder`, `findomain`, …) — `jsscan-enum tools` reports which are available
- Optional, for the agent: local Ollama
- Optional, for UI work: Node.js 20+ (`crates/jsscan-server/ui-src`)
- Optional, for the knowledge pipeline: Python 3.11

## Build

```bash
cargo build --release -p jsscan-server   # server/dashboard → target/release/jsscan-server
cargo build --release -p jsscan-cli      # CLIs → target/release/jsscan-enum, target/release/jsscan-triage
bash scripts/build-netprobe.sh           # optional LAN helper → ./bin/netprobe
```

`netprobe` is its own crate with its own lockfile and an audited raw-socket surface; it is not linked into the server. LAN discovery needs the capability granted after every rebuild:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip ./bin/netprobe
```

## Run

```bash
bash _start_serve.sh        # requires target/release/jsscan-server; serves http://127.0.0.1:8080
```

or start the binary directly:

```bash
./target/release/jsscan-server data/scans.db --addr 127.0.0.1:8080 \
  --policy harness/policy/jsscan.policy.md
```

- positional argument — SQLite store path (default `data/scans.db`)
- `--addr` / `JSSCAN_ADDR` — listen address (loopback-only; default `127.0.0.1:8080`)
- `--policy` — harness policy file (see [`harness/README.md`](harness/README.md); copy [`harness/policy/jsscan.policy.example.md`](harness/policy/jsscan.policy.example.md) to `harness/policy/jsscan.policy.md` and scope it to the target first)
- `--pi-auto-policy` (default on), `--pi-autostart` — agent flags; auto-policy loads the policy file at startup
- `JSSCAN_DATA` — data directory override for `_start_serve.sh`
- `start-scanner.bat` — convenience Windows/WSL launcher (adjust the repo path inside)

### CLI examples

```bash
./target/release/jsscan-enum discover example.com --source ct --source certspotter --names hosts.txt
./target/release/jsscan-enum compare example.com
./target/release/jsscan-enum tools --json

./target/release/jsscan-triage registry               # live detector/verifier/bench counts
./target/release/jsscan-triage --db data/scans.db status
./target/release/jsscan-triage --db data/scans.db correlate --limit 60
./target/release/jsscan-triage --db data/scans.db dossier --scan <id> --type <type>
```

`jsscan-triage` works on a **copy** of the store by convention (the server holds the live DB open); `introspect` is the only subcommand that writes.

## Repository layout

| Path | What it is |
| --- | --- |
| `crates/` | 26 workspace crates (one per subsystem): `jsscan-core`, `jsscan-store`, `jsscan-secrets`, `jsscan-crawl`, `jsscan-jsparse`, `jsscan-net`, `jsscan-enum`, `jsscan-evidence`, `jsscan-nuclei`, `jsscan-runner`, `jsscan-server`, `jsscan-signals`, `jsscan-live`, `jsscan-vdp`, `jsscan-auth`, `jsscan-policy`, `jsscan-harnesspolicy`, `jsscan-netvapt`, `jsscan-pimodel`, `jsscan-render`, `jsscan-module`, `jsscan-brute`, `jsscan-correlate`, `jsscan-astsink`, `jsscan-parity`, `jsscan-cli` |
| `crates/jsscan-server/ui-src/` | Svelte 5 dashboard source (Vite) |
| `crates/jsscan-server/ui/` | Synced UI build embedded in the server binary — generated, do not hand-edit |
| `netprobe/` | Raw-socket LAN helper crate (separate lockfile) |
| `data/knowledge/` | Compiled, tracked knowledge artifact — the only knowledge input the runtime reads |
| `data/` (rest) | Live scan data, SQLite stores, logs — gitignored, never commit |
| `research/` | Research notes, knowledge authoring source (`research/knowledge/`), tools |
| `docs/` | Design docs and ledgers (`STATE-OF-PLAY.md`, `RUST_PORT.md`, `PROJECT-CHANGELOG.md`, `PLATFORM.md`, `TRIAGE_PIPELINE.md`, …) |
| `harness/` | Agent harness policy template, tests and tools ([`harness/README.md`](harness/README.md)) |
| `scripts/` | Gates/helpers: `rust-gate.sh`, `smoke.sh`, `parity.sh`, `build-netprobe.sh` |
| `testdata/`, `wordlists/` | Test fixtures and the subdomain wordlist |
| `crates/jsscan-secrets/testdata/bench_self.csv` | Self-bench corpus (precision/recall floors asserted by tests) |
| `.github/workflows/` | CI: `ci.yml`, `rust.yml`, `knowledge.yml` (`secret_scanning.yml` excludes the fixture corpus from GitHub secret scanning) |
| `_start_serve.sh`, `start-scanner.bat`, `_collect_logs.sh` | Launchers and log collector |
| `.pi/`, `.pi-runtime/` | Legacy Pi agent extension/runtime (used only with `--pi-autostart`) |
| `AGENTS.md` | Standing project rules / agent context for the Rust tree |

## Dashboard UI

Architecture and data flow: [`README_UI.md`](README_UI.md). The UI is embedded in the binary at build time — after editing `ui-src`:

```bash
cd crates/jsscan-server/ui-src
npm run check
npm run build
node scripts/sync-ui.mjs           # sync into crates/jsscan-server/ui/
cd ../../..
cargo build --release -p jsscan-server
bash _start_serve.sh
```

## Tests & gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

cd netprobe && cargo clippy --all-targets -- -D warnings && cargo test && cd ..

bash scripts/rust-gate.sh                      # fmt + clippy + tests in one gate
bash scripts/smoke.sh <store-copy> [scan-id]   # boots the release server and checks read routes
bash scripts/parity.sh 0 left.db right.db      # store-diff parity gate
```

Knowledge artifact (also checked in CI):

```bash
python research/tools/knowledge/validate.py --all
python research/tools/knowledge/build.py --all --check
```

- Detection quality: the self-bench corpus `crates/jsscan-secrets/testdata/bench_self.csv` is asserted by the test suite; `jsscan-triage registry` prints live detector/verifier/bench counts.
- CI (`.github/workflows/`): `ci.yml` runs rustfmt, clippy `-D warnings`, workspace tests, the netprobe crate, a RustSec audit and the knowledge check; `rust.yml` runs path-filtered Rust checks; `knowledge.yml` validates the knowledge artifact.

## Documentation

| Doc | Contents |
| --- | --- |
| [`docs/PROJECT_MAP.md`](docs/PROJECT_MAP.md) | One-page map of the project |
| [`docs/STATE-OF-PLAY.md`](docs/STATE-OF-PLAY.md) | What is built, what is weak, what is left |
| [`docs/RUST_PORT.md`](docs/RUST_PORT.md) | Rust port ledger and crate inventory |
| [`docs/PROJECT-CHANGELOG.md`](docs/PROJECT-CHANGELOG.md) | Change history |
| [`docs/PLATFORM.md`](docs/PLATFORM.md) | Platform / module-host contract |
| [`docs/TRIAGE_PIPELINE.md`](docs/TRIAGE_PIPELINE.md) | Offline triage pipeline |
| [`docs/IMPROVEMENT-ROADMAP.md`](docs/IMPROVEMENT-ROADMAP.md) | Historical improvement roadmap (decision record) |
| [`README_UI.md`](README_UI.md) | Dashboard architecture and data flow |
| [`harness/README.md`](harness/README.md) | Agent harness (Ollama loop, policy, tools) |
| [`research/README.md`](research/README.md) | Research notes and knowledge pipeline |
| [`AGENTS.md`](AGENTS.md) | Standing rules / agent context for the Rust tree |

## Security & scope

- **Authorised testing only.** Scope is enforced through the authorisation (VDP) lookup, harness policies and per-scan exclusions — respect them.
- **Loopback only.** The dashboard binds to `127.0.0.1` by default and refuses non-loopback addresses.
- **Secrets are stored verbatim by design** so they can be verified. `data/` holds sensitive live scan data and is gitignored — never commit stores, exports or logs.
- Probing is passive-first and rate-limited; active mutation is opt-in and bounded.
- The agent is fail-closed: without a loaded policy nothing is callable, and a mutated policy blocks until the operator reloads it.

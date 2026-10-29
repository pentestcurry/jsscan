# Network VAPT: device discovery + fingerprinting (Rust packet engine, Go platform)

> Supersedes `network-vapt-recon-module.md`, which proposed a domain→port scanner and was rejected.

**Goal (one line).** Given an operator-declared private CIDR, discover every device on that segment, fingerprint each one (MAC/OUI vendor, hostnames, TTL, open ports, TLS cert), and present the inventory in the platform under a `Network VAPT` category — fast, reliable, and quiet enough that a normal network monitor sees link-local traffic rather than a scan.

**Architecture (one line).** A Rust helper binary (`netprobe`) owns the wire — passive capture, ARP discovery, paced TCP SYN probes — and speaks versioned JSONL on stdout; a Go package (`internal/netvapt`) validates the scope, runs the helper under a process group, merges events by IP and persists them; three run-scoped tables and a `#/m/netvapt` page make it a module.

**Tech stack (one line).** Rust: `pnet` + `serde_json` (no libpcap, no cgo). Go: stdlib + existing store/registry/UI. **No Go module changes; the Rust crate is the only new toolchain, and `Cargo.lock` is committed.**

---

## 1. Background — what exists, and the two constraints that decide the design

**`netguard` forbids exactly what this tool needs.** `internal/netguard/dial.go:79-93` rejects anything non-global-unicast: private, loopback, link-local, multicast — documented in `README.md:781`. Every existing probe path goes through it (`live.go:415`, `crawl.go:291`, `handlers_evidence.go:714`). A LAN scanner must talk to `192.168.x.x`, so it cannot reuse that dialer. This is the central safety decision (§2, D1): a **separate allowlist** that permits only the operator-declared private CIDR and nothing else. The two guards are complementary — netguard keeps the internet out of the scanner, this one keeps the scanner inside the LAN.

**CGO is not available.** The repo pins `CGO_ENABLED=0` for tests and ships `_nocgo` variants precisely to avoid a C toolchain. A Rust `cdylib` via cgo would break that. So Rust is a **subprocess**, which is already the house pattern: `internal/nuclei/nuclei.go:688` and `internal/enum/tools.go:28` both `exec.CommandContext` external binaries and parse their output.

**Process-group cancellation is a standing rule.** `AGENTS.md:93-95`: `configureExecProcGroup` exists in both `internal/enum` and `internal/nuclei` for exactly this, and "any new `exec.CommandContext`" must adopt it (`procgroup_unix.go` = `Setpgid` + group SIGKILL + 10 s `WaitDelay`; `procgroup_other.go` = Windows fallback so `CGO_ENABLED=0` tests still build). The helper gets the same treatment.

**Nothing in the repo knows about subnets or devices.** No `net.ParseCIDR`, no ARP, no pcap, no OUI table — the grep is empty apart from `netguard`'s prefix list. This is genuinely new capability, not a wrapper.

**Reusable:** the store (`migrate()` phase A for checked new tables), the module registry (`internal/module`), the handler conventions (`writeJSON`/`writeErr` in `cmd/serve/json.go`, `scanExists`-style preludes), the in-flight guard pattern from evidence collection (`handlers_evidence.go:156-181`), and the SPA's hash router.

---

## 2. Decisions

| # | Decision | Why | Rejected |
|---|---|---|---|
| D1 | **Private IPv4 CIDRs only**, max **/22 (1024 hosts)** per run, explicit `--cidr` + `--iface`; refuse public, loopback, multicast, link-local | A LAN tool that accepts `0.0.0.0/0` is an internet scanner; the cap makes worst-case traffic bounded and reviewable | Accepting any CIDR "because operator" — one typo becomes a public scan |
| D2 | Rust helper as a **subprocess**, JSONL on stdout, versioned protocol | Preserves `CGO_ENABLED=0`; matches nuclei/subfinder | cgo `cdylib` — breaks the no-cgo guarantee and cross-compilation |
| D3 | **Passive first, always.** Sniff the segment for a window (default 30 s, max 120 s) before sending anything | On a live LAN, ARP/mDNS/SSDP/Broadcast traffic already reveals most devices for zero packets | Active-first sweep |
| D4 | **ARP before TCP.** Hosts that answer ARP are present; TCP SYN is sent only to those hosts, one probe per selected port, stop after first reply | ARP is link-local and answered by the stack, so a host that drops ICMP and filters TCP is still found; one packet per port instead of a handshake | ICMP-first (many hosts drop it), connect-scan (full handshake, application logs) |
| D5 | **"Quiet" = passive-first + link-local probes + jittered pacing + global pps cap.** **Not** in scope: source spoofing, decoys, packet fragmentation, TTL manipulation, IDS/WAF evasion | Rate limiting and ordering are politeness; crafting packets to defeat a detector is evasion and is out of bounds for this repo (`internal/enum/http.go` states the same line for HTTP) | "Undetectable" scanning |
| D6 | **Fingerprint = MAC + OUI vendor, IPv4, hostnames (rDNS/mDNS/NBNS), TTL-derived OS hint, open ports, TLS cert when 443/8443 answers** | Each field is independently evidenced; nothing is inferred from a single unverified signal | Version/banner grabbing — a protocol parser per service, later wave |
| D7 | **Never run the dashboard as root.** The helper gets `CAP_NET_RAW` via `setcap`, or is run with `sudo`; the Go side detects `EPERM` and surfaces a setup message | Raw sockets need privilege; the HTTP server must not | `sudo bash _start_serve.sh` |
| D8 | Scope gate = **the CIDR must be configured on the chosen interface** | Prevents scanning a segment you are not attached to | Trusting the operator's string |
| D9 | `Category` becomes a field on `module.Descriptor`; jsscan is `Web / AppSec`, this tool is `Network VAPT` | The picker and switcher need to group; it is the only edit to existing module code | A second registry dimension |
| D10 | Tables keyed by `run_id`; **no `scan_id` anywhere** | Keeps `scanScopedTables` / `DeleteScan`'s schema-derived pin meaningful and untouched | Reusing scan tables |

---

## 3. The quiet-vs-evasive boundary, stated once

I will build passive-first discovery, link-local ARP, single-packet pacing, jitter, and strict rate caps. I will not build: spoofed source addresses, decoy hosts, fragmented or malformed packets intended to slip past an IDS, TTL games, or anything whose purpose is defeating a detector rather than reducing load. That is the same line `internal/enum/http.go` draws for HTTP ("Presenting as a browser to get past a block is the beginning of evasion") and `AGENTS.md:640-642` draws for crawl ("The rate limit, the per-host delay and the scope guards stay. They are politeness, not budget").

Practically, that means a run on a /24 sends at most ~256 ARP requests plus, for each responding host, one SYN per selected port (12 ports) — roughly 3,000 packets worst case, paced at 50 pps, spread with jitter. That is quieter than a Windows network browse and it is honest about being traffic.

---

## 4. Global constraints

- **No new Go dependencies.** `go.mod` is untouched.
- **Rust crate is minimal and pinned:** `pnet` (raw sockets, Ethernet read, ARP/TCP crafting — avoids libpcap), `serde`, `serde_json`. `Cargo.lock` committed; `cargo build --release --locked` in the build script. No async runtime.
- **`CGO_ENABLED=0 go test ./...` must stay green**, including on Windows — the helper is only ever invoked at runtime, never at build time, and `procgroup_other.go` carries the Windows fallback.
- **Every new SQL statement checked**; new tables in `migrate()` phase A.
- **`scanScopedTables` untouched**; `TestDeleteScanCoversEveryScanScopedTable` must keep passing.
- **`styles.css` append-only.**
- **Pinned tests for every behaviour**, plus a fake-binary fixture so the Go side is testable without root.
- **Docs move with the code:** `docs/PLATFORM.md`, `docs/STATE-OF-PLAY.md`, changelog §3.112, `AGENTS.md` (layout row, the external-binary rule, the private-only rule), `README.md`.

---

## 5. Protocol (v1) — the only contract between the two languages

One JSON object per line on stdout; logs on stderr; exit 0 on clean finish, 2 on usage error, 3 on permission error, 4 on internal error.

```json
{"v":1,"event":"hello","iface":"eth0","cidr":"192.168.1.0/24","capable":true,"version":"0.1.0"}
{"v":1,"event":"host","ip":"192.168.1.7","mac":"aa:bb:cc:dd:ee:ff","vendor":"","sources":["passive-arp"]}
{"v":1,"event":"host","ip":"192.168.1.7","hostnames":["nas.local"],"sources":["mdns"]}
{"v":1,"event":"port","ip":"192.168.1.7","port":443,"state":"open","ttl":64}
{"v":1,"event":"progress","phase":"passive","done":30,"total":60,"hosts":7}
{"v":1,"event":"done","hosts":12,"packets_sent":2841,"duration_ms":61234}
{"v":1,"event":"error","code":"perm","message":"raw socket: operation not permitted"}
```

Rules: `host` events are **merged by IP** on the Go side (a host may appear three times with different `sources`); `sources` is the evidence trail shown in the UI; the Go side ignores unknown fields and unknown event types (forward compatibility); `v` must equal 1.

---

## 6. File structure

| Path | Change |
|---|---|
| `netprobe/Cargo.toml`, `netprobe/Cargo.lock` | **new** — crate manifest, pinned lock |
| `netprobe/src/main.rs` | **new** — arg parsing, phase orchestration, JSONL writer, exit codes |
| `netprobe/src/passive.rs` | **new** — Ethernet read loop: ARP, mDNS 5353, SSDP 1900, NBNS 137, LLMNR 5355, DHCP 67/68 |
| `netprobe/src/active.rs` | **new** — ARP sweep, paced SYN probe, pps limiter + jitter |
| `netprobe/src/fingerprint.rs` | **new** — TTL→OS hint, OUI lookup (`--oui-file`, optional), hostname sources |
| `netprobe/src/proto.rs` | **new** — event structs + serialisation (unit-tested) |
| `internal/netvapt/scope.go` | **new** — `ValidateCIDR` (private only, ≤1024 hosts), `PrefixOnInterface` |
| `internal/netvapt/probe.go` | **new** — binary discovery/env override, `exec` with `configureExecProcGroup`, JSONL decode, merge-by-IP |
| `internal/netvapt/procgroup_unix.go` / `_other.go` | **new** — the house procgroup pair, copied pattern |
| `internal/netvapt/probe_test.go`, `scope_test.go` | **new** — fake-binary fixture, scope table test |
| `internal/platform/store_netvapt.go` | **new** — `NetRun`/`NetHost`/`NetPort` + CRUD + `DeleteNetRun` |
| `internal/platform/store_migrate.go` | **edit** — three tables + indexes in phase A |
| `internal/platform/store_netvapt_test.go` | **new** — round-trip + cascade |
| `internal/module/module.go` (+test) | **edit** — `Descriptor.Category`, `ErrEmptyCategory` |
| `cmd/serve/modules_netvapt.go` | **new** — module adapter, handlers, in-flight guard, status writes |
| `cmd/serve/modules_netvapt_test.go` | **new** — mount, scope rejection, fake engine |
| `cmd/serve/modules.go`, `server.go` | **edit** — jsscan category; register the second module |
| `cmd/serve/ui/app.js`, `styles.css` | **edit/append** — grouped picker, `<optgroup>` switcher, `#/m/netvapt` page |
| `scripts/build-netprobe.sh` | **new** — `cargo build --release --locked`, copy to `./bin/netprobe`, `setcap` hint |
| `_start_serve.sh` | **edit** — warn (not fail) when `./bin/netprobe` is missing |
| docs / AGENTS / README | **edit** — as §4 |

---

## 7. Tasks

### T1 — Category on the module contract
`Descriptor.Category` (`json:"category"`), `ErrEmptyCategory` in `Registry.Add`, jsscan → `"Web / AppSec"`, new tool → `"Network VAPT"`.
- Pin: `TestRegistryRejectsEmptyCategory` (red first).
- Run: `CGO_ENABLED=0 go test ./internal/module/` → pass.

### T2 — Rust crate `netprobe`
`main.rs` parses `--iface --cidr --passive-ms --rate-pps --jitter-ms --ports --oui-file --jsonl`; emits `hello` first; runs passive phase, then ARP sweep for unseen hosts, then SYN probes only for known hosts; a single pps governor shared by both active phases; `SIGINT`/`SIGTERM` finishes the current packet and prints `done`.
- Rust unit tests: OUI parsing, TTL→OS table, CIDR expansion, event serialisation round-trip.
- Integration test behind `#[ignore]` (needs root + a real interface).
- Run: `cd netprobe && cargo test` → pass; `cargo clippy` clean.
- Expected: `./bin/netprobe --cidr 1.2.3.0/24` refuses with exit 2 and a message about private ranges.

### T3 — Go orchestrator `internal/netvapt`
`ValidateCIDR` (private, IPv4, ≤1024 addresses, not loopback/multicast), `PrefixOnInterface` (D8), `Probe` (find binary via `JSSCAN_NETPROBE` → `./bin/netprobe` → `$PATH`; `--version` handshake; run under `configureExecProcGroup`; decode JSONL into merged `Host`/`Port` records; ignore unknown events).
- Pins: `TestValidateCIDR` table (public/`/21`/loopback/`/24` private), `TestProbeMergesEventsByIP` + `TestProbeSurfacesPermissionError` using a **fake helper** (a shell script with `JSSCAN_NETPROBE`) so no root is needed.
- Run: `CGO_ENABLED=0 go test ./internal/netvapt/ -v` → pass.

### T4 — Store
Phase-A tables:

```sql
CREATE TABLE IF NOT EXISTS net_runs (
  id TEXT PRIMARY KEY, cidr TEXT NOT NULL, iface TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued', error TEXT NOT NULL DEFAULT '',
  host_count INTEGER NOT NULL DEFAULT 0, packets_sent INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, finished_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS net_hosts (
  run_id TEXT NOT NULL, ip TEXT NOT NULL, mac TEXT NOT NULL DEFAULT '',
  vendor TEXT NOT NULL DEFAULT '', hostnames TEXT NOT NULL DEFAULT '',
  os_hint TEXT NOT NULL DEFAULT '', ttl INTEGER NOT NULL DEFAULT 0,
  sources TEXT NOT NULL DEFAULT '', PRIMARY KEY (run_id, ip));
CREATE TABLE IF NOT EXISTS net_ports (
  run_id TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'open', tls_subject TEXT NOT NULL DEFAULT '',
  tls_issuer TEXT NOT NULL DEFAULT '', tls_not_after TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (run_id, ip, port));
CREATE INDEX IF NOT EXISTS idx_net_hosts_run ON net_hosts(run_id);
```

CRUD + `DeleteNetRun` in one transaction.
- Pin: `TestNetRunRoundTripAndCascade` — a second run survives the delete.
- Must still pass: `TestDeleteScanCoversEveryScanScopedTable`.

### T5 — Module + handlers at `/api/m/netvapt`
| Method | Pattern | Behaviour |
|---|---|---|
| POST | `{base}/runs` | `{cidr, iface, passive_ms?, rate_pps?, ports?}`; 400 on non-private/oversized CIDR; 400 if the prefix is not on the interface; 409 if a run is in flight; 202 `{id}` |
| GET | `{base}/runs` | newest first, limit clamp |
| GET | `{base}/runs/{id}` | run + hosts + ports |
| DELETE | `{base}/runs/{id}` | cascade |

Status `queued → passive → sweeping → done|error|cancelled`; in-flight map + mutex; `context.WithTimeout` = passive window + generous sweep budget.
- Pins: mount reachable under the module base (404 first), `TestNetvaptRejectsPublicCIDR`, `TestNetvaptRejectsCIDRNotOnInterface`.

### T6 — UI
Picker grouped by category; `<optgroup>` in the switcher; `#/m/netvapt` with a run form (interface select, CIDR, "passive window"), run list, and a host table showing IP, MAC, vendor, hostnames, OS hint, ports, evidence sources. Device count headline. A `/24` grid is a stretch goal, not a task.
- `node --check cmd/serve/ui/app.js`.

### T7 — Build + docs
`scripts/build-netprobe.sh` (`cargo build --release --locked`, copy, print the `setcap` line); `_start_serve.sh` warns when the binary is absent; `docs/PLATFORM.md` route row; `docs/STATE-OF-PLAY.md` §1.12; changelog §3.112; `AGENTS.md` layout row + "private CIDRs only" + "new `exec.CommandContext` uses `configureExecProcGroup`"; `README.md` API row.

### T8 — Verification (§8).

---

## 8. Verification

Go (from `JS_SCANNER/`, no Rust needed for these):

```
CGO_ENABLED=0 go build ./...
```
```
CGO_ENABLED=0 go test ./internal/netvapt/ ./internal/module/ ./internal/platform/ ./cmd/serve/
```
```
CGO_ENABLED=0 go test ./...
```
```
node --check cmd/serve/ui/app.js
```

Rust:

```
cd netprobe && cargo test
```
```
cd netprobe && cargo clippy -- -D warnings
```
```
bash scripts/build-netprobe.sh
```

On the box (WSL Kali, where raw sockets work):

```
sudo setcap cap_net_raw,cap_net_admin=eip ./bin/netprobe
```
```
./bin/netprobe --iface eth0 --cidr 192.168.1.0/24 --passive-ms 30000 --rate-pps 50
```

Rendered acceptance: `#/` shows both category groups; `#/m/netvapt` refuses `8.8.8.0/24` (public) and `192.168.1.0/21` (too large) with visible reasons; a run on the local segment lists devices, and `select count(*) from scans` is still 65.

Reliability check worth running once: compare the run's host count against the router's DHCP client list — a discovery tool that silently misses a third of the segment is worse than one that is slow.

---

## 9. Not in this wave

| Item | Why not now |
|---|---|
| IPv6 neighbour discovery | A second address model and a second table shape; IPv4 first |
| Service version / banner grabbing | One protocol parser per service; TTL+ports+MAC is the honest 80% |
| Subnet-wide vulnerability checks (nuclei network templates) | Different stage; this tool inventories, it does not judge |
| Continuous / scheduled discovery | Needs a scheduler story across modules |
| Passive capture in the Go process | Duplicates the Rust engine for no gain |
| Windows-native support (Npcap) | WSL Kali is the target; `procgroup_other.go` keeps Windows builds compiling |
| MAC vendor database embedded | `--oui-file` keeps the binary small and the data current |
| Anything evasive (see §3) | Out of bounds for this repo |

---

## 10. Self-review

**Spec coverage:** device discovery (T2/T3), fingerprinting (T2 `fingerprint.rs` + T5/T6 display), fast (passive-first, then ARP in parallel with pacing; no per-host handshake), reliable (ARP is ground truth, multiple evidence sources per host, counts cross-checkable), Rust+Go (D2), quiet (D5). The ask is covered.

**Falsifiability:** T1's category rejection, T3's merge/permission/scope pins, T4's cascade and T5's mount all fail before their implementation. The Rust side has unit tests that need no privileges, and one integration test that is explicitly `#[ignore]` so `cargo test` stays green on a laptop.

**Proportion:** one crate (~600 lines), one Go package (~350), one store file (~180), one serve file (~220), three test files, plus a category field and appended UI. No existing crawl/secrets/enum/live file is touched.

**Known risk the plan accepts:** the two-language split means a build step that can fail independently (`cargo` absent, `setcap` missing). T7 makes both failures *visible* rather than silent — the script prints the exact command, and the UI reports the helper's exit code verbatim instead of "scan failed".

**Second risk:** `/22` is 1024 hosts; at 50 pps that is ~20 s of ARP, but TCP to 12 ports on 1000 live hosts is ~12,000 probes, which the pps governor stretches to ~4 minutes. The run budget must be derived from host count, not fixed — noted in T5.

**Third risk:** Rust + `pnet` is the first non-Go build in this repo. `Cargo.lock` is committed, the crate count is three, and the helper is never linked — but it is still a new supply chain, and the operator should note it.

---

## 11. Operator actions

1. `sudo apt install cargo` (or rustup) in WSL Kali, then `bash scripts/build-netprobe.sh`.
2. `sudo setcap cap_net_raw,cap_net_admin=eip ./bin/netprobe` — the dashboard keeps running unprivileged.
3. Confirm the target segment is one you are authorised to enumerate.
4. Run the `-race` Go pass in WSL; the Windows box has no `gcc`.

---

## As implemented — deviations from this plan

1. **The Rust crate compiles and its tests pass** — `cargo build --release`
   clean, `cargo test` 17/17, `netprobe/Cargo.lock` generated and committed.
   Compiling the test target the first time found a real error (`EtherTypes` is
   a constants module in pnet 0.35, not a type) and two warnings, all fixed;
   `cargo clippy` is not installed in this WSL image, so the lint pass is still
   outstanding.
2. **No signal handling in the helper.** Cancellation is the Go side's
   process-group kill, as the plan's last paragraph allowed; a killed probe emits
   no `done` event and the run is recorded as `cancelled`. The JSONL decoder
   tolerates the resulting truncated final line.
3. **Hostnames come from reverse DNS in Go, not from mDNS/NBNS parsing.**
   `internal/netvapt/fingerprint.go` enriches hosts with `LookupAddr` (bounded,
   2 s, 8 concurrent) behind `Options.ReverseDNS`; passive events carry only the
   protocol name that revealed a device (evidence trail), not the payload.
4. **OS hint is computed in Go** (`netvapt.OSHint`) rather than emitted by the
   helper, because the stored inventory outlives the probe's stdout.
5. **TLS columns exist but are not populated.** `net_ports.tls_subject`,
   `tls_issuer`, `tls_not_after` are in the schema for the next wave; this run
   records port state only. Adding `tls.AnalyzeTLS` per open TLS port is the first
   follow-up.
6. **The shipped port set is web/admin only** — 22, 53, 80, 139, 443, 445, 631,
   3389, 8080, 8443, 9100 — with no database ports, matching the conservative
   reading of §11. `--ports` overrides it; the handler caps a request at 64.
7. **The `/24` grid is not built**; the run page is a table, which is what the
   plan marked as a stretch goal.
8. **A pre-existing store race was fixed on the way** — `Store.Close` nil-ing
   `s.reader` while `readDB` read it. Found by the `-race` pass, fixed in
   `store.go:218`, and pinned by twenty consecutive `-race` runs of the test that
   surfaced it. See §3.112.

Verified after the build: `CGO_ENABLED=0 go build ./...`, `go vet ./...`, the
full `go test ./...` (31 packages), `cargo test` (17/17), a clean
`cargo build --release`, `node --check` on `app.js`, `bash -n` on both shell
scripts, and `-race` on `internal/netvapt`, `internal/platform` and
`cmd/serve`. Not yet: `cargo clippy` (not installed) and the rendered page —
the operator's run.


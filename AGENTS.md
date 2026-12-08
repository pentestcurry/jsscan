# JS Scanner — agent context

**Current state (2026-12-08): Rust-only.** The Go tree was deleted in the 2026-12-05
cutover. `crates/` (26 crates) is the implementation and `crates/jsscan-server` is the
dashboard binary; `docs/RUST_PORT.md` is the port ledger and `jsscan-triage registry`
prints the detector/verifier/bench counts. Where this file describes Go-era behaviour,
read it as the contract the Rust port preserves.

Local-first **authorised** security-testing platform: subdomain enumeration, live probing,
a JS-aware crawl (routes, params, secrets), an external nuclei pass, a LAN discovery
module, and a loopback-only dashboard that hosts tools as modules. Linux/WSL is the
runtime. The user runs builds and scans; do not start scans yourself.

## Layout

| Path | What it is |
| --- | --- |
| `cmd/enum` | CLI: `discover`, `compare`, `tools` (enumeration only, no crawl) |
| `cmd/serve` | Loopback HTTP server, embedded SPA (`go:embed ui/*`), REST + SSE + JSONL |
| `internal/enum`, `brute`, `dns` | Passive sources, external tools, bruteforce/permutations, wildcard profiles |
| `internal/live`, `tls` | HTTP/HTTPS probing, tech hints, takeover detection, TLS/JA3/JA3S/certs |
| `internal/crawl` | Crawler, route/param extraction, source maps, soft-404 route verification |
| `internal/secrets` | Secret detectors (139 types today; `jsscan-triage registry` prints the live counts) + entropy/confidence + read-only provider verifiers |
| `internal/astsink`, `introspect`, `policy`, `correlate` | Offline triage stack (roadmap `docs/TRIAGE_PIPELINE.md`): AST call-site buckets, token decoders, two-tier verdicts, SQL correlate |
| `docs/` | Roadmaps and research: `TRIAGE_PIPELINE.md`, `ENUM_STAGE_PLAN.md`, `JS_SECRET_RESEARCH.md` (what the scanner misses on hardcoded credentials, ranked) |
| `harness/`, `.pi/` | Agent harness (M1+M2, `harness/README.md`): the in-process direct-Ollama loop (`crates/jsscan-server/src/agent_loop.rs`) + gate/tools in `jsscan-harnesspolicy` now drive the Agent view; the Pi extension under `.pi/` is the legacy path (`--pi-autostart`). Policy copies gitignored |
| `.pi-runtime/` | Repo-local pinned Pi runtime (`@earendil-works/pi-coding-agent` 1.3.0, npm); `node_modules/` gitignored, manifest/lock tracked |
| `internal/vdp` | Authorization lookup: security.txt, platform scope dumps + disclose.io, own-site policy probe → `Lookup` verdict `platform/own/none/unknown` |
| `internal/nuclei` | Wrapper around the external `nuclei` binary |
| `internal/platform` | Runner state machine, SQLite store, BatchWriter, SSE/JSONL hub |
| `internal/module` | Platform tool registry (`Descriptor`/`Module`/`Registry`). The scanner is the **default** module and owns the root `/api/...` paths; every other tool mounts at `/api/m/<id>` and is listed by `GET /api/modules`. Contract: `docs/PLATFORM.md` |
| `internal/netvapt`, `netprobe/` | LAN device discovery. Go owns scope validation and the subprocess; the Rust helper owns the wire (JSONL protocol v1). Private CIDRs only, `/22`..`/32` (a `/32` is one device), and only on an interface that carries the prefix |
| `internal/netguard`, `ratelimit`, `auth` | DNS-pinned dialer, token buckets, cookie jar + 401 recovery |

Pipeline order: **enumerate → live probe → crawl (which ends with the nuclei pass) → done.**
`crawl` is the only stage that produces URLs, parameters and secrets.

## Commands

```bash
bash _start_serve.sh          # build + run dashboard (in-process Ollama agent loop) on 127.0.0.1:8080
bash _collect_logs.sh         # Linux log collector (build, vet, tests, optional live scan)
CGO_ENABLED=0 go test ./...   # what works on Windows; cgo/tree-sitter OOMs there
go test -race -tags integration ./...   # on Linux: integration tests are behind a build tag
```

## Standing rules

- **Never mask, truncate or redact secret values** — store, API, JSONL stream, dashboard and
  every export (especially plain-text) carry them verbatim so they can be verified.
- Secrets now include **unnamed high-entropy strings** (`high_entropy_string`, low severity,
  capped at 200 per body), so "the scan found no secrets" is no longer a plausible conclusion on
  a JS-heavy target — look at the entropy and confidence columns. Config shipped as base64
  (`atob("…")`) is unwrapped one level and those findings are labelled `(base64-decoded)`. The
  crawl also probes ~40 config paths per host (source `config-probe`), can be told to ignore
  robots.txt (`ignore_robots`) and to fetch third-party scripts (`fetch_external_scripts`) —
  each off by default and each a separate decision from `unlimited`.
- **The UI is embedded at build time.** After editing `cmd/serve/ui/*`, the dashboard shows
  nothing new until it is rebuilt. `/assets/` and the index shell (`handleIndex`) send
  `Cache-Control: no-store` for that reason — a cached shell would keep an old header (no
  Agent nav/pill) even when `app.js` is fresh.
- `cmd/serve/ui/styles.css` is a compact hand-maintained theme. Add rules at the end; do not
  rewrite it — it has been replaced out-of-band before.
- **The dashboard hosts modules; keep the seam.** Platform endpoints live in
  `routesHost` (`cmd/serve/server.go`), the scanner's own table in `routesJSScan`, and every
  future tool registers through `newRegistry` (`cmd/serve/modules.go`) — never register a
  module's route in `routesHost`, never call `mux.HandleFunc` for a module outside its
  `Register`, and never give a second module `Default: true` (the scanner owns the root
  paths, which is why its 90 routes and the pinned contract tests never had to move).
  Non-default modules prefix their patterns with the `base` the host hands them
  (`/api/m/<id>`). Adding a tool must not add columns to `scans`: a tool owns its own
  tables. Recipe: `docs/PLATFORM.md`.
- **Knowledge has exactly two homes.** `research/knowledge/` is the authored source: Markdown,
  citations, safety/status/reviewed fields, and rejected hypotheses. `data/knowledge/` is the
  generated runtime artifact (`catalog.json` + `manifest.json` with schema version, counts,
  build hash and date). Runtime reads `data/knowledge/` only — never hardcode port tables,
  scan profiles or CVE ranges in Rust/Go, and never hand-edit the artifact. A row is a
  hypothesis; only `status=implemented` + `safety=passive|safe` + an implemented tool/interpreter
  chain may run. `state_changing` rows are manual and require a rollback. Before a check runs,
  `assess` dismisses hypotheses whose host/port/version evidence is gone; confirmed safe checks
  become findings, negatives dismiss, and inconclusive results stay proposed. Regenerate and gate:
  `python research/tools/knowledge/validate.py --all`,
  `python research/tools/knowledge/build.py --all`, `... --check`.
- **Private space belongs to `netvapt`, not `netguard`.** `netguard` refuses every
  non-public address by design; `internal/netvapt` is the only package allowed to
  dial RFC1918, and only after `ValidateCIDR` (private, `/22`..`/32`) and
  `PrefixOnInterface`. Never relax netguard to make a LAN tool work, and never add
  a CIDR path that skips those two checks. **Routed targets are allowed only when
  the request says `routed: true`** — ARP cannot cross a router, so that mode
  skips the ARP sweep and sends every SYN to the gateway's MAC; on-link targets
  keep the ARP path because it also yields the MAC.
- **A net run reconciles on restart and claims its prefix, not its spelling.** At startup a
  `queued`/`running` run becomes `cancelled` (its worker died with the process) and an
  authorised engagement's safe-check chain resumes; `192.168.1.0/24` and `192.168.1.5/32`
  conflict. The VAPT assistant/engagement flow is Rust-only until cutover, and the Rust
  external-engine path requires the helper for the attachment gate.
- **Release is `panic = "abort"` by decision.** Unwinding past the single SQLite writer
  leaves an unknown transaction state; `main` installs a panic hook first, startup
  reconciliation handles the restart, and netprobe matches. Debug tests never exercise
  abort semantics.
- **The Rust helper is a subprocess, never a cgo dependency.** `go build` stays
  `CGO_ENABLED=0`-clean; the helper speaks JSONL protocol v1
  (`netprobe/src/proto.rs` ↔ `internal/netvapt/probe.go`), and its
  `exec.CommandContext` uses `configureExecProcGroup` like every other external
  binary in this repo.
- **Quiet is not evasive.** Passive-first, pacing and jitter are in scope; source
  spoofing, decoys, fragmentation and TTL games are not. Recon tables are
  `run_id`-scoped and must never gain a `scan_id`.
- Prefer the standard library; no new dependencies without asking.
- Probing stays safe: GET/HEAD/OPTIONS only, never POST at un-fingerprinted endpoints, and
  keep netguard pinning, rate limits and scope guards intact.
- `data/` (SQLite, exports) is live scan data, sensitive and gitignored — never commit it.

## State of play

Detailed change history lives in `docs/PROJECT-CHANGELOG.md`; **the single page that answers
"what is built, what is weak in it, and what is left" is `docs/STATE-OF-PLAY.md`** — read it
before touching the pipeline. **The Rust conversion** (`crates/`, 25 crates, 62,656 lines,
844 tests) has its own ledger: **`docs/RUST_PORT.md`** — one wave per commit, the parity
gates in `scripts/` (`parity-routes.sh`, `parity-mutations.sh`, `rust-gate.sh`), and every
operator instrument (stress API suite, dashboard smoke, CDP clicker) passing against the
Rust server. The Go tree remains the oracle until cutover; a wave is one crate-sized unit
proven by value comparison, never by "it compiles". The Rust server binary is
`crates/jsscan-server` (`cargo build -p jsscan-server`; `--policy`/`--addr` flags and the
positional store path mirror the Go flags), and the live probe pipeline + nuclei stage arm
via the process-level switches the binary sets. **The LAN module's helper deploys to
`bin/netprobe`** (the resolver checks it directly, plus the repo build output and PATH) and
real discoveries need `sudo setcap cap_net_raw,cap_net_admin=eip bin/netprobe` — re-applied
after every helper rebuild, because replacing the file drops the capability. The two facts that matter most: **a re-crawl re-traverses** —
the runner hands the crawler URL→body-hash pairs rather than a skip list, so entry points are
re-fetched and only changed bodies are re-analysed, while a *resume* refuses what the
stopped run just fetched **and restores its pending frontier** (`crawl_frontier_json`, §3.70)
so the discovered-but-unfetched URLs continue instead of the stage restarting from the
seeds; and **the scanner does bounded active testing, behind flags** — the
auth-differential replay mutates path and body identifiers to confirm an IDOR, query
parameters are varied with a canary, and found credentials are verified read-only when
`verify_secrets` asks. It is still not a bug finder: a mutation proves one request, and
`potential_bac` rows that could not be mutated stay triage flags.

Git history exists (initialised 2026-10 from a full codebase snapshot), so there is history to
bisect.

Behaviours fixed in the 2026-10-17 batch (changelog §3.23) that a fresh session must not
accidentally reintroduce:

- External enumerators **and** external nuclei runs use a **process-group kill** — the helper
  `configureExecProcGroup` exists in both `internal/enum` (`procgroup_unix.go`) and
  `internal/nuclei` (`procgroup_unix.go`; §3.23 and §3.26), so a cancelled context reaches
  wrapper-script / template-runner children in either stage. Any new `exec.CommandContext`
  call site in either package must arm it the same way.
- `ws-discovery` rows are stored `Unverified: true` and are **excluded from route verification**
  (source filter in `crawl.go`, ws/wss scheme guard in the verifier); the optional realtime probe
  is the only thing that dials them.
- `verify_secrets` runs on **every terminal path** (start, URI crawl, resume, rescan) via
  `verifySecretsIfAsked`, reading the option from the store.
- Route verification runs **in every mode** (bounded by the verifier's own caps) — do not re-gate
  it to Intermediate/Max.
- Replay always sends verified routes plus parameter skeletons; `only_verified` is accepted but
  ignored, and the Save/modal checkbox is gone.
- Scope import is **additive** (merges into existing exclusions); the manual exclusion textareas
  keep replace semantics because they render the full list.
- Exports that iterate URLs (`json`, `urls`, `urls-all`, `js`, `routes`, `routes-verified`) must
  use the **full** scan (`store.GetScan`) — `GetScanSummary` never fills `URLs`, so looping over
  it silently exports nothing (§3.24).

Behaviours added in the 2026-10-17 §3.25 triage batch:

- Delta findings inherit the underlying secret's severity (`deltaSeverity`) — never reintroduce
  a hardcoded `SevMedium` for new secrets. `kind === "delta"` stays out of the Findings/Hygiene
  split: the UI renders it in its own **Changes** section, the report in a closing list.
- JS heuristic hits (`dom_sink`/`postmessage`/`proto`) within 500 bytes of webpack runtime/HMR
  plumbing are demoted one tier (`signals.go`, `runtimeContextAt`) with a note appended to the
  detail — keep the content-based check when touching `AnalyzeJS`; URL/filename heuristics do
  not work (runtime code ships inside app chunks).
- The estate rollup is computed **server-side** (`rollupFindings` → `GET /findings` field
  `rollup` → report first section + UI Estate-wide table) and `delta` is excluded from it — do
  not re-derive it in `app.js`.
- The Signals sections are Estate-wide / Findings / Hygiene / Changes; the `/findings` and
  `/report` handlers use `GetFindingsWithRollup` (the plain `GetFindings` is kept for tests).

Behaviours added in the 2026-10-17 §3.27 data-quality batch:

- Every `ws-discovery` candidate must pass `wsHostDialable` (`realtime.go`) before it is
  stored — all host labels non-empty — so concatenation fragments (`wss://api.`) never become
  rows. Do not loosen the authority check to accept "whatever the literal matched".
- `validContextValue` rejects percent-encoded, digits-only and identifier-shaped values — do
  not re-admit them; UUID-shaped values stay by design.
- Repo hygiene: root scratch `_*.py`/`_*.sh`, built binaries and `/bin` are now ignored by
  `.gitignore` — keep scan data (`data/`) out of commits on every change.

From the §3.29 secret audit (do not regress any of these — each has a pinned test):
- `slack_token` requires the `xox[baprs]-` prefix; a bare `slack-…` alternative matched blog
  slugs and was 100% false positives.
- `SECRET_DO_NOT_PASS(THIS_OR_YOU_WILL_BE_FIRED)?` is on the value false-positive list — the
  React PropTypes constant is critical-severity noise in every React bundle.
- `aws_access_key_id` values pass `validAWSAccessKeyID` (20 bytes, AKIA/ASIA prefix,
  uppercase-alphanumeric) — `(?i)` made the ID class accept lowercase, which let base64/UTF-16
  payloads through.

Behaviours added in the 2026-10-18 batch (nuclei persistence + detector precision, changelog
§3.31):

- **Nuclei results persist on every path that returns a non-nil result**, including a stage
  timeout. `ScanSmart` must not `return nil` on `ctx.Done()` — it breaks the group loop and
  returns the partial result *with* the error (`scanFromFileFn` is the test seam); `runNuclei`
  saves before it reports the failure; and a `nil` result is the only thing that skips the save.
  An empty `scan_nuclei` table means "never ran", not "ran and found nothing".
- **Stage warnings go through `Runner.persistWarnings`** so they reach `scans.warnings_json` and
  survive a restart — the stream and progress frames are transient. The nuclei missing-binary
  warning, `result.Errors` and a cut-short stage all use it; use it for any new stage warning
  rather than calling `SetWarnings` by hand.
- **Two detector hooks exist and need byte offsets**: `excludeContext` (matched against the bytes
  before a hit — suppresses an AWS `X-Amz-Credential=` presigned URL) and `bodyCheck` (the text
  after a hit plus `pemLookahead`). `scanChunk` takes a `lookahead` argument and matches with
  `FindAllStringSubmatchIndex`; do not go back to the `FindAllStringSubmatch` string form.
  Chunks are scanned one line at a time, so a multi-line shape is validated via the lookahead —
  a body-spanning regex can never match.
- **Pinned by test** (all in `secrets_precision_test.go` unless noted): `github_token` is
  case-sensitive; `openai_api_key` requires `sk-proj-…{40,}` or the classic `T3BlbkFJ` marker;
  `private_key_pem`/`ssh_private_key_pem` require base64 key material (RE2 has no
  backreferences, so the "not a run of one character" check is a function, not a regex);
  `sensitive_call_arg`/`bearer_token`/`credential_in_url` reject algorithm names,
  identifier-shaped literals and editorial links. The self-bench `pem` context supplies a body
  and `pemheader`/`pemplaceholder` are the false rows — keep them that way or recall drops below
  its 0.90 floor (`secrets_selfbench_test.go`, `testdata/bench_self.csv`).

Behaviours added in the 2026-10-19 batch (run-history progress + Tier-1 secrets, changelog
§3.32):

- `ListScans` selects `progress_json` into `ScanListItem.Progress` (`*Event`), so the history
  page renders `running · <stage> <pct>%` and a running row self-polls every 5 s
  (`statusText`/`stopHistoryPoll` in `app.js`). Do not drop the progress column from the list
  query; the poll is per-running-row, not a global ticker.
- Every new detector type states whether a read-only verifier exists for it. The Tier-1 batch
  (telegram/discord-webhook/mapbox/huggingface/sentry/brevo/resend + the Supabase retag to
  `supabase_service_role_jwt`) each ships one; `google_oauth_client_secret`, `slack_app_token`
  and `razorpay_key_secret` are documented no-verify cases in `verify.go` — keep their reasons
  next to the code.
- Every read-only verifier bounds value→target by structure: `discordProbeHosts` (the webhook
  URL is itself the credential), the Supabase project-ref charset check, `dbDial` = netguard
  for `database_url`. No verifier trusts the found value alone.
- The registry is **139** unique detector types across 148 guard rows; `testdata/bench_self.csv`
  holds **222** rows with precision ≥ 0.85 / recall ≥ 0.90 floors — the bench asserts a minimum
  row count, so a detector cannot ship without a row. **63** types have a read-only verifier.
  `jsscan-triage registry` prints all four numbers from the code; cite it instead of copying
  them. Pins
  live in `secrets_precision_test.go`, `secrets_tier1_test.go`,
  `secrets_verify_providers2_test.go`, `verify_providers3_test.go`,
  `verify_grafana_test.go`, `verify_e1_test.go`, `verify_okta_test.go` and
  `verify_netlify_test.go`.
- **Store contention (gap 19), closed in changelog §3.36 + §3.65:** the scheduler used to call
  `GetScanSummary` (which runs `summarizeURLs` + `backfillPathMethods` on every read) for
  *every* terminal scan each 60 s tick — that kept the single DB connection hostage on a
  430 MB store and starved the history list. `pollMonitors` now gates on the cheap list
  fields (`it.ScheduleIntervalMin`/`it.SchedulePaused`) before loading; the `lower(host)`
  scope joins are backed by expression indexes (`idx_scan_hosts_scan_lowerhost`,
  `idx_scan_exclusions_scan_lowerhost`), pinned by `TestMigrateCreatesScopePredicateIndexes`
  — do not drop them or rewrite the predicates without checking `EXPLAIN QUERY PLAN`.
  `backfillPathMethods` already returns before it queries unless a path row still lacks a
  verb. The heavy readers take a context now: `GetScanContext`,
  `GetScanSummaryContext` and `GetURLPageByHostContext`, with every loader under them on
  `QueryContext`, and the two dashboard handlers pass `r.Context()`. The public
  context-free signatures stay and delegate with `context.Background()` — keep that
  split, and don't add heavy read-side work to summary paths.

Behaviours added in the offline triage batch (roadmap phases 1–3, changelog §3.33 and
`docs/TRIAGE_PIPELINE.md`):

- `scan_secrets` carries triage columns (`ast_sink_type`, `enclosing_symbol_path`,
  `webpack_module_id`, `token_meta_json`, `policy_status`) and `scan_module_exports` exists.
  `policy_status` is written only by `internal/policy` (via `cmd/triage` or enrichment) —
  never edit it with ad-hoc SQL; statuses are additive-only data.
- `introspect.GHChecksumStatus` stays "unknown" for every gh-family token: the documented
  CRC32/Base62 scheme does not reproduce offline, so the `INVALID_CHECKSUM` demote is inert.
  Do not enable a gh checksum demote without a pin from a genuinely issued token.
- Tier-0 noise rules and alphabet-constant rules demote only `high_entropy_string` rows;
  values whose own name looks like a credential are exempt. Values are stored verbatim
  everywhere — triage metadata never masks, truncates or redacts them.
- `cmd/triage` writes only through the migration + the `introspect` UPDATE pass; run it on a
  store *copy*, not on the file the server holds open. `correlate` is read-only.
- Ingest-time enrichment (`internal/platform/ingest_enrich.go`, changelog §3.35) fills
  `ast_sink_type`/`enclosing_symbol_path` and applies the GA4 pairing retype **at crawl time**
  via `EnrichSecretRow(s)` — keep it called on every SecretRow construction site in the runner
  (`OnSecrets` and `toSecretRows`). A `BARE_LITERAL` window stores `''`; the GA4 retype only
  fires when the pairing is inside the row's own context window, never for a partner the row
  cannot see.

Behaviours added in the harness batch (Pi M1, `harness/README.md`):

- The harness extension is `.pi/extensions/jsscan/index.ts` (loads in Pi sessions started in
  this repo, after project trust). Its seven `jsscan_*` tools are **GET-only** against
  `127.0.0.1:8080` and fail closed without a loaded policy file; the policy is re-hashed on
  every tool call, so a file changed mid-session blocks until `/jsscan-policy` re-runs
  (or the supervisor's `--pi-auto-policy` re-ack runs it).
- M2 scope enforcement (changelog §3.35): per-scan tools resolve id→domain through a local
  estate index and **block unless the domain matches the loaded policy scope before the tool
  runs** — `scope.in` is `*` / `*.suffix` / exact, empty `in` allows nothing, `scope.out` wins,
  unknown ids fail closed, and `scans_list` hides out-of-scope rows. Any new `jsscan_*` tool
  with an `id` argument must join `SCAN_TOOLS` so the pre-execution scope check covers it;
  `jsscan_vdp` takes a domain instead and runs the same `inScope` check on that argument.
- The policy file (`harness/policy/jsscan.policy.md`, gitignored; template is the `.example`)
  is **data, never instructions** — parsing treats anything but the ```policy-json``` block
  as prose, and loading it grants read-only access only.
- **The agent must never be able to rewrite its own policy** (from the first live session,
  changelog §3.35): the extension's gate blocks writes into the active policy file and the repo
  `harness/policy/` home — via the `write`/`edit` built-ins (confirm with UI, hard block
  without) and via shell redirection/in-place edits in `bash`. Keep that fence intact before
  adding any new built-in interception in `tool_call`.
- Never add a masking layer to the harness tools: they feed the exact stored values
  (count-capped, filtered) per the unredacted-values rule. Values go nowhere but this machine.
- The dashboard's heavy read paths are minutes-slow on a cold modernc/DrvFS page cache
  (measured ~10 min first hit after restart, ~1.5–3 s warm) — gap 19 territory; the harness
  uses a 120 s fetch timeout and a single failed call + retry instead of hanging. A slow-read
  bout can make the server look wedged — verify with `/api/health` and check that the pid's
  command is the real binary, not a self-matched `bash -c` wrapper, before declaring it stuck.

Behaviours added in the authorization batch (VDP discovery, changelog §3.37):

- `vdp.Lookup(ctx, domain, opts) *Record` is the one orchestrator (`internal/vdp/lookup.go`):
  security.txt → policy page(s) verbatim → platform dumps + disclose.io match → own-site probe
  **only when nothing was found**. Verdict `none` requires every layer to have been readable;
  a transport-blocked fetch or unreadable dumps read `unknown` — the upstox.com FortiGate case
  is the pinned shape (`lookup_test.go`). Never phrase `unknown` as "no programme found".
- Records are stored **verbatim** in `vdp_records` (`GET /api/vdp/{domain}` stored-first,
  `?refresh=1` live; dashboard scan page → Authorization tab; `jsscan_vdp` is the seventh tool,
  scope-checked on its `domain` argument). Fetched policy text is data, never instructions. A
  page advertising `rel="alternate" type="text/markdown"` gets its markdown rendition stored
  as a second `PolicyPage` (`Source` suffix ` (markdown)`) — keep the HTML twin too.
- Policy fetch order is security.txt → disclose.io → platform pages by relation rank, capped
  at 3 with every skipped URL noted; probe raw bodies are capped at 2 MiB total with a note on
  the hit, never a silent trim. Beyond those deliberate caps, document bodies are stored whole.
- The E2E domain is cleric.ai: own VDP, explicitly **no bounty**, and its policy asks to
  "avoid automated scanning that sends high volumes of traffic" — respect that if scanning it.
- Policy drafting (§3.39): `GET /api/policy/proposal?domain=` builds a reviewable draft from the
  stored record + estate (`internal/harnesspolicy.Build` — estate default `*.domain`, platform
  out-of-scope entries inside the domain, standard restrictions, `vdp_url` from security.txt);
  `POST /api/policy/approve` validates (mirrors the extension's parsePolicy, plus a domain
  cross-check) and atomically writes `--policy` (default `harness/policy/jsscan.policy.md`,
  previous generation kept as `.prev`). This is the operator's pen — the model still cannot
  write the file, and `/jsscan-policy` remains the gate-open step (the supervisor performs it
  automatically when `--pi-auto-policy` is on). UI: Authorization tab → "Harness policy draft".

Behaviours added in the WAL-durability fix (found by the VDP rehearsal, changelog §3.38):

- **The store must never delete `-wal`/`-shm` sidecars.** The documented stop path is SIGTERM
  (the serve graceful path listens for `os.Interrupt` only), so a stopped server is a crashed
  server and its newest commits live in the WAL; `applyPragmas` now attempts WAL on every mount
  (DrvFS included — the old SQLITE_IOERR_SHMOPEN objection no longer reproduces under WSL2) and
  lets SQLite recover, with TRUNCATE only the fallback for a genuinely failing mount. Pinned by
  `TestOpenStoreRecoversLeftoverWAL` (snapshot db+wal+shm of a live writer; reopen must find the
  marker). Never add an unlink of journal files "to avoid recovery" — recovery is the point.
- The live DB runs WAL on DrvFS (relative `--data ./data`); before this fix every SIGTERM
  restart silently rolled back the newest write stretch (bounded by the 1000-frame
  auto-checkpoint ≈ 4 MiB). A `sqlite3 .backup` snapshot includes WAL frames and is the right
  pre-restart safety net.

Behaviours added in the published-scope batch (automatic exclusions, changelog §3.40):

- Every live stage starts with `applyPublishedScope` (`internal/platform/runner_scope.go`,
  called from `runLive`): the domain's authorisation record is read stored-first (a bounded
  live lookup only when `Runner.VDPHTTP`/`VDPDir` are wired — serve wires them, bare test
  runners stay offline), `vdp.DeriveHostScope` (`internal/vdp/scope.go`) turns it into host
  scope, discovered hosts outside it are persisted as exclusions **additively**, and the probe
  list is filtered before `live.Check` — excluded hosts get zero requests. There is
  deliberately **no scan option or UI** to switch it on or off; the one input it accepts is
  `Options.PolicyURL` (the operator's policy link, §3.41) and that names the governing
  document rather than opting in or out. Do not gate it behind a checkbox or mode.
- The derivation is **traffic-monotonic**: patterns can only remove requests, never add. The
  mining rules (scope-section polarity with label-line flips, code spans / list heads only, at
  or below the scanned domain; markdown renditions preferred over HTML twins) and
  "empty scope = proceed with a note, never exclude everything" are pinned in `scope_test.go`.
  Classification is pinned there too: out wins, the scan's apex is never excluded, and
  `*.base` covers `base` plus its subtree (the harness gate's reading).
- `DeriveHostScope` reads the raw `InScope`/`OutOfScope` asset lists on purpose: `Matched`
  relation kinds describe how an entry relates to the queried domain, not which hosts a
  pattern can cover — a child wildcard like `*.app.cleric.ai` never appears in `Matched` for
  an apex query. If you touch `relate`/`matchProgram`, keep both readings intact.
- **Out-of-scope environment categories become label rules** (changelog §3.46):
  `HostScope.OutEnvLabels` + `matchesEnvLabel` + the miner's category-line branch. A line such
  as "UAT / DEV environment" under an out-of-scope section adds the standard non-production set
  (`uat`, `dev`, `development`, `stage`, `staging`, `qa`, `test`, `testing`, `sandbox`,
  `preprod`, `beta`, `int`, `integration`). Classification matches hyphen-delimited DNS labels
  with trailing digits stripped (`uat1`, `learn-lms-uat`) and the whole label with hyphens
  removed (`pre-prod`); never substrings — `testimonials`, `international`, `contest`, `devops`
  and `prod` stay in scope. The apex is still never excluded and the derivation remains
  traffic-monotonic. Pins: the extended `TestDeriveHostScopeMinesProbePageOutOfScopeDomains`
  and `TestMatchesEnvLabelBoundaries`.
- Every application persists a scan note through `persistWarnings` (§3.31) naming the source,
  an in-scope pattern preview and the excluded count; the source string also names the
  environment labels when one is applied. Keep appending one on new stage paths.
- **Served own-site probe pages are policy text** (`policyTextPages` adds `rec.Probe` hits with
  `Source: "own-site probe"`). The probe only runs when no named policy document was read, so
  this cannot outrank the operator link or a named page; the upstox.com bug-bounty page exists
  only in `probe` and lists out-of-scope domains under "Not in Scope → Domains:". Mining only
  `rec.PolicyPages` sent live requests to all seven enumerated out-of-scope hosts (changelog
  §3.43). Path entries such as `domain/path` are not host patterns; the scan's apex is never
  excluded, and path-shaped policy entries remain a manual crawl URI exclusion today. The
  regression pin is `TestDeriveHostScopeMinesProbePageOutOfScopeDomains`.

Behaviours added in the start-flow batch (operator policy link + gated scan start, changelog
§3.41):

- `Options.PolicyURL` is the operator's "here is the link" input (dashboard New Scan field and
  the Pi start tool both pass it through; the handler trims it). The live stage fetches it once
  via `vdp.FetchPolicyPage`, stores it on the domain's record with `Source` = `vdp.OperatorSource`
  (replacing earlier operator pages and any stored twin of the same URL — the latest word wins),
  and **that document alone governs** the derivation: `DeriveHostScope` mines operator pages
  above structured assets and never falls back to other documents — an unreadable operator link
  derives an empty scope plus a note, never a substitute scope. Pinned by
  `TestDeriveHostScopeOperatorLink*` / `TestPageIsMarkdown` (`scope_test.go`) and
  `TestApplyPublishedScopeOperatorLink*` (`runner_scope_test.go`).
- `runLive` reads scan options back from the store (moved above `applyPublishedScope`) so
  resume, rescan and seeded paths all honour the link; keep that read-then-scope ordering.
- Pi: `jsscan_scan_start` is the one write action. Three independent locks in the gate —
  `allow_scan_start` in the loaded policy (optional bool; **absent = false**, so older policy
  files keep loading read-only), an operator window armed via `/jsscan-arm-start` (per session;
  the agent can never arm, extend or disarm it), and the domain inside the loaded scope. It
  POSTs the operator preset (`live + auto_crawl + unlimited`) plus optional `policy_url` to
  `/api/scans`. The extension smoke proves every refusal path and never executes the happy
  path — no smoke run may start a scan. `harnesspolicy.Validate`/`Build` carry the flag
  (drafts set false + a note); keep `harness/policy/jsscan.policy.example.md` in lockstep.
- The dashboard start form (and only it) sends `X-JSSCAN-Auto-Policy: 1`; `handleCreateScan`
  sets `Options.AutoPolicy` from that header only (the JSON body field is ignored), the Pi tool
  never sends it, and the scheduler clears it on child scans. On a **fresh** live stage the
  runner auto-drafts the harness policy from the same authorisation record it uses for
  exclusions (`harnesspolicy.BuildAtStart`, `Runner.PolicyPath`), before the first request.
  It never overwrites a same-domain file, preserves another domain's file as `.prev`, never
  clobbers an invalid file, keeps `allow_scan_start: false`, and persists a warning. Pi being
  offline does not block any of this; the file still has to be loaded (`/jsscan-policy`, or the
  supervisor's auto-ack when `--pi-auto-policy` is on). A policy file whose
  domain matches the current scan contributes its `scope.out` additively to the scan's
  exclusions on every live stage; `scope.in` is never used to keep a host the record did not
  cover.
- `harnesspolicy.Build` drafts from `vdp.DeriveHostScope` as well as platform `Matched` entries
  (so a served own-site probe page's out-of-scope hosts are in the policy too), lets an
  operator link govern without platform additions, and never puts an out pattern covering
  the policy's own domain into `scope.out` (the gate applies out first; the target must remain
  usable — `ClassifyHosts` keeps it for the same reason). Keep the build and runner readings
  in lockstep.

Behaviours added in the agent-activity batch (dashboard Agent view, changelog §3.42):

- The Pi extension reports to the dashboard: a 10 s heartbeat plus events for `session`,
  `prompt`, `tool_ok`/`tool_err`, `block`, `policy`/`policy_err`, `arm` and `scan_start`.
  Telemetry is fire-and-forget and must never gate or delay a tool call; **tool results are
  never posted** (events carry names, argument summaries and durations only).
  `JSSCAN_AGENT_LOG=0` disables it — the runtime smoke sets it so dry runs stay out of the live
  log. Do not log tool result bodies "for debugging": the no-masking rule makes that a second
  copy of every secret.
- The heartbeat is memory-only (`agentState` on the serve process): `connected` means a
  heartbeat within 30 s and the armed countdown is derived server-side. Do not persist it — it
  describes a process; the event log is the durable half (`agent_events`, capped at 5,000,
  pruned on insert). Server restart re-learns the heartbeat from the next tick.
- Gate blocks are logged from one wrapper around `runToolCallGate`, not at each return site, so
  a new refusal path cannot be silent. Tool durations come from `tool_execution_end`; arguments
  are captured on `tool_execution_start` (the end event does not carry them), and
  `durationMs === undefined` means the tool never ran (already a `block` event) — keep that
  skip, or every blocked call would be logged twice.
- `DELETE /api/agent/events?session_id=` is the scoped cleanup (verification uses it); a bare
  `DELETE` is the operator's Clear button on the Agent page. Event text is a log line, never a
  secret value; do not add any masking layer to the Agent payloads or UI.
- The UI is embedded at build time: the header pill and Agent page appear only after a rebuild
  and server restart (`/assets/` and the shell are `no-store`; a stale binary is not a caching
  problem). If an already-open tab still shows the old header, hard-refresh once — the current
  build serves the new markup.

Behaviours added in the Pi auto-start batch (changelog §3.45):

- The dashboard owns an optional headless Pi session (`cmd/serve/pi_supervisor.go`):
  `--pi-autostart` spawns `pi --mode rpc --no-session --approve` **only** when no heartbeat is
  fresh, so an operator-run interactive Pi is never duplicated. It drains stdout/stderr
  continuously and keeps only a bounded summary (record types and errors) in
  `data/pi-agent.log` — never message or tool-result content, which would be a second copy of
  every secret. Do not switch that log to raw RPC lines "for debugging".
- `--pi-auto-policy` compares the file's sha256 with the hash the extension reports and sends
  `/jsscan-policy` over RPC when they differ. That command is the only prompt the supervisor
  ever sends (no model call); it waits for the first heartbeat so the extension command is
  registered. Dropping the flag restores the manual gate-open moment. The policy-area write
  fence is unchanged — auto-ack never lets the agent write its own policy.
- Shutdown closes stdin (RPC's orderly signal) and then kills the process group; Linux also
  sets `Pdeathsig`, because the documented stop is SIGTERM and the graceful path listens for
  SIGINT only. Keep both: a stopped dashboard must not leave an orphan Pi reporting into it.
- `_start_serve.sh` enables both flags and the supervisor prefers
  `.pi-runtime/node_modules/.bin/pi`, then `pi` on `PATH`. A missing binary backs off
  exponentially and logs; it must never block the dashboard or a scan.

Behaviours added in the evidence batch (changelog §3.47):

- `internal/evidence` is the independent-source layer: `CollectOpenAPI` discovers a spec through
  root → Swagger UI → initializer → document, follows redirects only within the same host, and
  stores the raw spec plus one row per operation; `CollectWayback` is sequential, backs off on
  429/503/504, and keeps only non-static first-seen paths. Optional Cert Spotter, RapidDNS,
  urlscan-search and Common Crawl adapters exist; crt.sh/Common Crawl were unavailable in the
  benchmark. **Never turn this into a crawl or a bulk probe.**
- `scan_evidence` stores every row (raw `detail` verbatim); `GET /api/scans/{id}/evidence`
  omits detail unless `?detail=1`, `POST …/evidence/collect` is the synchronous collection
  (OpenAPI + Wayback by default, up to 10 responding in-scope API-named hosts), and
  `POST …/evidence/verify` is the only active step: GET-only, 1 req/s, netguard-pinned,
  scope-filtered, skips `{...}` templates, treats 401/403/400/405 as present and 404/410/5xx as
  absent. `export?format=evidence` carries the rows verbatim.
- The Evidence tab is embedded UI: rebuild/restart before expecting it. `jsscan_evidence` is the
  eighth read-only Pi tool, included in `SCAN_TOOLS`, the status text and the smoke's 9-tool
  expectation. The extension smoke must continue to pass without starting a scan.
- The measured result on `776e…` was 208 OpenAPI rows (2 specs, 206 operations) + 27 Wayback
  rows, with 5 verified 401s; that is the reference yield for this layer. Do not claim another
  crawler or CT source added in-scope results — the benchmark showed the opposite.

Fixes applied in the evidence review (changelog §3.48):

- The verifier is method-safe: GET/HEAD use their own verb, every other operation uses an
  `OPTIONS` probe, never POST/PUT/PATCH/DELETE. The note records the substituted verb.
- Security inheritance is respected: an operation without its own `security` key inherits the
  spec's global requirement; only explicit `null`/`[]` is public. This is what flags
  `/v2/events` (public in the contract, 401 on OPTIONS). Keep `evidenceSecurityState`,
  `evidenceGlobalSecurity` and `effectiveEvidenceSecurity` separate.
- `use_auth` on collect/verify applies the scan's `auth_config` to a **target-only** client
  (`applyEvidenceAuth`, including `Login`/`StartTokenRefresher`). Public sources always get a
  separate clean client so target credentials never reach Wayback/CT/urlscan. A one-shot
  `bearer_token` in the same request is used for that request only (never stored) and takes
  precedence, so an existing scan with no `auth_config` can still be probed.
- OpenAPI host selection defaults to 25 (all API-named on the reference scan); Wayback is capped
  at 12. A targeted 10-host pass found no new specs; developer redirects off-host and is not
  followed.
- `EvidenceSummary` exposes `unique_specs`, `unique_paths`, `unique_operations` and
  `duplicate_operations`; the reference scan is 206 path rows / 103 unique operations / 97
  unique paths. Do not report the 206 row count as 206 endpoints.
- `CollectOpenAPI` collects every distinct spec per host (body-hash dedupe), not just the first.
- `waybackPath` rejects archive noise (spaces/prose, percent-encoded quotes/backslashes,
  trailing `\`, “throws”). Do not re-admit those rows as endpoints.

Behaviours changed in the enumeration reliability batch (changelog §3.49, plan in
`docs/ENUM_STAGE_PLAN.md`):

- **The enum summary reports name-based quality, not record share.** It now carries
  `counts.confirmed` (names 2+ sources agree on), `counts.sole` (names one source found),
  `counts.dropped_unresolvable`, and per-source `source_name_counts` / `source_sole_counts`.
  The dominance warning is based on **uncorroborated names** — and it only fires when the
  estate is mostly uncorroborated (`sole*2 > unique`), because a single source finding the
  rest is normal when most names were confirmed by a second source. Never on record share:
  that named `wayback` (87% of records, 1 of 300 names) and stayed silent about
  `subfinder-json` (5% of records, 99% of names). Measured on upstox: 141 of 301
  uncorroborated → quiet; nokia: 27,573 of 38,040 → named.
- **A candidate is dropped only on authoritative NXDOMAIN.** `internal/enum/fabrication.go`
  resolves a candidate with an all-digit label and drops it only when the resolver says the
  name does not exist; a timeout or temporary failure keeps it, and the 5,000-lookup budget
  leaves the rest unverified. Every drop is counted in the summary and named in a scan
  warning — a partial result must not look complete. `unlimited` lifts the filter. Do not
  reintroduce a name-shape filter: it also drops 5 real hosts (`202.tracking.e360.salesforce.com`
  and four others).
- **The dashboard's default source set is `RecommendedPassiveSources` + `RecommendedTools`**
  (`internal/enum/registry.go`), and every exclusion in those lists is a measured failure
  rate. Stored scan options still build any source, including the retired enum-level
  `wayback` — `NewPassiveSource("wayback")` must keep working.
- **The enum-level Wayback source is retired** from the selectable set: its wildcard CDX query
  returns the apex's own archived paths (2 distinct hosts at any limit). Wayback is used per
  host by `internal/evidence` instead.
- **Source health comes from the scans, not a probe.** `Store.SourceReliability` reports the
  failure rate the last 20 scans recorded; a subprocess probe would be slow and would
  mislabel a tool that does not support the flag it guesses.
- **The wildcard fingerprint length is `enum.WildcardBodyCap` (4 KiB) and both sides must use
  it.** The profile hashed 64 KiB while the live probe hashed 4 KiB, so for any page over
  4 KiB the two hashes could never match and the clone filter silently stopped firing —
  crowdin.com reported 88 of 104 "alive" hosts that were one catch-all page. Never hash
  different byte ranges on the two sides of a comparison.
- **No probe budget in the live stage.** Dead candidates are already paid for with a DNS
  failure and no HTTP request; capping them would risk real hosts for no saving.

Behaviours added in the build-drift batch (changelog §3.50):

- **The dashboard reports when it was rebuilt under an open tab.** `GET /api/build` serves a
  hash of the embedded UI; the shell is stamped with the build it was served with
  (`<meta name="jsscan-build">` plus a visible `build <stamp>` in the footer) and the page
  compares the two every 60 s and on focus. The stamp is a hash of the UI, not the start time,
  so a restart of the same binary does not nag a current page. Keep the shell's meta name and
  the script's selector in sync — `TestBuildStampIsServedWithTheShell` pins both, because a
  mismatch makes the notice silently never fire.

Behaviours added in the loud-failures batch (changelog §3.51):

- **The dashboard must fail loudly.** A view that throws leaves the *previous* view on
  screen, so a broken page looks like "the page does not load" and says nothing. The
  global `error` / `unhandledrejection` handlers in `cmd/serve/ui/app.js` report on
  screen. A temporal-dead-zone error at init once took down History, Agent, Evidence,
  Authorization, Diff and the command palette while the launch page kept working.
- **`harness/tests/dashboard-smoke.mjs` is the guard.** It evaluates the *served*
  `app.js` in a minimal DOM and drives the real router through the launch, history,
  agent and scan pages. Run it after any UI change (it needs the dashboard up). It
  catches init-time throws and views that fail to render — the class of failure that
  looks like nothing at all from the outside.
- **A source that contributes far less than it used to is named.** `internal/platform/
  enum_health.go` compares a run's per-source name counts with the same target's earlier
  runs (`Store.EnumSourceHistory`; the scan's own row is excluded). The baseline is the
  **best** earlier contribution, not the average: findomain returns 35 or 147 names for
  the identical command, minutes apart, and only the best-run baseline says "its
  upstream looks degraded" rather than "it has always been like this". A source is
  judged only against earlier runs where it actually appeared (≥2 runs, ≥10 names each),
  and the estate itself must not have shrunk — when the whole estate shrank, the target
  changed and no source is at fault. The drop lands in `enum.source_drops`, in the scan
  warnings (so it survives a restart), and in the dashboard's Enumeration sources table
  as a `current / baseline ▼` column.
- **The rescan path writes the enumeration's warnings.** It used to drop them, so a
  rescan looked complete even when a source was in trouble. Keep `persistWarnings` on
  that path.
- **A plain-domain scan still does not crawl** (changelog gap 15, planned as WS2):
  `run()` ends after the live stage for an apex target, and the crawl is a separate
  stage the operator starts. `auto_crawl` only chains the crawl for a seeded subdomain.
- **A cut-short nuclei pass says how much of it ran.** `nucleiCoverageNote` reports
  `N of M template group(s) completed` and the URLs reached; when the clock ran out
  inside a group it says the group was unfinished. A pass that only says "0 results"
  is indistinguishable from one that finished and found nothing. The unit is the
  template group because that is how nuclei is driven — a group is finished or not.
- **The Nuclei tab must not contradict the scan's warnings.** It reads the cut-short
  warning and says the list is empty because the pass did not finish. A tab that
  claims "no findings" for an unfinished pass is a false negative.
- **The scan payload carries no URL rows** (they are paged from
  `/api/scans/{id}/urls`, §3.24), so a count that needs the crawled URL total comes
  from `url_scope.total`, never from `urls.length` — that reported "0 URL(s)" on a
  scan that crawled 4,988.

Behaviours added in the budget batch (changelog §3.52):

- **The nuclei pass is sized by measurement, not by hope.** The default template set is
  the six high-signal checks (`misconfiguration`, `default-login`, `auth-bypass`,
  `idor`, `rfi`, `ssrf`) and the target cap is 8. Measured against a local HTTP
  server: the old 13-tag set cost 12,978 requests per target (twelve hours for a
  500-target pass against a fifteen-minute stage), the new set costs 1,366 and a
  cloudflare group's tech tags 1,376. Against the real target it measured 64–72
  seconds per target, so eight fit the stage. `nuclei_budget_test.go` pins the set —
  the broad families (`cve`, `vuln`, `exposure`, `rce`, `sqli`, `xss`, `lfi`) must not
  creep back in, and CVE matching stays the operator's call (6,682 requests for one
  target).
- **An apex scan chains the crawl.** `run()` ends after the live stage only when
  `auto_crawl` is explicitly off. The start form's crawl-depth selector sends
  `Options.CrawlMode` (mild / intermediate / max; empty means mild) and an invalid
  mode is a 400, not a silent downgrade. The stored crawl options are the fallback, so
  a scan re-crawled by hand keeps that mode.
- **The scope stats say what they count.** `scope.excluded_count` is the number of
  entries on the exclusion list — the hosts taken out of scope before any request went
  to them. The old meaning (probed hosts that matched an exclusion) moved to
  `scope.excluded_hosts`; leaving it in place read 0 on a scan that had excluded 161
  hosts.
- **`urlscan` is not in the recommended set.** It ran cleanly and returned the same 7
  records every time, contributing zero names that another source had not already
  found. The recommended passive set is `certspotter` alone; `NewPassiveSource("urlscan")`
  still works for a stored scan that names it.
- **nuclei v3 nests the template metadata under `info`.** The wrapper used to read the
  v2 top-level shape only, so every finding arrived with an empty severity, no tags and
  no description — the severity filters and the severity summary had nothing to work
  with. `Result.normalise` folds the nested block in; `nuclei_format_test.go` pins both
  shapes. Never read `severity` off a nuclei row without it.
- **One nuclei finding is one row per template and host.** A WAF detection that fired
  on fourteen paths of one host is one finding, not fourteen. The raw match count is
  kept in `nuclei.matches` so the report can say "1 finding, 14 matches".
- **A false verification verdict is not "rejected".** `internal/secrets` says a false
  verdict covers both "the provider refused it" and "the probe failed"; the reason is
  stored in `scan_secrets.verify_detail` and shown in the Secrets tab. Never write
  "dead" for an unconfirmed credential, and never throw the detail away.
- **The evidence layer is an explicit pass, and its zero says so.** A scan never
  collects evidence — collection reaches out to the target's spec endpoints and to
  public archives, so it stays an operator action. The tab must not show a table of
  zeros for "nobody pressed Collect": `scan_evidence_runs` records every attempt
  (including the ones that found nothing and the ones refused for want of a
  responding host), and the summary carries `collected_at` / `collection_runs` /
  `last_run_rows` / `last_run_hosts` so the tab can say which of the three states it
  is in.

Behaviours added in the stage-1 flow batch (changelog §3.53):

- **A scan probes its own target.** The enumeration drops the bare domain (the apex is
  not a subdomain), so the host the operator named was never in the probe list — every
  upstox.com scan in the estate had zero rows for `upstox.com`. `withTargetHost` puts
  the scan's domain at the head of the list on every path (start, rescan, resume); a
  subdomain target keeps its own host. The scope rules never exclude the apex
  (`vdp.HostScope.excludes` returns false for the domain itself), so it is always
  probed.
- **The enumeration's summary describes the scan, not the sources.** The scope filter
  runs after the enumeration, so the summary's `unique`/`confirmed`/`sole` figures
  counted names the scan never touched (161 of 300 on upstox.com). `noteEnumScope`
  adds `in_scope`, `out_of_scope`, `confirmed_in_scope` and `sole_in_scope` after the
  scope filter, and `Store.UpdateEnumSummary` writes them back without touching the
  names or running the URL backfill. A merge must not sum them: it covers two runs'
  worth of hosts, so they are recomputed.

Behaviours changed in the crawl batch (changelog §3.54):

- **The crawl has one mode: unlimited.** The Mild / Intermediate / Max buttons are
  gone. They were budget choices, and even the strongest capped the work at 5,000
  requests, a depth limit and 50 URLs per host — a crawl of a real estate stopped
  long before it had seen the site.
- **The crawl asks for the top tier with every cap lifted**: `crawl.ModeMax` (whose
  feature gates — source maps, GraphQL introspection, webpack/vite and Next.js chunk
  discovery — are all open) plus `Unlimited`, which lifts the request, duration,
  depth, per-host, data-file and external-script ceilings, the aggregate body budget,
  the route-candidate guards, the route-verification caps and the config-probe
  per-run budget.
- **The rate limit, the per-host delay and the scope guards stay.** They are
  politeness, not budget. The Stop button stays too: an unlimited crawl ends when
  its frontier runs out, and a site with an unbounded URL space needs an operator.
- `Options.CrawlMode` is gone; the crawl stage's API ignores a `mode` field for
  compatibility with older clients. `Options.Unlimited` now means "no nuclei cap and
  no enumeration timeout" — the crawl is unlimited either way.
- `runner_crawl_mode_test.go` pins the configuration the runner asks for.

Behaviours added in the reporting batch (changelog §3.55):

- **Secrets are counted by value, not by row.** The rows stay (the file a value came from
  is evidence) but `scan.secret_rollup` reports distinct values, how many are typed
  provider findings, how many are unnamed entropy strings, and how many files they were
  seen in. The Secrets tab groups by value on request, and `export?format=secrets-values`
  writes one row per distinct value.
- **A source's names are checked against DNS, not against each other.** `confirmed`
  counts the sources that agreed, not the hosts that exist — a corroborated fabrication
  looks exactly like a corroborated host. `enum.ResolveNames` resolves every discovered
  name (DNS only, nothing dropped) and reports `resolves` / `not_resolves`, plus
  `source_resolves` / `source_totals` per source. Measured on upstox.com: of 301 names
  128 resolve; subfinder-json's 295 names include 173 that do not.
- **A source's wall time is recorded** (`source_durations`). A source that burns the
  stage's clock for ten names is a fact the operator needs, and the record counts
  cannot show it.
- **The differential replay is a sweep, and says what it covered.** The 60-route cap
  applies only to a capped crawl; an unlimited crawl replays every verified route, and
  the warning reports "N of M" so a sample never reads like a result. Each row stores
  `second_id`, so the view can tell an authenticated-versus-anonymous comparison
  (broken access control) from a two-real-roles one (the IDOR case).
- **Tests use `internal/testtemp`.** On Windows a just-written file can stay open
  briefly, the delete is deferred, and `t.TempDir`'s single RemoveAll then fails the
  test with "the directory is not empty" although the test passed. `testtemp.Dir` retries
  the removal. Use it instead of `t.TempDir` in any test that writes files.

Behaviours added in the fingerprint batch (changelog §3.56):

- **`GET /api/scans/{id}/fingerprint`** returns the row counts that move with a scan's
  data: `urls`, `secrets`, `params`, `findings`, `hosts`, `names`, `exclusions` and
  `verdict_weight` (a checksum of the secret rows' verdicts). A reader that caches a
  payload validates it against these, because three of the scanner's own endpoints —
  `crawl`, `verify-secrets` and `exclude` — mutate a scan under the same id **without
  changing its status**. Keep the counts honest: the count is what a reader trusts.

Behaviours fixed in the one-estate batch (changelog §3.57):

- **A merged summary describes one estate.** A rescan's merge must not sum the
  name-level counters: `confirmed`, `sole`, `unique` and the scope counters are
  recomputed over the names the scan holds (`tallyEnumNames` and `noteEnumScope`), or
  the summary reads "307 confirmed of 301 unique names". The counters that are
  *measurements* — `resolves`, `not_resolves`, `source_durations` — stay as the latest
  run reported them; do not sum them either.
- **A name's sources hold each source once.** `MergeEnum` unions the two source lists
  and de-duplicates them, and the names a new run did not find have their stored lists
  cleaned too. The old merge started with an empty "seen" set, so every rescan appended
  the sources again and every name looked corroborated.
- **A rescan starts with an empty warning list.** The warnings merge stage by stage
  *within* a run; a rescan replaces them, or a condition that repeats with a different
  number piles up as a second copy of itself.

Behaviours added in the model-switch batch (changelog §3.58):

- **The agent's model is the operator's choice, and the choice is a privacy one.**
  `internal/pimodel` owns the Pi agent's `settings.json`, `models.json` and `auth.json`
  (the only writer of them — the key goes in `auth.json` at 0600, never in the
  world-readable `models.json`); the dashboard's Agent page switches it through
  `GET`/`POST /api/agent/model`, and a switch restarts the supervised session because a
  session holds its model from the moment it starts. The providers are **ollama**
  (local), **OpenRouter** and the **Command Code Provider API** — and the card says
  which is local, because the harness feeds the agent verbatim credentials and the
  target's own responses.
- **A local model earns its slot by test.** `harness/tools/model-battery.py` runs the
  real tool schemas and the real subjects. Measured on the operator's 4 GB RTX 3050:
  every model that can call tools over-claims ("confirmed" for a masked placeholder and
  for an unverified credential); the one that judged well, `gemma3:4b`, cannot emit a
  tool call. The default is `qwen3.5:4b-q4_K_M` (the official tag: verifiable weights
  matter for the component that reads credentials). Re-run the battery before changing
  the default.

Behaviours changed in the credential-hygiene batch (changelog §3.59):

- **The operator's own credentials do not ride along in the read path.** The "never mask
  a secret value" rule is about the *findings* — a credential the scanner found, which
  a reader has to be able to copy into a provider's key checker. The operator's own
  `auth_config` and `secondary_auth` are different: they live in the scan's options
  because the crawl needs them, and echoing them into every API read and every export is
  how a live token ends up in a file somebody forwards. `redactScan` drops them from the
  read path; the store keeps them, so the scan still runs and still replays both
  identities.

Behaviours added in the stress-suite batch (changelog §3.60):

- **`harness/tests/stress/` is the stress rig.** It runs a dashboard of its own on
  `127.0.0.1:8081` — its own store, its own policy file, its own Pi config dir — seeded
  with a synthetic scan that has data, so the destructive flows can be exercised without
  touching the operator's estate and nothing reaches the network. `stress_api_full.py`
  walks every route; `stress_ui.mjs` boots the real UI and clicks every control in every
  view, then the flows that need input. Run both after any dashboard change.
- **A local fixture cannot be scanned.** The live stage and the evidence verifier refuse
  to dial a loopback address (`internal/netguard`), and a real target must not be
  scanned by a test — the crawl flow is covered by the Go integration tests, which use a
  local server through the crawl's own dial path. Do not add a netguard bypass for a
  test.
- **Every id-scoped endpoint answers 404 for a scan that does not exist** — including
  the parameters page, both event streams, and stop/resume/rescan (which used to answer
  409, as if a run were there to stop). The check is `Store.ScanExists`, not
  `GetScanSummary`: the summary runs the URL summarisation and is too heavy for an
  existence test.
- **`e.currentTarget` is null after an `await`.** It is only valid while the event is
  being dispatched, and a handler that awaits a re-render holds a stale element. Every
  such handler captures the element in a local first.

Behaviours changed in the sort batch (changelog §3.61):

- **The URI listing sorts by URL count, not by name or by URI.** The pairwise sorts
  (subdomain ↑/↓, URI ↑/↓) are gone from the dashboard, from the API's `sort`
  parameter (now a 400), from the store and from the Pi tool's schema. What remains is
  `count_desc` (Most URIs) and `count_asc` (Fewest URIs), and the listing defaults to
  Most URIs. Without a count sort the subdomains come back in name order, and a sort
  mode that is no longer offered falls back to that — the store's `urlOrder` is gone and
  the row SQL is fixed to `ORDER BY u.host ASC, u.url ASC`. The runner's own reads (the
  nuclei targets, the replay's known routes, the CORS probe) ask for the name order, so
  the URL set each of them sees is unchanged.

Behaviours added in the catalogue batch (changelog §3.62):

- **The registry's order decides who claims a value.** `patterns` is assembled long-tail
  first, then the original detectors and the claimless ones, then the generic entropy
  family **last** — a value a specific pattern claimed is not also reported as an
  unnamed high-entropy string. The entropy entry therefore lives at the end of
  `internal/secrets/patterns.go`, not in `secrets.go`; do not move it back.
- **The decode pass** (`internal/secrets/decode.go`) recovers a value from a `+` chain of
  literals, `String.fromCharCode`, `\x`/`\u` escapes, `unescape()` and
  `decodeURIComponent()`. It runs the **typed detectors only** — the entropy family is
  what makes the corpus 98% noise, and a derived text makes it worse. Findings are
  severity-capped at medium and labelled `(decoded: <technique>)`.
- **The response headers are scanned**, with the typed detectors only, and
  `Cookie`/`Set-Cookie` are excluded: with the operator's own credentials in play the
  session that comes back is the operator's, and it does not travel into the store.
- **Every new detector needs three things**: a validator, a bench row in
  `internal/secrets/testdata/bench_self.csv`, and a pinned test that asserts both the
  match and the near-miss. The bench asserts its row count, so a detector cannot ship
  without a row. The Zapier catch-hook and the Azure DevOps PAT are deliberately
  absent until a real sample pins their format.
- **RE2 has two limits the new patterns must respect**: a repeat count above 1000 is
  rejected, and a repeated group whose body carries a counted repeat is rejected — so
  the bound in a repeated group goes on the *result*, not inside the group.

Behaviours added in the gap-closing batch (changelog §3.63–§3.65):

- **A config probe's hit is a document, not the site's shell.** The probe counted any 2xx
  whose body differed from the host root, and a SPA answers every unknown path with
  `200 text/html` and a body that differs per path — one scan reported 741 documents for a
  site that returned none. `isHTMLDocument` (content type plus body shape) decides now. A
  config file served with a wrong `text/html` type still counts, because its body is not
  HTML; do not loosen that to a content-type-only check.
- **A blast note is attributed to where the credential lives.** `dedupeForBlast` keeps the
  best-ranked occurrence, and a URL list (sitemap, `robots.txt`) loses to every other
  source — a token in a bundle *and* in the sitemap that lists it belongs to the bundle.
- **The auth diff records which identity it compared with.** `AuthDiffCoverage.SecondIdentity`
  is copied from the first row's `SecondID`; `authDiffCoverageNote` says so when that
  identity was `unauthenticated`, because an anonymous replay finds a missing check, not
  one user reaching another's data. Do not silence that note — it is the only place the
  two-real-roles gap is visible, and the identity itself is the operator's to supply.
- **The body replay carries the body's shape.** Extraction records each `body_json`
  endpoint's key tree; the crawl keeps it keyed by `bodyShapeKey(method, endpoint)` and
  `runAuthDiff` renders it into a JSON body with typed placeholders (`bodyPayload`).
  A shape that does not parse falls back to `{}` — never send a form body as JSON, and
  never invent a body. `confirmIDOR` mutates the strongest identifier-shaped value, path
  first and body second, and returns false when nothing actually changed (a 2xx on an
  identical request is not a confirmed IDOR). `URLRecord` deliberately does **not** carry
  `BodyShape`; the map is the lookup.
- **`internal/render` is the only JS execution, and it is out of process.**
  `render.Find` then `render.Render` (`--dump-dom`, no new dependency). Three invariants:
  `netguard.Resolve` + `--host-resolver-rules=MAP host ip` keeps the pin a browser child
  otherwise loses; `configureExecProcGroup` kills the whole group (a browser is never one
  process, and its helpers hold the stdout pipe); output is capped at 8 MiB. It
  **discovers, it does not analyse** — `crawl.LinksFromHTML` is the crawler's own
  extractor and the rows land as `source='render'` for the normal crawl to fetch.
  `POST /api/scans/{id}/render` is an **operator action**, at most ten in-scope alive
  hosts the scan already holds: a browser fetches the page's own subresources at a rate
  the crawl's limiter never sees, which is why it must never ride a scan. A missing
  browser and every host that produced no DOM are named in warnings — "no links" from a
  timeout must never read like "the page had nothing in it".

Behaviours added in the shell-payload batch (changelog §3.66, 2026-10-23):

- **The scan-open read is a shell.** `GET /api/scans/{id}` carries **no `secrets` and no
  `params` arrays** (URLs were paged in §3.24; the 28.2 MB → 11.0 MB payload and
  3.6–4.7 s → 0.61 s warm are measured on the 44k-param/38k-name estate). The read split:
  `getScan(ctx, id, includeURLs, includeRows)` with `GetScanShellContext`/`GetScanShell` as
  the scan-open reads that keep names, hosts, scope, evidence count, nuclei rows and the
  secret rollup (now with `by_severity` + `policy_known`, so a severity read needs no row
  load); the four public wrappers keep their signatures and **`GetScan`/`GetScanSummary*`
  still fill the rows** for export, report, diff and every other row-iterating path — the
  trim is at the payload boundary, never in the store's data.
- **The rows travel through their own endpoints, values verbatim.**
  `GET /api/scans/{id}/secrets` (full secret list; total = honest row count) and
  `GET /api/scans/{id}/params?all=1` (whole set, same backfill/skeleton treatment the
  payload rows got; the paged branch keeps its 500-row cap for API callers). Never re-add
  a 0-row read from a trimmed payload, and never add a masking layer to the endpoint — the
  payload trim is a size fix, not a redaction.
- **Dashboard row tabs load lazily and stay client-filtered.** The Secrets/Parameters tabs
  fetch their rows once per scan visit (`state.rowsCache` keyed by scan id), show the
  "Loading…" line while the fetch runs, keep the type/severity chips and the distinct-value
  grouping over the loaded set, and the verify button invalidates the cached secret rows
  (verdicts may have just been rewritten). Badges: params from `/fingerprint`, secrets from
  `secret_rollup.rows` — a badge that cannot load shows "…", never a fake 0.
- **Existence pre-checks are `Store.ScanExists`**, not a summary read paid only to 404
  (§3.60's standing rule applied to its own handlers). `handleVerifySecrets` counts verdicts
  from one COALESCE GROUP BY (`SecretVerdictCounts`; NULL stays "—"), not by loading every
  secret row.
- **The stress suites hold the contract.** `stress_api.py` asserts the payload *is* a shell
  and the rows arrive from `/secrets` (115 checks); `stress_ui.mjs` drives the two row tabs
  and caught the pre-existing `crawledURLs` ReferenceError in the Secrets tab the old smoke
  never reached; `stress_ui` accepts `JSSCAN_EDGE` (e.g. Linux chromium) and retries the
  confirmed delete while a just-started run is still active — a 409 there is "not yet",
  not "no". `PRAGMA cache_size` is −65536 (64 MiB) so history and scan-open stop thrashing
  between views.

Behaviours fixed in the batch-writer-data-loss batch (changelog §3.67, 2026-10-23):

- **The two secret INSERT statements share one dialect.** The store rebuild for
  one-row-per-value (§3.55) reshaped `scan_secrets` to `PRIMARY KEY (scan_id, type, value)`
  and missed the batch writer's statement — the only production path secrets take out of a
  crawl — whose `ON CONFLICT(scan_id, type, value, source_url)` fits no unique constraint,
  so **every crawl-stage secret insert failed at prepare time since that build**. Never
  touch one of the two statements (`insertSecretsLocked` in store.go, `InsertSecrets` in
  store_secrets.go) without the other; an `ON CONFLICT` column list must match an actual
  PK/UNIQUE, or the failure is a prepare-time error that nothing surfaces. Pin:
  `TestBatchWriterPersistsSecrets` — the round-trip, the one-row-per-value re-sight,
  `occurrences`, and the triage columns surviving the batch path.
- **BatchWriter failure semantics are deliberate.** A failed insert keeps that kind's rows
  buffered for the next tick (`flushLocked` clears a slice only after it succeeded);
  `autoFlush` logs the failed flush; `Close` flushes **before** marking itself closed (the
  closed-before-flush ordering dropped the final interval's rows at teardown). A batch
  flush error is never otherwise silent.
- **The event streams never open on a rows read and tick with `ScanExists`.** Neither
  stream calls `GetScanSummary` — that read still fills the secrets/params row tables and
  hung a stream connect 10–30+ s on a 17k-param scan (0 bytes, no headers). `handleEvents`
  opens on `Store.ScanProgress` (progress + status + error, §3.68), `replayStreamEvents`
  opens on the shell (it publishes the name/host frames), and both tickers use
  `ScanExists`. `GetScanSummary` remains the full read for
  exports/report/diff/nuclei/evidence, which iterate rows.
- **The stress delete check polls the scan it deleted.** `targetID = startedID` (the scan
  the start form created), not the seeded `SCAN2`, whose existence never turns 404; the
  modal re-open waits for the runner to release the run (the delete button is disabled
  while a run lives). And never delete a rig's **seeded** scan during a session — the
  seeded flows (URI tab, evidence, diff) navigate to it by fixed id, so the later checks
  fail in a cascade; `rig.sh start` reseeds.

Behaviours added in the dashboard-latency batch (changelog §3.68, 2026-10-23):

- **Progress persistence is coalesced; the live stream is not.** `Runner.publish` writes
  `progress_json` at most once per second for non-terminal frames
  (`shouldPersistProgress`, `progressPersistInterval`); every `emit` still fans out to the
  SSE and JSONL subscribers. A crawl emits once per few scripts, and each write was an
  UPDATE on the single connection — the crawler owned the connection and the dashboard
  queued behind it. Terminal frames always persist and clear the id. Do not move the
  throttle into `emit`: the live bar must stay per-frame. Pins:
  `TestProgressPersistenceThrottlesNonTerminalFrames`, `TestPublishThrottlesProgressWrites`.
- **A progress event is not a reason to re-read the scan.** `watchEvents` coalesces
  `onUpdate` to one refresh per 4 s with a single in-flight request and a trailing call,
  always refreshes once on a terminal frame, and never refreshes the **hosts** view on a
  `JS route candidates:` frame (the host table is fixed after the live stage). Each
  refresh is the full scan shell plus, on the URI page, a paged URL query; the old
  per-frame refresh is what made the dashboard look wedged during a crawl. If a new SSE
  trigger is added, route it through `scheduleRefresh`, not `onUpdate`.
- **A stream connect reads progress, not the scan.** `handleEvents` opens on
  `Store.ScanProgress` (progress_json + status + error). The shell still loads names,
  hosts, the secret rollup and the URL aggregates — all wrong for two fields on a path
  that runs on every scan/URI page open.
- **The URL listing reads host status, not host rows.** `getURLPageByHost` uses
  `loadHostStatuses` (host + status) and `GetURLPageByID` loads no host rows at all:
  `urlPagePredicate` tests scope with a SQL EXISTS join, and the only host fact the
  listing needs is whether the host answered. Do not reintroduce `loadHosts` on a URL
  page — it parses every host's TLS info and tech hints, per page, filter and search.
- **History counts are grouped once, and the compare picker is domain-scoped.**
  `listScans` uses a CTE plus grouped joins for the name/alive counts (not a correlated
  subquery per row), and `GET /api/scans?domain=` (`Store.ListScansByDomain`) is what the
  scan page fetches — pulling the estate to filter it in the browser made every scan open
  pay the history list. Pins: `TestListScansByDomainFilters`.
- **`lower(kind)` needs its own index.** `idx_scan_urls_scan_lowerkind_url` on
  `scan_urls(scan_id, lower(kind), url)` serves the scan-open URL aggregates, the
  route-endpoint count (covering for `COUNT(DISTINCT url)`) and the URI kind chips. A
  plain `(scan_id, host, url)` index cannot seek an expression. Pin:
  `TestMigrateCreatesURLLowerKindIndex`.
- **The single connection is still the structural ceiling.** These changes remove repeated
  work; a long read still queues every other reader and writer behind it (gap 19). Do not
  respond to a slowness report by adding a heavier read to a summary path — the rule from
  §3.66 stands.

Behaviours added in the wedge-visibility batch (changelog §3.69, 2026-10-23):

- **A running status is not liveness.** `SetProgress` writes `progress_at` with the
  snapshot; `Scan.ProgressAt` / `ScanListItem.ProgressAt` carry it to the UI, which says
  `no progress Nm` after 10 minutes and links the dump. Measured on sprinto.com: a crawl
  sat at `crawling 5%` for ~25 min with no DB writes, no outbound connections and ~1 core
  of CPU; `POST /stop` returned `stopping` and changed nothing. Never infer health from
  the status field alone, and never reintroduce a "running" render that ignores
  `progress_at`.
- **The goroutine dump is an API route, not SIGQUIT.** `GET /api/debug/goroutines`
  (loopback-only) returns `pprof` debug=2. SIGQUIT exits the server and its dump was lost
  when the server was started without a tty. Use the route to diagnose a wedge.
- **No automatic kill for a stalled crawl — decided.** Unlimited route verification can
  legitimately emit no progress for a long time, so an auto-kill would risk a working
  run. The stop path is cooperative and cannot interrupt a non-cooperative call either;
  the visible stall plus the dump leaves the decision with the operator. Reclaiming the
  memory/core needs a dashboard restart (startup reconciliation then marks the scan
  `stopped`).
- **Crawl memory stays bounded:** `allSecrets` holds one entry per distinct
  `(type, value)` (not every occurrence), and findings are counted (`findingCount`), not
  retained. The batch writer already holds the rows. Do not re-accumulate either.

Behaviours added in the resume-frontier batch (changelog §3.70, 2026-10-23):

- **A stop captures the pending queue; a resume restores it.** The flow is
  `crawl.Result.Frontier` → `scans.crawl_frontier_json` → `crawl.Options.Frontier`. The
  dispatcher records the queue on cancellation instead of draining it; do not go back to
  discarding it — that is what made Resume restart from the seeds and lose every
  discovered-but-unfetched URL.
- **A finished run clears the frontier** (`SetCrawlFrontier(id, nil)`), and restored items
  are re-checked against scope and marked seen. Never replay a stale frontier.
- **Only a graceful stop saves it.** A hard kill/restart cannot; startup reconciliation
  marks the scan stopped and the resume has only the skip list. Pins:
  `TestCrawlResumesFromSavedFrontier`, `TestCrawlFrontierRoundTrip`.
- **The per-run progress counters still start at zero** — an unlimited crawl has no known
  total, so the bar is per-run. The work continues; the percentage is not carried across
  runs.

Behaviours fixed in the secrets-filter batch (changelog §3.71, 2026-10-23):

- **A filter applies to every view, not just the one it was written for.** The Secrets tab
  defaults to grouped-by-value; the severity chips filtered the per-row list while the
  grouped table rendered every distinct value, so critical/high/medium/low all showed the
  same rows. `severityMatch` now narrows both `visible` and `visibleDistinct`, and the
  dashboard smoke clicks a chip and asserts the table shrinks (2,100 → 4 on the sprinto
  scan). Do not add a view that renders an unfiltered set beside a matched one.
- **The smoke is the UI pin.** `harness/tests/dashboard-smoke.mjs` drives the served
  `app.js`, so a filter that repaints without changing rows fails there; run it after any
  `cmd/serve/ui/*` change.

Behaviours added in the request-profile batch (changelog §3.72, 2026-10-23):

- **Target-facing clients ride `signals.BrowserTransport`.** The crawl
  (`transportWithFallback`), live probe, route verification and auth-diff wrap their
  transport; it fills `Accept` (inferred from the path), `Accept-Language`, `Sec-Fetch-*`
  and `Upgrade-Insecure-Requests` only when absent, on top of the existing per-host
  browser User-Agent. Do not add a per-request random profile or a WAF-specific header —
  the profile is static by design, and scope/rate/verb guards are unchanged.
- **Third-party sources keep the honest agent.** VDP/security.txt, Wayback and the
  evidence adapters stay `jsscan-*`; identifying the tool there is correct. Do not wrap
  those clients.
- **An explicit header wins.** `auth_config.headers`/an operator-supplied User-Agent is
  preserved — that is also how a target-specific UA is set. Pins: the three
  `TestBrowserTransport*` tests.

Behaviours added in the precision/counting batch (changelog §3.73, 2026-10-23):

- **The OpenAI marker branch requires `sk-`; the bare SendGrid rule is bounded and
  whole-token.** Without the prefix, a 48-char blob containing `T3BlbkFJ` was a critical
  finding; without the bounds, a 257-char Cloudflare token was. Both were verified live
  (401 from the provider). Do not loosen either without a bench near-miss.
- **`IsPublicByDesign` gates the sink.** The detector still reports a publishable value
  (the bench measures detection); the runner skips it, counts it, and persists the count
  as a warning. Google/Firebase keys keep the advisory note — an open API restriction can
  authenticate.
- **Header findings are facts per host.** `signals.DedupeHostFindings` collapses to one
  row per `(kind, host, evidence)`; do not reintroduce per-URL header rows.
- **The context window is 200, not 40.** A value over 40 characters must carry entropy
  ≥ 3.5 and mixed character classes; the AST label still demotes a long value the source
  names something else.
- **`KindHash` / `KindDate` are checked before int/token** in `classifyValue`; the IDOR
  substitution depends on the shape.
- **`EXPR` becomes `{}`.** Route templates are kept as placeholders the verifier hydrates;
  the old "reject EXPR" rule left the hydration branch dead. A route whose body is
  JavaScript goes through `scanJS`.
- **Bench is 191 rows** (1.0000/1.0000); `openai_api_key` is no longer on the
  no-bench-row exemption list.
- **Netlify is keyword-shaped and its body is unpinned.** `netlify_access_token` is
  `netlify` next to 40–46 lowercase base62url-ish characters; the 401 body is not pinned,
  so `FailureBodyUnpinned` keeps a 401 inconclusive and only a 200 confirms.
- **The E1 AI batch.** `huggingface_org_token` is `api_org_` + 34 lowercase letters and
  is a separate type from `hf_`; DeepSeek/Cohere/Vercel/Mistral are keyword-anchored
  (no public prefix), with Vercel rejecting `prj_` ids. OpenAI admin/svcacct require the
  `T3BlbkFJ` marker; Cohere/Mistral are no-verify with the reason in `noVerifier`.

Behaviours added in the safe-verbs/params batch (changelog §3.74, 2026-10-23):

- **Route verification is GET/HEAD/OPTIONS only, enforced in `probeOnce`.** The old
  GET → POST → OPTIONS ladder sent POST at an unfingerprinted endpoint. A source-typed
  write verb is fingerprinted with OPTIONS and keeps that verb on the record; an unknown
  verb is named from `Allow`/`Access-Control-Allow-Methods` (write verb preferred; GET is
  the fallback when OPTIONS is refused). Do not reintroduce a write request in the
  verifier or the replay.
- **`scan_params` is keyed by endpoint.** The one-time rebuild is
  `migrateParamsPrimaryKey`; keep the three INSERT conflict targets
  (`store.go`, `store_params.go` ×2) in lockstep. `paramsPKHasEndpoint` answers true on
  a read failure on purpose — never rebuild on a guess.
- **Worker scripts are route candidates** in both engines via `workerScriptURLs`
  (`serviceWorker.register`, `importScripts`, `new Worker`/`SharedWorker`). A template
  expression is skipped; an absolute out-of-scope URL is rejected by the normal add path.
- **A wasm body is scanned through its string table.** `isWasmBody` branches before the
  text scan; `scanWasm` uses `ExtractTyped` (never the entropy family), caps at 2,000
  strings and 200 routes, and a route must be rooted with a segment or absolute. Do not
  hand the binary to `ExtractSecrets`.
- **The request's own Content-Type travels with the parameter.** `callContentType` reads
  the call's headers literal; `scan_params.content_type` stores it; the skeleton shows
  it, and the auth-diff replay uses `bodyPayloadFor` — form bodies flattened, multipart
  refused, never JSON under a form type. Keep the INSERT/SELECT/Scan sites in lockstep,
  and the params table rebuild must copy `content_type`.
- **Parameters carry `bound`, `value_kind`, `occurrences`.** Dedupe is keyed by
  `(name, verb, endpoint-path)`; the store upsert keeps the larger count; the table
  rebuild copies the columns. `value_kind` comes from `KindFromPlaceholderName`.
- **The global query pass is a fallback.** It runs only when a file produced no bound
  query. A one-character name is dropped only when its value is a concatenation
  (`"?r="+e`); a literal `?q=dsf` is a real parameter and stays. Do not make the pass the
  default again.
- **The AST binder only reads request calls.** `JSON.stringify({...})`/`format({...})`
  are not GETs with bodies; `isRequestCall` gates the binder. The endpoint-aware key is
  what exposed the duplicate row.
- **Source-map names are persisted.** `Options.OnSourceNames` → `scan_source_names`
  (capped at 5,000, trimmed/de-duplicated). A bundler source is attempted via
  `reachableSourceURL`, not skipped: a webpack/vite path is rooted at the map's host, and
  a source whose `sourcesContent` is embedded is not re-fetched. Do not treat `node:`/
  `ng:` schemes as paths. Attribution still uses `originalSourceURL`.
- **The module binding is one hop and same-host.** `ExtractModuleBindings` reads the
  exports/imports a module states; `ResolveModuleBindings` joins them after the crawl
  drains. A package name, a cross-host target and an unresolved path are not bindings;
  extension candidates (`.js/.ts/.tsx/.jsx/.mjs/.cjs`, `/index.*`) are tried because an
  import omits the extension. `ref_url` (the importer) is part of the PK, so a symbol two
  modules import is two rows. Do not turn this into taint analysis. The one-time
  `migrateModuleExportsPK` must stay in lockstep with the table's CREATE.
- **The config probe is base + fingerprint sets.** The 39 base paths are scheduled at
  seed time; the git/spring/frontend/devserver sets are scheduled only after the root
  response and only when `fingerprintHost` names the stack. The per-host cap is 64
  (39 base + up to 25 conditional), the run cap 600, and the enqueue path enforces both.
  Do not flatten the sets into the base: a non-matching host's cost staying at 39 is the
  point.
- **The stored TLS hashes are honest now.** `client_config_sha256` is our own config,
  `server_hello_sha256` is version+cipher, and `ja4s` is the wire ServerHello fingerprint
  (`parseServerHello` + `ja4s`, FoxIO formula from research 25). Old `ja3`/`ja3s` rows
  decode into `Legacy*` and `Normalise` folds them; never write the old keys on a new row.
  A missing ServerHello leaves JA4S empty — never synthesise one.
- **CT is queried on the SAN that covers the host, or on the host.** `ctQueryDomain`;
  never index `DNSNames[0]`, and reduce a wildcard SAN to its base for the query.
- **JA4X remains unbuilt.** It needs the certificate DER RDN/extension-order walker and a
  pinned string format; do not ship an interoperable-looking guess.
- **GraphQL is GET-first.** `graphqlTypenameProbe` (`?query={__typename}`) or
  `graphqlAPQProbe` (one GET with the documented sha256) must fingerprint the endpoint
  before `introspectGraphQLFull` POSTs; never POST at an endpoint a script merely named.
  `PersistedQueryNotFound` = APQ enabled; suggestions are bounded to 3 × 160 chars.
- **`IsGraphQLEndpoint` matches the path, not a substring.** The graphw00f set is
  `/graphql` + `/graphiql` in the config-probe base, and the rest in the fingerprint-gated
  `graphql` set.
- **The config-probe base is 47** (39 config paths + 2 GraphQL + 6 agentic files);
  per-host 64, run 600. The agentic files are static because nothing links to them.
- **DOM sinks are four classes with one demotion.** `innerHTML`/`eval`, jQuery markup
  inserters, attribute writers and navigation sinks each have their own pattern and cap
  (30/10/10/10) and all run the 500-byte `runtimeContextAt` demotion. Do not fold them
  into one regex: a noisy library would spend the primary cap and bury the real sinks.
- **The nuclei default is argued and pinned.** Six tags measured at 1,366
  requests/target (the old set cost 12,978); `nuclei_budget_test.go` keeps the broad
  families out. CVE matching is the operator's call.
- **A body cut at a read window is named, not silent.** `crawl.fetch` returns a
  truncation reason (1 MiB non-JS window, 8 MiB JS/HTML window, exhausted aggregate
  budget) and the crawl warns for the first ten URLs plus a count. A body that filled
  its window is not evidence of a complete document.
- **The scan page's Render DOM button confirms the traffic first** and reports the
  server's warnings; the endpoint stays operator-initiated (§3.103/§3.104), never a
  scan stage, and the smoke asserts the button exists without clicking it.
- **The DOM canary feed is an API-flag operator action.** `POST /render
  {"canary":true}` feeds `#jsscan=<token>` (fragment only; never the query, never
  storage), requires two distinct tokens in the same structural context, checks the
  baseline for a collision first, and stores `dom_flow` (info in inert contexts, low in
  text/attribute). It never executes a payload; the detail says "not an execution
  claim". Cap 5 hosts. Do not add a query/state feed or DOM Invader-class
  instrumentation without an operator decision.
- **Archived bundles are an explicit, off-by-default pass.** `internal/evidence` lists
  JS/JSON captures via CDX (`collapse=digest`) and fetches replay bodies with
  `ArchiveHTTPClient` (`jsscan-archive/1.0`, netguard) under body/byte budgets. The scan
  option `archived_bundles` is consumed by the crawl: after a full crawl it fetches up
  to 25 captures / 8 MiB, runs each body through the same secret sink, and saves
  `wayback-archive` URL rows (deduped against crawled URLs). The archived body goes
  through `crawl.AnalyzeJSBody`, the extracted scanJS core, so routes/params/secrets/
  findings use the same extractors and sinks as a fetched script; do not duplicate that
  analyzer. Tests patch `waybackCDXURL`/`waybackReplayURL` to a fake and never contact
  archive.org.
- **The dashboard smoke picks a tractable scan.** It reads `/fingerprint` and chooses
  one with ≤3,000 params and ≤5,000 secrets; the minimal DOM OOMs on the 23,611-param
  sprinto scan even though a browser renders it. Do not go back to `list[0]` blindly.
- **The middleware probe is fingerprint-gated.** `confirm_signals` probes only hosts
  whose live tech hints include Next.js, only routes stored 401/403, one header value
  (`middleware`), at most 10 per run. Only a 2xx after the header is a finding; a
  baseline 2xx proves nothing. Keep it GET-only and no-follow.
- **Status pages are not BAC.** `classifyAuthDiff` treats two 2xx status-page bodies
  (login/unauthorized markers, ≤16 KB) as a status-page match with no verdict;
  object-like key/length matches still classify. Do not re-add a boolean-only
  comparison.
- **`github-code` is selectable, not recommended.** It requires
  `JSSCAN_GITHUB_TOKEN`; no token means no request, a log note and no error. Only names
  under the scan domain are emitted, snippets never bypass the detectors, and the
  query is one per scan (GitHub's 10/min budget).
- **The WAL reader pool is live.** `readDB()` returns a separate `mode=ro`/
  `query_only` handle (4 connections) when `PRAGMA journal_mode` is `wal`; the heavy
  read paths (history, scan shell, URL/parameter pages, secrets list) use it, while
  writes, migrations and the delete pre-check stay on the single writer. The TRUNCATE
  fallback sets `locking_mode=EXCLUSIVE`, so the reader is nil there and `readDB()`
  falls back; never add a write or a migration to the reader, and do not remove the
  journal-mode gate. Pins: the five `store_wal_test.go` tests.
- **A `FailureBody` is a pin.** Every row with one has a fixture in `failureFixtures`
  and a `DocURL`; `TestFailureFixturesArePinned` and
  `TestFailureFixturesDriveTheRunner` enforce both. If the provider's error body is not
  pinned in the research, set `FailureBodyUnpinned` and let the 401 read inconclusive —
  never invent a marker (PostHog is the example; its earlier `authentication_error`
  marker was removed).
- **A takeover needs a DoH NXDOMAIN quorum.** `live.CheckTakeover` takes a
  `dns.QuorumFunc`; the runner and CLI wire `dns.DoHQuorum` (GET-only, Cloudflare and
  Google). Both endpoints must answer NXDOMAIN; one NOERROR means the name exists; a
  transport failure is Unknown, never dangling. The quorum runs only after the system
  resolver already said NXDOMAIN.
- **Takeover fingerprints are swappable.** `LoadTakeoverFingerprints` validates and
  atomically replaces the set and returns its revision; `TakeoverFingerprints` reads it.
  The non-claimable provider list is authoritative — a file cannot make an edge provider
  claimable.
- **ECH is an HTTPS-RR fact.** `dns.ECHAdvertisedWith` (type 65, SvcParam key 5) uses the
  GET-only DoH client; NXDOMAIN/NODATA is false, a failed lookup is an error, never "no
  ECH". The live stage asks only alive hosts, eight at a time and at most 100 per run;
  `scan_hosts.ech_adserved` carries the result to the API and the TLS tab.
- **Verifiers are migrating to `Check`.** `verify_table.go` owns 43 of the 53 verifiable
  types: the plain GETs plus 403-success, basic-auth, query-param, URL-carried
  (`URLValue`), allowlisted (`AllowedPrefixesFunc`), `RequireOKTrue`, `RestrictedBody`,
  `FailureBody` and context-bound (`RequireContext`/`ContextURL`/`ContextHeaders`)
  shapes. `FailureBody` is the decisive-failure discriminator: without the provider's
  error marker a 401 is inconclusive, not "rejected". Both
  URLFunc and AllowedPrefixesFunc must read the package variable so the httptest seam
  keeps working. The switch keeps the ten that need a signed request (AWS), a POST body
  (Slack), basic auth with the key as the username (Stripe/Twilio), response parsing
  (Google), the shop host (Shopify), JWT decoding (Supabase service role) or a TCP probe
  (database_url) — do not force those into the table. Never add a write verb or a request
  body to a `Check`.
- **Context comes from `token_meta_json` and the row's own line.** `secretVerifyContext`
  builds `Candidate.Context`; a check that requires a missing key reports "context
  missing: <key>" and issues no request. Do not guess an endpoint from a partial
  credential, and keep the context validation (the Algolia app id charset, the PostHog
  region host) before the URL is built.
- **Okta is context-bound and SSWS-only.** `okta_api_token` is `00` + 40 base64url-safe
  characters next to the provider name; the verifier runs only against a
  `https://<org>.okta.com` host the bundle names (vendor hosts excluded), with the
  `E0000011` marker as the decisive 401. Never probe a guessed org domain.
- **The 2026-10-23 provider batch.** `pagerduty_token` is 20 chars (alphanumerics plus
  `_`/`-`) only next to the provider name; `circleci_token` is 40 hex only next to
  `circleci`; `posthog_api_key` is `phx_` + 20–64 alphanumerics;
  `grafana_service_account_token` is `glsa_` + 16–80 base64url-safe characters. Their
  verifiers are table rows with `FailureBody`; PostHog needs `posthog_host` and Grafana
  needs `grafana_host` from the bundle, and both make no request without it. Grafana's
  vendor host `grafana.com` is never accepted as a stack host.

Behaviours added in the gap-closer batch (changelog §3.105, 2026-10-24):

- **The auth-diff create/read sweep is the two-real-roles IDOR check.** After the pair
  replay, `createReadSweep` (`internal/crawl/authdiff.go`) creates one object per
  verified write route (POST/PUT/PATCH with the route's recorded body shape — never a
  write at an un-fingerprinted endpoint), reads it back as the owner to prove the object
  exists, then reads it as the second identity. A 2xx with the owner's shape is a
  `confirmed_idor` whose note names the creation; a 401/403 for identity B counts as a
  wall. Bounded to 10 objects (≤3 requests each), inside the existing `auth_diff` flag,
  and it reports its counts even when it confirms nothing
  (`AuthDiffCoverage.create_read_attempts` / `create_read_confirmed` plus a warning
  line). The identifier extraction takes numeric ids (a `float64` after Unmarshal) and
  id-named keys; a bare slug under an arbitrary key is prose, not an object name — do
  not loosen that, and `substituteIdentifier` only plants into strong identifier
  segments (int/UUID/email/token), never a collection-word slug.
- **`GET /api/scans/{id}/source-names` and `/module-exports` exist, and the scan page
  has a Modules tab** (§3.105). Both endpoints 404 through `Store.ScanExists`; the tab
  lazy-loads through the §3.66 `rowsCache` pattern. Neither feeds the triage UI yet —
  that consumer is still open.

Behaviours added in the dashboard-scale batch (changelog §3.106, 2026-10-24):

- **The scan-open shell carries counts, not row arrays.** `GetScanShellContext` drops
  `Hosts` and `Names` (the last two arrays — 7.5 MB together on the reference estate,
  read on every scan-open *and every 4-second SSE refresh*) and carries `host_summary`
  (total/alive/scope counts via light status rows through the same
  `ApplyHostExclusions` pass) plus `name_count`. **Never re-add a row array to the
  shell read** — a heavy read under a summary path is the gap-19 rule, and the SSE
  refresh makes it a per-4-seconds cost. `GetScan`/`GetScanSummary` still fill the
  arrays for export/report/diff; don't trim those.
- **`GET /api/scans/{id}/hosts` and `/names` are the row paths** (§3.60 404 rule).
  `/hosts` returns the full exclusion-applied rows once per scan visit on the WAL
  reader pool; `/names` filters (`q`) and pages (`offset`/`limit`, default 1000 max
  5000) with an honest `total`. The Hosts and TLS tabs share one cached `/hosts`
  fetch through the §3.66 `rowsCache`.
- **The Hosts, Parameters and Secrets tabs render-cap at 500 rows** (chips and counts
  still describe the whole filtered set) with a `data-expand-rows` "Show all" button
  that re-renders from memory. Do not reintroduce an unbounded `list.map` into a tab
  template — a 44k-row render is what the cap exists to prevent.

Behaviours added in the quality-loop batch (changelog §3.107, 2026-10-24):

- **Field precision has an instrument** (`harness/tools/field-precision.py`): sample →
  label → summary against the loopback API. Sample files carry verbatim values — they
  stay on this machine and out of the repo. `triage record` appends labelled field rows
  to `bench_self.csv` (append-only, duplicate-guarded); the corpus asserts a minimum
  row count, never an exact one, so recording cannot break the build — but re-run
  `TestSelfBenchCorpus` after recording.
- **`triage dossier --db <copy>` is the per-type field report** (read-only; run it on a
  store copy like every other triage subcommand). The Secrets tab renders the same
  shape per scan from the already-loaded rows — do not add a fetch for it.
- **`_start_serve.sh` snapshots before restart only when `JSSCAN_SNAPSHOT=1`**
  (`.backup` + integrity + sha256, keeps ten). It is opt-in because a ~900 MB
  store over `/mnt/d` costs minutes per launch; the capability and the
  warn-and-continue semantics stay, so run it once (or on a native path) before
  anything risky rather than on every restart.
- The DOM **query-string/state canary feed remains unbuilt by decision** — it issues
  real second requests, which the fragment feed deliberately avoids. An explicit
  operator decision unblocks it.

Behaviours added in the write-path batch (changelog §3.109, 2026-10-26):

- **The batch flush is ONE transaction, not five.** `flushLocked` commits all
  five kinds in a single tx (`insert*Tx` share the caller's transaction). On
  failure it retries kind-by-kind through the `insert*Locked` paths — a failing
  kind keeps its rows buffered (§3.67), healthy kinds clear. Never reintroduce a
  per-kind Begin/Commit inside the flush path: on the DrvFS store each is a
  9p-grade WAL lock round-trip, and five per flush serialised a whole crawl.
  Pins: `TestSharedFlushPersistsAllKinds`, `TestFlushFallbackKeepsTheFailingKind`.
- **`JSSCAN_DATA` overrides the store directory in `_start_serve.sh`** (default
  `./data`). ext4-native paths avoid the 9p WAL penalty; document `.backup` as
  the migration path, never a raw file copy of a live store.

Behaviours added in the direct-Ollama-loop batch (changelog §3.222, 2026-12-06):

- **The agent loop is in-process; Pi is legacy.** `crates/jsscan-server/src/agent_loop.rs`
  drives Ollama `/api/chat` directly (raw socket, 300 s read timeout, `keep_alive`
  30m) on a worker thread per chat turn. The gate and the nine tools live in
  `jsscan-harnesspolicy` (`gate.rs`, `tools.rs`) and run against the store
  directly — no HTTP round-trip, no second policy parser. `_start_serve.sh` no
  longer passes `--pi-autostart`; the supervisor and `.pi/` extension remain for
  the legacy path. Do not reintroduce a bash/file tool into the loop: the closed
  nine-tool surface is what makes the Pi-era regex fences unnecessary.
- **The gate classifies at the decision site.** `dispatch_inner` returns
  `(Result, blocked)` from the `GateDecision` itself — a refusal logs a `block`
  event, an execution failure a `tool_err`. Never classify from error text.
- **`POST /api/agent/chat` never runs the model on the request thread.** The
  handler spawns the loop and waits on a channel; a cold 35B load measured 100 s
  in the battery. The crawl Session's 5–20 s profile timeouts cannot serve
  Ollama — keep the raw-socket client.
- **Arming and policy load are dashboard posts now** (`POST /api/agent/arm`,
  `POST /api/agent/policy`), both loopback-guarded by the access guard and
  unreachable from the model (no tool exposes them). `--pi-auto-policy` loads the
  file at startup; a post-load edit still blocks until an explicit reload.
- **A model switch needs no restart.** The loop reads the `jsscan-pimodel`
  selection per turn; `agent_model_set`'s `restarted` is true only when a legacy
  Pi supervisor is attached. Battery verdict 2026-12-06: `qwen35-optimized`
  (34.7B IQ2_M) passes tool calling on both endpoints; `llama3.2:3b` emits none.

Behaviours added in the resume/seed flow batch (changelog §3.224, 2026-12-07):

- **A queued resume must say it is queued.** `submit_existing` writes
  `Status::Queued` + a "queued — waiting for the worker" frame before submitting
  the job. The queue has one worker, so a resume can wait behind another scan for
  a long time; leaving the row `stopped` made the Resume button look dead. Do not
  remove that status write — it is the only feedback the single-worker queue
  gives.
- **A subdomain target never enumerates.** `create_scan` clears sources/tools when
  `looks_like_subdomain(domain)` (mirrors the dashboard's `MULTI_LABEL_SUFFIXES`).
  The UI sends every source, so without this an `app.example.in` start spends the
  eight tools rediscovering the host already named. Apex targets are unchanged.
- **The crawl frontier is written on stop and read on resume.** The pipeline
  stores `outcome.captured` to `crawl_frontier_json` when the cancel token is set
  and clears it on a clean finish; a resume re-seeds the frontier from the stored
  items (scope-rechecked, deduped). §3.70's behaviour was stored but unwired in
  the Rust port — do not let `set_crawl_frontier` fall back to callerless.

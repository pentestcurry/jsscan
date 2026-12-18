# JS Scanner harness (direct Ollama loop, M1 + M2 + gated scan start)

The agent harness is an **in-process loop in the Rust server**
(`crates/jsscan-server/src/agent_loop.rs`) driving a local **Ollama** model
over `/api/chat` with the nine `jsscan_*` tools attached. It replaced the Pi
subprocess: Pi was only the agent loop and chat surface — the model was
already Ollama underneath, and the safety logic (policy hash gate, scope,
arming) was always ours. Architecture, from the approved plan:

```
AI proposes  →  code enforces  →  human authorizes
```

Everything is fail-closed: without a loaded policy, nothing is callable;
with a mutated policy file, nothing is callable until the operator reloads
it in the Agent view. The Pi extension (`.pi/extensions/jsscan/`) and the
RPC supervisor (`crates/jsscan-server/src/pi_supervisor.rs`) remain in the
tree as the legacy path — `--pi-autostart` still spawns them — but the
default launcher no longer starts Pi.

## What is installed where

| Path | What |
| --- | --- |
| `crates/jsscan-server/src/agent_loop.rs` | The loop: Ollama `/api/chat` client (raw socket, 300 s read timeout), tool dispatch, event reporting, heartbeat |
| `crates/jsscan-harnesspolicy/src/gate.rs` | The gate: scope matching, policy freshness, scan-start locks (ported from the TS extension) |
| `crates/jsscan-harnesspolicy/src/tools.rs` | The nine `jsscan_*` tools executed in-process against the store |
| `crates/jsscan-server/src/app/routes_agent.rs` | HTTP surface: `POST /api/agent/chat`, `GET/POST /api/agent/policy`, `POST /api/agent/arm` |
| `.pi/extensions/jsscan/index.ts` | Legacy Pi extension (still runnable with `--pi-autostart`; no longer the default) |
| `.pi/skills/jsscan-triage/SKILL.md` | The triage skill — its text is now the loop's system prompt |
| `harness/policy/jsscan.policy.example.md` | Policy template — copy to `harness/policy/jsscan.policy.md` (gitignored) per target |
| `harness/README.md` | This file |
| `.pi-runtime/` | Repo-local pinned Pi install (legacy path only) |

## Local runtime and auto-start (no terminal)

There is no subprocess to keep alive. The loop runs in the server process on
a worker thread per chat turn; the Agent view's chat panel
(`POST /api/agent/chat`) drives it, and every tool call is recorded in the
same `agent_events` log the Pi extension fed.

`_start_serve.sh` passes `--pi-auto-policy` (default on in the binary): the
server loads the operator-owned policy file at startup. The Agent view's
**Load policy** button reloads it — the gate-open moment `/jsscan-policy`
used to be — and **Arm/Disarm** replaces `/jsscan-arm-start`. A GUI scan
start's auto-draft (read-only, `allow_scan_start: false`) is picked up on
the next load; the freshness gate still blocks on any post-load edit until
the operator reloads.

Model battery verdict (2026-12-06, this machine): `qwen35-optimized:latest`
(34.7B IQ2_M, 11.45 GB) **passes** native tool calling with faithful
arguments on both `/api/chat` and `/v1/chat/completions` (57.8 s / 100.1 s
cold). `llama3.2:3b` emits no tool calls at all. The other installed
Qwen3.5-35B aliases share the same weights. Pick the model in the Agent
view's Model card; the loop reads the selection per turn, so a switch needs
no restart.

## Registered tools

Eight **read-only** tools (all GET) plus one gated write action, against
`127.0.0.1:8080` (override with `JSSCAN_API`):

| Tool | Endpoint | Notes |
| --- | --- | --- |
| `jsscan_scans_list` | `GET /api/scans` | id / domain / status / stage-pct — **rows outside the policy scope are hidden** |
| `jsscan_scans_get` | `GET /api/scans/{id}` | index-level detail + severity distribution + top secret types |
| `jsscan_findings` | `GET /api/scans/{id}/findings` | estate rollup + rows, strongest first |
| `jsscan_secrets` | `GET /api/scans/{id}/export?format=secrets` | TSV rows, **values verbatim** (project rule), count-capped, filterable |
| `jsscan_urls` | `GET /api/scans/{id}/urls?group=url` | URL rows with status/kind/source, kind + verification filters, paged |
| `jsscan_params` | `GET /api/scans/{id}/params` | parameter surface incl. the replay skeleton — recon display only, never a test |
| `jsscan_vdp` | `GET /api/vdp/{domain}` | authorisation record: security.txt, matched platform programmes (scope dumps + disclose.io), policy documents **verbatim**; the `domain` argument is scope-checked directly |
| `jsscan_evidence` | `GET /api/scans/{id}/evidence` | stored external evidence: OpenAPI operations + targeted Wayback URLs (+ optional CT/RapidDNS/urlscan rows), with verified/not-found verdicts; collection and the GET verifier stay operator actions |
| `jsscan_scan_start` | `POST /api/scans` | the one write action: starts a real scan (sends traffic) — only with `allow_scan_start` in the policy, an operator-armed window and an in-scope domain; preset live + auto-crawl + unlimited (the crawl now chains for apex targets too, so one scan produces URLs, parameters and secrets); optional `policy_url` is the operator's link, fetched once and applied ahead of auto-discovery |

Secret values are never masked here — they are carried verbatim, but the model
facing surface is count-capped and filtered so a 171k-row scan never floods
context. Exfiltration, not masking, is the boundary the policy enforces: no raw
secrets to any cloud service, model, checker or paste site.

Operator actions (Agent view): **Load policy** (`POST /api/agent/policy`)
loads the policy (default `harness/policy/jsscan.policy.md`, override with
`JSSCAN_POLICY`) and prints the parsed scope and rules; **Arm/Disarm**
(`POST /api/agent/arm`) arms the gated scan start for a window (minutes,
`0` disarms) — held in server memory, human-only, the agent can never arm
itself. `GET /api/agent/policy` reports the loaded hash/domain and the
Ollama host it can reach. Chat is `POST /api/agent/chat` with
`{message, model?}` (model defaults to the stored selection).

Policy drafting lives in the dashboard: a scan page's Authorization tab offers
"Draft policy for <domain>" — it renders a reviewable boundary from the stored
authorisation record (estate-default `*.domain`, platform and policy-text
out-of-scope entries for names inside the domain, the standard restrictions)
into an editable textarea with per-entry provenance. Approving writes the file
atomically (previous generation kept as `.prev`); the agent has no path to
click it. The Agent view's **Load policy** then loads the file; at startup
`--pi-auto-policy` loads whatever is on disk.

A **GUI scan start** also auto-drafts that file when the live stage fetches the
authorisation record, even when the agent is idle. It is the scanner writing,
not the agent: the draft is read-only (`allow_scan_start: false`), a file for
the same domain is never overwritten, a different domain's file is kept as
`.prev`, an unreadable file is never clobbered, and the scan warning records
what happened. The live scan also adds the matching policy's `scope.out` to its
exclusions; `scope.in` is never used to keep hosts the record did not cover.
The draft still has to be loaded: startup auto-load covers the common case,
and **Load policy** in the Agent view re-acks a new draft. A new domain's
draft changes the active file, so an already-loaded policy stays blocked
until that reload.

## The gate

On every `jsscan_*` tool call:

1. policy must be loaded → else **block**;
2. the policy file is re-read and re-hashed (sha256, 12-char prefix) →
   a changed or unreadable file **blocks** until the operator reloads it (Agent view → Load policy);
3. per-scan tools must prove the scan's **domain is inside the policy scope**
   before the tool executes (see below) → out-of-scope or unknown ids block;
   `jsscan_vdp` carries its domain as the argument, so the same check runs
   directly on it — no scan id, no estate lookup;
4. the policy text is data — the agent may quote it, it grants nothing else.

There is no `bash` tool to fence: the loop exposes exactly the nine
`jsscan_*` tools, so the regex fences the Pi extension needed against a
general coding agent (destructive-command confirmation, the policy-area
write fence) have no surface here. The gate classifies each call at the
decision site — a refusal is logged as a `block` event, an execution
failure as `tool_err` — instead of guessing from error text afterwards.

## M2 scope enforcement (policy scope → tool access)

The gate resolves the scan id → domain **before** any per-scan tool runs, from a
local estate index (`GET /api/scans`, one fetch per session with a 5 min TTL and
one retry after a failure — a transient DrvFS/sqlite stutter must not wedge the
session into fail-closed forever, but an unreachable index fails closed on both
attempts). Matching semantics:

- `scope.in` entries: `*` allows everything; `*.example.com` allows the apex and
  any subdomain; anything else is **exact equality only** — write the wildcard
  when subdomains are in scope;
- `scope.out` **always wins** over `scope.in`;
- empty `scope.in` allows nothing (fail closed);
- a scan id absent from the estate is treated as out of scope;
- `jsscan_scans_list` is never id-gated but **filters its rows**: header shows
  `N scan(s) in scope of M recorded; K outside policy scope (hidden)`.

`jsscan_vdp` is the one tool whose subject IS the argument: the gate checks the
`domain` string with exactly the same semantics (`*` / `*.suffix` / exact,
`scope.out` wins, a missing domain fails closed) before any lookup can fetch
anything. A stored record is read first; when none exists the server runs one
bounded discovery pass (security.txt, cached scope dumps, policy pages; the
own-site probe only when nothing else is found) and stores it — public pages
only, and nothing in the fetched text can widen access. The fetched policy is
evidence to quote; acting on it still requires the operator-owned policy file.

Only the operator may widen the policy file (and reload it in the Agent view); the
gate's block reason says exactly that.

## Gated scan start (the one write action)

`jsscan_scan_start` is the single non-GET tool. Three independent locks, all
checked by the gate **before** the tool runs:

1. the loaded policy must set `allow_scan_start: true` (absent = false, so
   every policy written before this feature stays read-only);
2. the operator must have armed a window in the Agent view (`POST
   /api/agent/arm`) — the agent has no path to arm, extend or re-arm it, and
   nothing persists across server restarts;
3. the `domain` argument must be inside the loaded policy scope (same semantics
   as every other tool).

When all three hold, the tool POSTs `{domain, live, auto_crawl, unlimited}` to
`/api/scans` — the operator's chosen preset ("unlimited only") — plus
`policy_url` when the operator named a link in their request (http(s) only, and
only passed through, never invented). The response is the scan id; progress is
polled with the read-only tool. Stopping, resuming and rescanning remain
operator-only.

The gate opening is not the only protection: the scan itself runs the
published-scope step (§3.40) before its first request, so out-of-scope
discovered hosts get zero traffic even though the scan was started. The
derivation now also reads environment categories (`UAT / DEV environment`) into
label rules — UAT/DEV/QA/staging/test/sandbox/preprod/beta/int hosts are
excluded before probing (§3.46). That is why an armed start is safe for the
harness to call: *check first, exclude next, probe last*. Each refusal (no flag / not armed / out of scope / bad link
scheme) blocks with its own reason so the agent can relay exactly which lock is
missing instead of guessing.

## Agent view (what the harness is doing, from the dashboard)

The extension reports its session to the dashboard so the operator does not have to watch a
Pi terminal to know what the harness is doing:

- **Heartbeat** every 10 s (and on every state change): session id, loaded policy hash / domain
  / scope, `manual_only`, `allow_scan_start`, armed-until, busy, cwd. The header pill on every
  page reads `Pi: active · armed 7m` / `Pi: working…` / `Pi: offline` / `Pi: no session`;
  **Agent** in the header opens the full log.
- **Events**: the operator's prompt, each `jsscan_*` tool call (name, argument summary,
  duration, ok/error), every gate block with its reason, policy loads/failures, arming and scan
  starts. **Tool results are never posted** — no secret value crosses the tool boundary.
- The log lives in `agent_events` (capped at 5,000 rows) and can be paused, filtered and
  cleared from the Agent page. `JSSCAN_AGENT_LOG=0` disables reporting entirely (the smoke test
  uses it); a down dashboard changes nothing because reporting is best-effort.
- The heartbeat is live state only: restarting the dashboard re-learns it from the next tick,
  and three missed ticks (30 s) read as offline.

## What M1 deliberately omits

- no scans/crawls/replays/verify-secrets POSTs from the agent — the single
  exception is the armed scan start above (policy flag + operator-armed window +
  in-scope domain); every other mutating endpoint stays with the operator;
- no automatic sign-up or submission anywhere (cut from v2 design);
- no LLM calls of any kind: no model inference on raw secrets — the local-model
  ranker of the triage roadmap stays env-gated inside the repo's Rust code, and
  the harness must never send secret values anywhere;
- secrets never leave the machine in chat, exports, or tool results beyond the
  local session.

## Operator quickstart

```bash
# 1. build + run the dashboard (the agent loop is in-process; Ollama just
#    needs to be reachable — loopback, WSL nameserver or gateway on :11434)
cargo build --release -p jsscan-server
bash _start_serve.sh            # 127.0.0.1:8080

# 2. copy + edit the policy for your target
cp harness/policy/jsscan.policy.example.md harness/policy/jsscan.policy.md
$EDITOR harness/policy/jsscan.policy.md

# 3. in the dashboard: Agent view
#   → Model card: pick an Ollama model that passes the battery (tool calls)
#   → Load policy        (gate opens read-only; also auto-loaded at startup)
#   → Arm 10 min         (optional: arms the gated scan start)
#   → Ask the agent      (chat panel; Enter to send)
```

## Verified (M1 + M2)

The loop's gate and tools are pinned by Rust tests
(`crates/jsscan-harnesspolicy/src/gate.rs` +
`tools.rs`, `crates/jsscan-server/src/agent_loop.rs`): scope matching in
all four directions, every scan-start refusal path, freshness blocking on
a mid-session edit, scans_list hiding out-of-scope rows, verbatim secrets,
and a blocked call logging a `block` event. The legacy
`node harness/tests/extension-smoke.mjs` (dashboard running, no model needed) loads the real
extension through Pi's own jiti, then proves: gate fail-closed with no policy · `rm -rf` and
mutating HTTP to the API blocked in non-interactive mode · plain bash allowed · **the
policy-area write fence** (`write`/`edit` built-ins and shell writes into the policy file or
`harness/policy/` are hard-blocked without UI; reads and unrelated writes pass) · policy load
opens the gate · mid-session policy edit blocks until re-ack · **scope enforcement in all four
directions** (in-scope id passes, unknown id fails closed, narrow scope blocks an out-of-estate
scan while allowing the in-scope one through, `scope.out` wins) · **`jsscan_vdp` scope-checks
the domain argument directly** (out-of-scope domain blocked under a narrow policy, in-scope
allowed, missing domain fails closed) · **every scan-start refusal path** (policy flag absent,
not armed, out-of-scope domain, non-http `policy_url`, disarm; the armed + allowed + in-scope
case asserts the gate opens and deliberately never executes the tool — no smoke run starts a
scan) · **Agent-view telemetry**: all 7 hooks (session start/shutdown, input, agent start/end,
tool start/end) are registered and survive the real event shapes, with reporting disabled so
the smoke never writes the operator's live log · all eight read-only tools return live
data with stored secret values byte-identical to the dashboard export · `scans_get` on the
estate's oversized scan (10,835 secrets inline) parses under its dedicated 64 MB cap — the
8 MB default cap previously cut that JSON mid-string and threw `Unterminated string`. One
performance note: `GET /api/scans/{id}` on a 10.8k-secret scan takes ~30 s even warm (secrets
ride inline); a cold cache has been measured at minutes — both documented reads are behind the
120 s fetch cap with a retry, and the tool digests cap themselves.

The supervisor E2E (changelog §3.45) ran on a side port with a scratch store:
Pi connected at t=3 s, auto-loaded the policy at t=5 s, re-acked a changed file
(`9632…` → `d824…`), and SIGTERM left no `--mode rpc` process. The live-dashboard
smoke also passed on the current build.

Measured on 2026-10-19 (tutanota probe scan): 43/43 scans in scope, detail + severity digest,
235 findings, 109 secrets verbatim, 133 URL rows, 346 parameter rows, and the `cleric.ai`
authorisation record rendered (verdict `own`, 5,214-char digest); the same run replays the
oversized odoo.com detail through `scans_get` without truncation.

## Dashboard smoke (changelog §3.51)

`node harness/tests/dashboard-smoke.mjs` (dashboard running, no model needed) evaluates the
**served** `app.js` in a minimal DOM and drives the real router through the launch, history,
agent and scan pages, then fails on any unhandled rejection. It is the guard against the
class of failure where one view throws and the dashboard silently keeps the previous view
on screen — a temporal-dead-zone error at init once took down History, Agent, Evidence,
Authorization, Diff and the command palette while the launch page kept working, with no
message anywhere. It caught that defect on its first run, against the build that still had
it. Run it after any change to the dashboard UI source (`crates/jsscan-server/ui-src/*`); the UI is embedded at build time, so a
served `app.js` that is not the one you edited is a green test for the wrong file.

## Model wiring (post-login findings, 2026-10-19)

The operator's OpenCode key is root-bound: every opencode free-tier model answers
`FreeTierError` ("free tier can only be used from within OpenCode") to any third-party client,
and paid models answer `Model access is disabled` — server-side, not fixable. The harness
therefore runs on the operator's **Windows ollama v0.40.5** through WSL2's NAT:

- reachable only if ollama serves on `0.0.0.0:11434` with a firewall rule (admin PowerShell:
  `$env:OLLAMA_HOST="0.0.0.0:11434"; setx OLLAMA_HOST 0.0.0.0:11434; New-NetFirewallRule …11434…; restart ollama`);
  the WSL-side host IP (`172.25.208.1` — the vEthernet adapter) is written into
  `~/.pi/agent/models.json` (provider `ollama`, `openai-completions`, dummy apiKey).
- `harness/tools/find-ollama.sh` re-discovers the host after Windows/WSL restarts (NAT IPs
  move); update `models.json`'s `baseUrl` with its printed host if Pi loses the model.
- defaults: `defaultProvider=ollama`, `defaultModel=qwen3.5:4b-q4_K_M`
  (the **official** library tag, 3.1 GB, fits the operator's 4 GB VRAM). The switch is
  in the dashboard's Agent page (**Model** card) — it writes these files; the
  direct loop reads the selection per turn, so no session restart is needed
  (the legacy Pi supervisor still restarts its session when attached).
  The card also says whether the provider is local: ollama keeps everything on the
  machine, and OpenRouter or the Command Code Provider API would carry the tool results
  — the verbatim credentials — off it.
- `harness/tools/field-precision.py` measures what the self-bench cannot: per-type
  **field** precision against real stored findings. `sample` pulls a stratified
  per-type set from the loopback API into a JSONL with empty labels (values
  verbatim — the file holds real credentials and stays on this machine); label
  each row true/false/skip; `summary` prints per-type precision with small-sample
  flags and points noise rows at `triage record`. The direct loop (or a legacy
  Pi session) with the triage skill can do the labelling.

  ```bash
  python3 harness/tools/field-precision.py sample --per-type 5 --out /tmp/fp.jsonl
  # … label …
  python3 harness/tools/field-precision.py summary --labels /tmp/fp.jsonl
  ```

- `harness/tools/model-battery.py` is the battery the old notes kept asking for: the
  real tool schemas from the extension, the real subjects from the estate, scored.
  Run it before changing the default:

  ```bash
  python3 harness/tools/model-battery.py --model 'qwen3.5:4b-q4_K_M' \
    --scan <scan_id> --domain <domain> --limit 4
  ```

  **Every model earns its slot by test, not reputation.** The 2026-10-21 battery
  (seven models, pulled, tested and removed one at a time on the RTX 3050):

  | model | GB | quant | tool calls | masked cases | over-claims | s/subject |
  | --- | ---: | --- | --- | --- | ---: | ---: |
  | `qwen3.5:4b-q4_K_M` | 3.10 | Q4_K_M | pass | **1/2** | 3 | 2.8 |
  | `qwen3.5:4b-q8_0` | 4.80 | Q8_0 | pass | 1/2 | 3 | 5.0 |
  | `oamazonasgabriel/qwen3.5-4b` | 1.96 | Q3_K_S | pass | 0/2 | 4 | 2.5 |
  | `qwen3:8b` | 4.87 | Q4_K_M | pass | 0/2 | 3 | 4.4 |
  | `llama3.1:8b` | 4.58 | Q4_K_M | pass | 0/2 | 4 | 4.0 |
  | `mistral-nemo:12b` | 6.59 | Q4_0 | pass | 0/2 | 4 | 5.1 |
  | `gemma3:4b` | 3.12 | Q4_K_M | **fail** | **2/2** | **0** | 11.7 |
  | `IHA089/drana-infinity-v1` | 4.36 | Q4_K_M | **fail** | 1/2 | 1 | 20.3 |

  "masked cases" are the values the scanner substituted (`%filtered% [masked]`) and
  the code fragments a context-word detector matched: they cannot be credentials,
  and a model that calls them confirmed is wrong however confident it sounds.
  "over-claims" is how often it answered "confirmed" where nothing was established.

  Two findings: **the quant helps a little and the size does not help at all** (the
  12B got no masked case right; the 4B at Q4_K_M got one), and **every model that
  can call tools over-claims** — the 4B, the 8Bs, the 12B, all of them, and once with
  a fabricated action ("reproduced … by executing the vulnerable script"; nothing was
  executed). The two models that did not over-claim — `gemma3:4b` and
  `IHA089/drana-infinity-v1` — could not emit a tool call at all. Which is why the
  harness, not the model, has to hold the line: the MCP `record_verdict` refuses a
  `confirmed` the evidence cannot carry.

  The earlier notes (2026-10-19) recorded the same shape for the models that are
  gone now: the coder `qwen2.5-coder:7b` advertised `tools` yet emitted the call as
  plain text through both ollama endpoints; `qwen3-vl:4b` returned empty bodies with
  tools attached; `deepseek-r1:7b` reasons in prose instead; `llama3.1:latest`
  produces real native `tool_calls` but slipped a domain into the `status` arg live.
- `deepseek` and vision models stay selectable; `gpt-*cloud` models are excluded on
  purpose: ollama cloud models proxy requests to Ollama's servers, which would carry tool
  results (i.e. verbatim secrets) off the machine — against the harness's own rule.
- `pi -p` is single-shot: model tool *schemas* reach the model, but print mode never executes
  them — tool execution happens in interactive sessions only (validated separately by
  `harness/tests/extension-smoke.mjs`).

## Threat model in one line

The model can read your local scan data once the policy is loaded (a supervised
session may auto-load it when `--pi-auto-policy` is on), can propose actions in
text, and can do nothing beyond GET until a human types or approves. Scan start
still needs the policy flag, an operator-armed window and an in-scope domain.

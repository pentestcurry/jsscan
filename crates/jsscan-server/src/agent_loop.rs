//! The direct-Ollama agent loop: prompt, dispatch, gate, report.
//!
//! Replaces the Pi subprocess. The model is Ollama (`/api/chat`, tools
//! attached); the loop runs on a worker thread so a slow local model never
//! holds a request socket. Every tool call passes the harnesspolicy gate
//! before it executes, and every notable event lands in the same
//! `agent_events` log the dashboard already renders — tool results are
//! never posted, only names, argument summaries and durations.
//!
//! Only the ten `jsscan_*` tools exist here (eight reads, the gated scan
//! start, and the judge pass). There is no bash, no file
//! write, no replay: the fences the Pi extension had to improvise against a
//! general coding agent are unnecessary when the tool surface is closed.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use jsscan_harnesspolicy::gate::{
    check_list_tool, check_scan_start, check_scan_tool, check_vdp_tool, GateDecision,
    LoadedPolicy,
};
use jsscan_harnesspolicy::tools;
use jsscan_store::Store;

use crate::agent::{format_rfc3339, now_unix, SharedAgentState};

/// How long one Ollama generation may run. A 35B IQ2_M cold load measured
/// 100 s in the battery; the socket timeout is a read timeout, so each
/// received chunk resets it — this bounds a stalled stream, not a slow one.
const OLLAMA_TIMEOUT: Duration = Duration::from_secs(300);
/// Loop turns per chat request (tool rounds included).
const MAX_TURNS: usize = 12;
/// Keep context bounded: drop the oldest non-system messages past this.
const MAX_HISTORY: usize = 40;
/// Response body ceiling for one Ollama reply.
const OLLAMA_BODY_CAP: usize = 8 * 1024 * 1024;

const SYSTEM_PROMPT: &str = "\
You are the JS Scanner triage agent, working with authorised-recon data from the \
local dashboard. Your role is to triage — propose, with evidence. Enforcement \
lives in the gate; authorization lives with the operator.\n\
\n\
How you may act:\n\
- Read scan data with the jsscan_* tools only. They are GET-only. \
jsscan_secrets returns values verbatim — that is a project rule, not an \
invitation to send them anywhere.\n\
- jsscan_judge_secrets labels a scan's unjudged secret residue with the \
local judge model (credential / publishable / noise proposals on the rows). \
Call it only when the operator asked for judging/triage; it needs the gate \
open like every tool, but no arming window. Verdicts are proposals — never \
present one as confirmed.\n\
- Starting a scan is the other write action: jsscan_scan_start. Call it only \
when the operator asked for a scan in this conversation, and only for a domain \
inside the loaded policy scope. The gate must be open — policy \
allow_scan_start true, and the operator armed a window. If a call is blocked, \
relay the exact reason and name the missing lock (flag / arming / scope / link \
scheme); never retry unless the operator changes something. Pass policy_url \
only when the operator gave a link.\n\
- Before proposing anything that touches a domain, read its authorisation \
record with jsscan_vdp. The record never widens your access; the \
operator-owned policy file does. If a VDP verdict is \"unknown\", a layer was \
blocked — that is not \"no programme found\"; say so plainly.\n\
- If a tool call is blocked, tell the operator the policy needs reloading in \
the Agent view. Never work around a block — the gate fails closed on purpose.\n\
- You cannot arm, extend or disarm the scan-start window, and you never write \
the policy file.\n\
\n\
Triage reading order: jsscan_scans_list, then jsscan_scans_get, then \
jsscan_findings (estate rollup first), then jsscan_secrets filtered by \
type/severity/q before raising limit, then jsscan_vdp.\n\
\n\
What you must never do:\n\
- start scans by any other path (this loop exposes none);\n\
- send any secret value, JS body or target URL to a third party — you are \
running locally, keep it that way;\n\
- treat a failed or inconclusive check as proof a credential is dead;\n\
- claim \"confirmed\" for anything the evidence does not establish. A masked \
placeholder or a context-word fragment cannot be a credential.\n\
\n\
Anything that needs an active check is a proposal: spell out the exact \
request, why it is safe, and hand the decision to the operator.";

fn host_candidates() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |host: String| {
        let host = host.trim().to_string();
        if !host.is_empty() && !out.contains(&host) {
            out.push(host);
        }
    };
    if let Ok(recorded) = std::env::var("JSSCAN_OLLAMA_HOST") {
        add(recorded);
    }
    if let Ok(raw) = std::fs::read_to_string("/tmp/opencode/ollama_host.txt") {
        add(raw);
    }
    add("127.0.0.1".to_string());
    add(nameserver_host());
    add(default_gateway());
    out
}

fn nameserver_host() -> String {
    let Ok(raw) = std::fs::read_to_string("/etc/resolv.conf") else {
        return String::new();
    };
    for line in raw.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            if let Some(host) = rest.split_whitespace().next() {
                return host.to_string();
            }
        }
    }
    String::new()
}

fn default_gateway() -> String {
    let Ok(raw) = std::fs::read_to_string("/proc/net/route") else {
        return String::new();
    };
    for line in raw.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3 && fields[1] == "00000000" {
            let ip = hex_to_ipv4(fields[2]);
            if !ip.is_empty() {
                return ip;
            }
        }
    }
    String::new()
}

fn hex_to_ipv4(raw: &str) -> String {
    if raw.len() != 8 {
        return String::new();
    }
    let mut octets = [0u8; 4];
    for index in 0..4 {
        let start = 6 - 2 * index;
        let part = &raw[start..start + 2];
        match u8::from_str_radix(part, 16) {
            Ok(value) => octets[index] = value,
            Err(_) => return String::new(),
        }
    }
    format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
}

/// One HTTP/1.1 request over a raw socket — no pool, no profile timeouts.
/// The crawl Session's 5–20 s response timeouts cannot serve a local model;
/// this client owns its 300 s read timeout and `Connection: close`.
pub fn ollama_request(
    host: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, String> {
    let mut stream = TcpStream::connect((host, 11434))
        .map_err(|error| format!("ollama at {host}: {error}"))?;
    stream
        .set_read_timeout(Some(OLLAMA_TIMEOUT))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|error| error.to_string())?;
    let payload = match body {
        Some(value) => serde_json::to_vec(value).map_err(|error| error.to_string())?,
        None => Vec::new(),
    };
    let head = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nhost: {host}:11434\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            payload.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nhost: {host}:11434\r\nconnection: close\r\n\r\n")
    };
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(&payload))
        .map_err(|error| error.to_string())?;

    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                raw.extend_from_slice(&chunk[..read]);
                if raw.len() > OLLAMA_BODY_CAP {
                    return Err("ollama response exceeded the 8 MiB cap".to_string());
                }
            }
            Err(error) => return Err(format!("ollama read: {error}")),
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed ollama response: no header terminator".to_string())?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|token| token.parse().ok())
        .unwrap_or(0);
    let decoded = decode_chunked_or_plain(body);
    if status != 200 {
        return Err(format!(
            "ollama at {host} returned {status}: {}",
            truncate_chars(&decoded, 300)
        ));
    }
    serde_json::from_str(&decoded).map_err(|error| format!("ollama decode: {error}"))
}

fn decode_chunked_or_plain(body: &str) -> String {
    // Ollama replies Content-Length on this path; a chunked reply decodes by
    // walking size lines. Anything unparsable falls back to the raw body.
    let mut out = String::new();
    let mut rest = body;
    loop {
        let Some(nl) = rest.find("\r\n") else {
            return body.to_string();
        };
        let size_text = rest[..nl].trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return body.to_string();
        };
        if size == 0 {
            break;
        }
        let start = nl + 2;
        let Some(end) = start.checked_add(size).filter(|end| *end <= rest.len()) else {
            return body.to_string();
        };
        out.push_str(&rest[start..end]);
        rest = rest[end..].trim_start_matches("\r\n");
    }
    if out.is_empty() {
        body.to_string()
    } else {
        out
    }
}

/// One POST to Ollama (`/api/chat`); the discovery probe is a GET because
/// `/api/version` answers 405 to POST.
pub fn ollama_post(host: &str, path: &str, body: &Value) -> Result<Value, String> {
    ollama_request(host, "POST", path, Some(body))
}

/// Find the first candidate host that answers `/api/version`.
pub fn find_ollama_host() -> Result<String, String> {
    for host in host_candidates() {
        if ollama_request(&host, "GET", "/api/version", None).is_ok() {
            return Ok(host);
        }
    }
    Err("no ollama answered on the loopback, the WSL nameserver or the default gateway"
        .to_string())
}

/// The tool schemas sent to the model. Descriptions are the extension's.
pub fn tool_schemas() -> Value {
    json!([
        {
            "type": "function",
            "function": {
                "name": "jsscan_scans_list",
                "description": "List scans recorded in the local JS Scanner dashboard (id, domain, status, progress). Read-only. Use before jsscan_scans_get to find a scan id. Rows outside the loaded policy scope are hidden.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "status": {
                            "type": "string",
                            "description": "filter by run status only: done | stopped | running | failed. A domain is NOT a status — to find a scan for a domain, call without this filter and read the rows."
                        }
                    }
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "jsscan_scans_get",
                "description": "Fetch one scan from the local dashboard. Returns index-level detail (status, counts, severity distribution, top secret types). Read-only; individual secret values come from jsscan_secrets.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "scan id (from jsscan_scans_list)"}
                    },
                    "required": ["id"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "jsscan_findings",
                "description": "Signals findings for one scan: estate-wide rollup (patterns shared across hosts) plus per-finding rows, strongest first. Read-only.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "scan id"},
                        "limit": {"type": "number", "description": "max rows shown to the model (default 40)"}
                    },
                    "required": ["id"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "jsscan_secrets",
                "description": "Secret findings of one scan as stored: type, severity, value (verbatim — this project never masks), entropy, confidence, source URL, line. Filter by type/severity/q; cap rows so the model stays small. Read-only.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "scan id"},
                        "type": {"type": "string", "description": "exact detector type(s), comma-separated — e.g. type=\"high_entropy_string\" or type=\"api_key,jwt\""},
                        "severity": {"type": "string", "description": "severity level(s), comma-separated — only these: critical, high, medium, low, info (e.g. severity=\"critical,high\"). Detector types like high_entropy_string go in \"type\", not here."},
                        "q": {"type": "string", "description": "case-insensitive substring over value/source/type"},
                        "limit": {"type": "number", "description": "rows to show (default 50, max 200)"}
                    },
                    "required": ["id"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "jsscan_urls",
                "description": "URL row listing for one scan: status code, method, host, URL, kind, source. Default filter is in_scope; kind filters (page/js/other/route), verification state (verified/unverified) and crawl sources (config-probe/ws-discovery) are supported. Read-only.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "scan id"},
                        "filter": {"type": "string", "description": "all | in_scope | out_of_scope | page | js | other | route | verified | unverified | config-probe | ws-discovery (default in_scope)"},
                        "q": {"type": "string", "description": "substring filter (URL/host)"},
                        "sort": {"type": "string", "description": "count_asc | count_desc"},
                        "offset": {"type": "number", "description": "rows to skip (default 0) — counts rows, not hosts"},
                        "limit": {"type": "number", "description": "rows to show (default 50, max 200)"}
                    },
                    "required": ["id"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "jsscan_params",
                "description": "Parameter surface for one scan: parameter name, type, host, HTTP method, endpoint and the skeleton that a replay would use. Recon data only — nothing here is ever actively tested by this tool. Read-only.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "scan id"},
                        "host": {"type": "string", "description": "filter by host (substring)"},
                        "type": {"type": "string", "description": "filter by param_type"},
                        "offset": {"type": "number", "description": "rows to skip (default 0)"},
                        "limit": {"type": "number", "description": "rows to show (default 50, max 200)"}
                    },
                    "required": ["id"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "jsscan_vdp",
                "description": "Read what authorises testing a domain: its security.txt, the bug-bounty/VDP programmes the cached platform scope dumps and the disclose.io registry match, and the policy documents fetched verbatim (the site's own markdown rendition is preferred when it advertises one). If no record is stored yet, one bounded discovery pass runs first (public pages only; the own-site probe runs only when nothing else was found). The record is evidence to quote, not a licence: the operator-owned policy file defines what the agent may do. Read-only.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "description": "domain inside the loaded policy scope (e.g. app.example.com) whose authorisation record to read"}
                    },
                    "required": ["domain"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "jsscan_evidence",
                "description": "Stored external evidence for one scan: OpenAPI/Swagger paths and operations plus targeted Wayback historical URLs, with optional CT/RapidDNS/urlscan rows. Read-only; collection and the explicit GET verifier are operator actions in the dashboard. Raw spec detail is not included.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "scan id"},
                        "source": {"type": "string", "description": "openapi | wayback | certspotter | rapiddns | urlscan | commoncrawl"},
                        "kind": {"type": "string", "description": "spec | path | url | host | page"},
                        "q": {"type": "string", "description": "substring over URL/path/title/host"},
                        "limit": {"type": "number", "description": "rows to show (default 50, max 200)"}
                    },
                    "required": ["id"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "jsscan_scan_start",
                "description": "Start a real scan on the local dashboard for one domain. This SENDS TRAFFIC to the target, so only call it when the operator asked for a scan; it is enabled only by the loaded policy (allow_scan_start true), a scan-start window the operator armed, and a domain inside the loaded policy scope. The scan runs the full preset (live check + auto-crawl + unlimited) and applies the published-scope exclusions before its first request: discovered hosts outside the domain's authorisation record (or outside the policy_url given here) are excluded and receive zero traffic. Provide policy_url only when the operator supplied a policy link in their request. Returns the scan id; track progress with jsscan_scans_get (never stop or rescan — that is the operator's).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "description": "domain inside the loaded policy scope to scan (an apex like example.com, or a specific host)"},
                        "policy_url": {"type": "string", "description": "optional http(s) link to the disclosure policy the operator named; the scan fetches it once, stores it verbatim on the domain's authorisation record and applies its scope ahead of auto-discovery"}
                    },
                    "required": ["domain"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "jsscan_judge_secrets",
                "description": "Ask the local judge model (qwen2.5:7b via Ollama) to label one scan's unjudged secret residue — undemoted entropy strings and labelled credentials the deterministic rules did not settle — as credential / publishable / noise with a reason. Verdicts are PROPOSALS stored on the rows (badges in the Secrets tab); they never confirm anything live (only the active verifier does). Slow: ~5s per string on this hardware, capped at 100 rows per call. Call only when the operator asked for judging/triage of a scan's secrets. Returns counts by label.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "scan id (from jsscan_scans_list)"}
                    },
                    "required": ["id"]
                }
            }
        }
    ])
}

/// Everything a loop turn needs, shared with the request handlers.
pub struct AgentRuntime {
    pub store: Option<Store>,
    pub queue: Option<Arc<jsscan_runner::Queue>>,
    pub policy_path: PathBuf,
    pub dumps_dir: String,
    pub agent: SharedAgentState,
    /// A loaded policy and the session that loaded it. Reloaded explicitly
    /// by the operator (60 s poll in the supervisor thread) — or when the
    /// gate finds the file changed and the operator re-acks.
    pub loaded: Mutex<Option<LoadedPolicy>>,
    /// The armed scan-start window's end (epoch seconds); 0 = disarmed.
    pub armed_until: Mutex<i64>,
    /// Conversation history, system prompt first.
    pub history: Mutex<Vec<Value>>,
    /// The busy flag mirrors into the heartbeat snapshot.
    pub busy: Mutex<bool>,
    /// One chat turn at a time: the history is shared, so two overlapping
    /// turns would interleave their messages.
    turn: Mutex<()>,
}

impl AgentRuntime {
    pub fn new(
        store: Option<Store>,
        queue: Option<Arc<jsscan_runner::Queue>>,
        policy_path: PathBuf,
        dumps_dir: String,
        agent: SharedAgentState,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            queue,
            policy_path,
            dumps_dir,
            agent,
            loaded: Mutex::new(None),
            armed_until: Mutex::new(0),
            history: Mutex::new(vec![json!({"role": "system", "content": SYSTEM_PROMPT})]),
            busy: Mutex::new(false),
            turn: Mutex::new(()),
        })
    }

    /// Take the turn lock, recovering from a poisoned one.
    fn begin_turn(&self) -> std::sync::MutexGuard<'_, ()> {
        self.turn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn loaded_policy(&self) -> Option<LoadedPolicy> {
        self.loaded.lock().ok().and_then(|guard| guard.clone())
    }

    /// The loaded policy's hash prefix (empty when nothing is loaded).
    pub fn loaded_hash(&self) -> String {
        self.loaded_policy().map(|loaded| loaded.hash).unwrap_or_default()
    }

    /// The loaded policy's domain (empty when nothing is loaded).
    pub fn loaded_domain(&self) -> String {
        self.loaded_policy()
            .map(|loaded| loaded.policy.domain)
            .unwrap_or_default()
    }

    /// `(hash, domain)` of the loaded policy, for the status endpoint.
    pub fn loaded_snapshot(&self) -> Option<(String, String)> {
        self.loaded_policy()
            .map(|loaded| (loaded.hash, loaded.policy.domain))
    }

    /// Load (or reload) the policy file. Returns the summary on success.
    /// Records a heartbeat either way, so the pill reflects the outcome
    /// immediately rather than on the next ticker tick.
    pub fn load_policy(&self) -> Result<String, String> {
        let loaded = match LoadedPolicy::load_from(&self.policy_path) {
            Ok(loaded) => loaded,
            Err(error) => {
                self.record_heartbeat();
                return Err(error.to_string());
            }
        };
        let summary = loaded.summary();
        if let Ok(mut guard) = self.loaded.lock() {
            *guard = Some(loaded);
        }
        self.record_heartbeat();
        Ok(summary)
    }

    /// Arm the scan-start window for `minutes` (0 disarms). Operator-only:
    /// this is called from the Agent view, never from the model.
    pub fn arm(&self, minutes: i64) -> Result<String, String> {
        if minutes <= 0 {
            if let Ok(mut until) = self.armed_until.lock() {
                *until = 0;
            }
            self.record_heartbeat();
            return Ok("JS Scanner scan start DISARMED — jsscan_scan_start stays blocked.".to_string());
        }
        let loaded = self.loaded_policy().ok_or_else(|| {
            "Load the policy first (Agent view → Load policy) — arming without one would do nothing.".to_string()
        })?;
        if !loaded.policy.allow_scan_start {
            return Err(
                "Policy does not enable scan start (allow_scan_start false/absent) — arming would do nothing. \
                 Only the operator may set it in the policy file, then reload it."
                    .to_string(),
            );
        }
        let mins = minutes.min(30);
        let until = now_unix() + mins * 60;
        if let Ok(mut guard) = self.armed_until.lock() {
            *guard = until;
        }
        self.record_heartbeat();
        Ok(format!(
            "JS Scanner scan start ARMED for {mins} minute(s).\n  domain scope: {}\n  \
             jsscan_scan_start may now start scans for in-scope domains; each scan applies the \
             published-scope exclusions before its first request.\n  \
             Disarm from the Agent view. The window is held in memory only; the agent cannot extend it.",
            loaded.policy.scope.in_scope.join(", ")
        ))
    }

    fn armed(&self) -> bool {
        self.armed_until
            .lock()
            .map(|until| *until > now_unix())
            .unwrap_or(false)
    }

    /// Start the heartbeat ticker: re-record the snapshot every 10 s so the
    /// pill stays "connected" while the server lives, instead of going
    /// stale 30 s after the last policy load or chat (the loop is
    /// in-process — its liveness is the process's liveness). Returns the
    /// thread handle; dropping it (or process exit) stops the ticker.
    pub fn start_heartbeat(self: &Arc<Self>) -> std::thread::JoinHandle<()> {
        let runtime = Arc::clone(self);
        std::thread::Builder::new()
            .name("agent-heartbeat".to_string())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(10));
                runtime.record_heartbeat();
            })
            .expect("heartbeat thread")
    }

    /// Write the heartbeat snapshot the dashboard renders. Recording from
    /// the loop itself keeps the pill honest without a second process.
    pub fn record_heartbeat(&self) {
        let loaded = self.loaded_policy();
        let busy = self.busy.lock().map(|busy| *busy).unwrap_or(false);
        let armed_until = if self.armed() {
            let until = self.armed_until.lock().map(|guard| *guard).unwrap_or(0);
            format_rfc3339(until)
        } else {
            String::new()
        };
        let heartbeat = match &loaded {
            Some(loaded) => crate::agent::AgentHeartbeat {
                session_id: "ollama-loop".to_string(),
                policy_loaded: true,
                policy_hash: loaded.hash.clone(),
                policy_domain: loaded.policy.domain.clone(),
                scope_in: loaded.policy.scope.in_scope.clone(),
                scope_out: loaded.policy.scope.out_scope.clone(),
                manual_only: loaded.policy.manual_only,
                allow_scan_start: loaded.policy.allow_scan_start,
                armed_until,
                busy,
                cwd: std::env::current_dir()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
            },
            None => crate::agent::AgentHeartbeat {
                session_id: "ollama-loop".to_string(),
                busy,
                cwd: std::env::current_dir()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
                ..Default::default()
            },
        };
        let heartbeat = crate::agent::sanitise(heartbeat);
        if let Ok(mut state) = self.agent.lock() {
            state.record(heartbeat, Instant::now());
        }
    }

    /// Persist one agent event (same schema the extension posted).
    pub fn report(&self, kind: &str, msg: &str, data: Option<Value>) {
        let Some(store) = &self.store else { return };
        let event = jsscan_store::AgentEvent {
            id: 0,
            ts: String::new(),
            session_id: "ollama-loop".to_string(),
            kind: kind.to_string(),
            msg: truncate_chars(msg, 2000),
            data,
        };
        let _ = store.insert_agent_event(&event);
    }

    fn set_busy(&self, busy: bool) {
        if let Ok(mut guard) = self.busy.lock() {
            *guard = busy;
        }
        self.record_heartbeat();
    }

    fn push_history(&self, message: Value) {
        if let Ok(mut history) = self.history.lock() {
            history.push(message);
            while history.len() > MAX_HISTORY + 1 {
                // Keep index 0 (the system prompt); drop the oldest turn.
                history.remove(1);
            }
        }
    }

    fn history_snapshot(&self) -> Vec<Value> {
        self.history.lock().map(|history| history.clone()).unwrap_or_default()
    }

    /// One chat turn: loop until the model answers without tool calls (or
    /// the turn cap), running each call through gate + dispatch. Returns the
    /// final assistant text.
    pub fn chat(&self, user_text: &str, model: &str) -> Result<String, String> {
        // Serialise turns: the history vector is shared, and two chats running
        // at once would push each other's messages into one conversation.
        let _turn = self.begin_turn();
        let Some(store) = self.store.clone() else {
            return Err("no store configured".to_string());
        };
        self.set_busy(true);
        self.report("prompt", user_text, None);
        self.push_history(json!({"role": "user", "content": user_text}));
        let host = find_ollama_host()?;
        let mut final_text = String::new();
        let outcome = (|| -> Result<(), String> {
            for _turn in 0..MAX_TURNS {
                let body = json!({
                    "model": model,
                    "messages": self.history_snapshot(),
                    "tools": tool_schemas(),
                    "stream": false,
                    "options": {"temperature": 0},
                    "keep_alive": "30m"
                });
                let started = Instant::now();
                let reply = ollama_post(&host, "/api/chat", &body)?;
                let message = reply
                    .get("message")
                    .cloned()
                    .unwrap_or_else(|| json!({"role": "assistant", "content": ""}));
                let calls = message
                    .get("tool_calls")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if calls.is_empty() {
                    final_text = message
                        .get("content")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    self.push_history(message);
                    return Ok(());
                }
                self.push_history(message);
                for call in &calls {
                    let name = call
                        .get("function")
                        .and_then(|function| function.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let args = call
                        .get("function")
                        .and_then(|function| function.get("arguments"))
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let result_text = self.dispatch(&store, &name, &args, started);
                    self.push_history(json!({
                        "role": "tool",
                        "content": result_text,
                        "tool_name": name,
                    }));
                }
            }
            final_text = "Reached the turn limit (12 tool rounds) without settling. \
                          Ask again with a narrower question, or read the scan in the dashboard."
                .to_string();
            Ok(())
        })();
        self.set_busy(false);
        outcome?;
        Ok(final_text)
    }

    /// Gate + execute one tool call. The gate verdict classifies the
    /// outcome at the decision site: a refusal is a `block` event, an
    /// execution failure a `tool_err` — never guessed from error text.
    fn dispatch(&self, store: &Store, name: &str, args: &Value, _started: Instant) -> String {
        let started = Instant::now();
        let arg_summary = summarize_args(name, args);
        let (text, gate_blocked) = self.dispatch_inner(store, name, args);
        let ms = started.elapsed().as_millis() as i64;
        match &text {
            Ok(_) => self.report(
                "tool_ok",
                &format!("{name} ok ({arg_summary}) — {ms} ms"),
                Some(json!({"tool": name, "duration_ms": ms})),
            ),
            Err(reason) => {
                let first = reason.lines().next().unwrap_or(reason);
                if gate_blocked {
                    self.report(
                        "block",
                        &format!("{name} blocked — {first}"),
                        Some(json!({"tool": name})),
                    );
                } else {
                    self.report(
                        "tool_err",
                        &format!("{name} failed ({arg_summary}) — {ms} ms"),
                        Some(json!({"tool": name, "duration_ms": ms})),
                    );
                }
            }
        }
        text.unwrap_or_else(|reason| reason)
    }

    /// The gated execution itself. The bool marks a gate refusal (as
    /// opposed to an execution error) so the caller can log it correctly.
    fn dispatch_inner(
        &self,
        store: &Store,
        name: &str,
        args: &Value,
    ) -> (Result<String, String>, bool) {
        fn gated(decision: GateDecision) -> Result<(), (String, bool)> {
            match decision {
                GateDecision::Allow => Ok(()),
                GateDecision::Block(reason) => Err((reason, true)),
            }
        }
        let loaded = self.loaded_policy();
        let outcome: Result<String, (String, bool)> = (|| {
            match name {
                "jsscan_scans_list" => {
                    let loaded = loaded.as_ref().ok_or_else(|| {
                        (
                            "No triage policy loaded. Load the policy in the Agent view first — the gate fails closed."
                                .to_string(),
                            true,
                        )
                    })?;
                    gated(check_list_tool(Some(loaded), &self.policy_path))?;
                    tools::scans_list(store, loaded, args)
                        .map_err(|error| (error.to_string(), false))
                }
                "jsscan_vdp" => {
                    let domain = args.get("domain").and_then(Value::as_str).unwrap_or("");
                    gated(check_vdp_tool(loaded.as_ref(), &self.policy_path, domain))?;
                    let (text, _looked_up) =
                        self.vdp_text(store, domain).map_err(|error| (error, false))?;
                    Ok(text)
                }
                "jsscan_scan_start" => {
                    let domain = args.get("domain").and_then(Value::as_str).unwrap_or("");
                    let policy_url = args.get("policy_url").and_then(Value::as_str).unwrap_or("");
                    gated(check_scan_start(
                        loaded.as_ref(),
                        &self.policy_path,
                        domain,
                        policy_url,
                        self.armed(),
                    ))?;
                    self.start_scan(store, domain, policy_url)
                        .map_err(|error| (error, false))
                }
                "jsscan_scans_get"
                | "jsscan_findings"
                | "jsscan_secrets"
                | "jsscan_urls"
                | "jsscan_params"
                | "jsscan_evidence"
                | "jsscan_judge_secrets" => {
                    let id = args.get("id").and_then(Value::as_str).unwrap_or("");
                    let domain = jsscan_store::scan_domain(store, id).ok().flatten();
                    gated(check_scan_tool(
                        loaded.as_ref(),
                        &self.policy_path,
                        domain.as_deref(),
                    ))?;
                    match name {
                        "jsscan_scans_get" => tools::scans_get(store, id),
                        "jsscan_findings" => tools::findings(store, id, args),
                        "jsscan_secrets" => tools::secrets(store, id, args),
                        "jsscan_urls" => tools::urls(store, id, args),
                        "jsscan_params" => tools::params(store, id, args),
                        "jsscan_judge_secrets" => {
                            let host = find_ollama_host().map_err(|error| (error, false))?;
                            let model = jsscan_runner::judge::DEFAULT_JUDGE_MODEL;
                            let (judged, credential, publishable, noise) =
                                jsscan_runner::judge::judge_scan_secrets(store, id, model, &host)
                                    .map_err(|error| (error.to_string(), false))?;
                            Ok(format!(
                                "Judge ({model}) labelled {judged} residue candidate(s) on scan {id}: \
                                 {credential} credential, {publishable} publishable, {noise} noise. \
                                 Verdicts are proposals on the rows (Secrets-tab badges with reasons); \
                                 nothing is confirmed live until Verify Secrets runs. \
                                 {remaining} unjudged residue row(s) remain (100-row cap per call).",
                                remaining = jsscan_store::load_secrets(store, id)
                                    .map(|rows| rows
                                        .iter()
                                        .filter(|r| jsscan_runner::judge::is_residue(r))
                                        .count())
                                    .unwrap_or(0),
                            ))
                        }
                        _ => tools::evidence(store, id, args),
                    }
                    .map_err(|error| (error.to_string(), false))
                }
                other => Err((format!("unknown tool: {other}"), false)),
            }
        })();
        match outcome {
            Ok(text) => (Ok(text), false),
            Err((reason, blocked)) => (Err(reason), blocked),
        }
    }

    fn start_scan(&self, store: &Store, domain: &str, policy_url: &str) -> Result<String, String> {
        let domain = domain.trim().to_lowercase();
        let mut options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": domain})).map_err(|error| error.to_string())?;
        options.domain = domain.clone();
        options.live = true;
        options.auto_crawl = Some(true);
        options.unlimited = true;
        // Nuclei parked for now (see the Launch form): agent-started scans
        // skip the stage until its target/timeout budget is sane again.
        options.skip_nuclei = true;
        if !policy_url.trim().is_empty() {
            options.policy_url = policy_url.trim().to_string();
        }
        let id = format!("scan-{}", crate::app::next_id());
        store
            .create_scan(&id, &options)
            .map_err(|error| error.to_string())?;
        let queued = match &self.queue {
            Some(queue) => queue.submit(jsscan_runner::Job {
                scan_id: id.clone(),
                options: jsscan_runner::ScanOptions {
                    domain: domain.clone(),
                    enumerate: true,
                    live: true,
                    auth_headers: Vec::new(),
                    second_headers: Vec::new(),
                    archived_bundles: false,
                    workers: 0,
                    stall_pages: 0,
                    skip_live: false,
                    collect_evidence: false,
                    probe_resume: false,
                    unlimited: true,
                    max_requests: u64::MAX,
                },
                seeds: vec![format!("https://{domain}/")],
            }),
            None => false,
        };
        self.report(
            "scan_start",
            &format!("scan started: {id} ({domain})"),
            Some(json!({"id": id, "domain": domain, "policy_url": policy_url})),
        );
        let armed_left = self
            .armed_until
            .lock()
            .map(|until| ((*until - now_unix()) / 60).max(0))
            .unwrap_or(0);
        Ok(format!(
            "scan started: {id}  ({domain})  status {}\n\
             preset: live + auto-crawl + unlimited{}\n\
             scan-start window: ~{armed_left} min left — disarm from the Agent view.\n\
             \n\
             Before its first request the scan excludes hosts outside the published scope; \
             excluded hosts get zero traffic. Progress: jsscan_scans_get. \
             Stopping, resuming or rescanning stays with the operator.",
            if queued { "queued" } else { "queued (no worker)" },
            if policy_url.trim().is_empty() {
                String::new()
            } else {
                format!("; policy link applied: {policy_url}")
            }
        ))
    }

    /// Stored-first VDP read; a bounded live lookup when nothing is stored
    /// (the same fetch the HTTP handler uses).
    fn vdp_text(&self, store: &Store, domain: &str) -> Result<(String, bool), String> {
        let domain = crate::app::normalize_domain(domain);
        if domain.is_empty() {
            return Err("Missing domain — scope cannot be checked, gate fails closed.".to_string());
        }
        match store.get_vdp_record(&domain) {
            Ok(Some(record)) => {
                let parsed: jsscan_vdp::Record =
                    serde_json::from_slice(&record.record_json).map_err(|error| error.to_string())?;
                Ok((
                    tools::vdp_digest(&domain, &record.verdict, "stored", &parsed),
                    false,
                ))
            }
            Ok(None) => {
                let fetch = crate::app::vdp_session_fetch();
                let record = jsscan_vdp::live::lookup(
                    &fetch,
                    &domain,
                    &jsscan_vdp::live::LookupOptions {
                        dumps_dir: Some(self.dumps_dir.clone()),
                        probe: true,
                        ..jsscan_vdp::live::LookupOptions::default()
                    },
                );
                let verdict = record.verdict().to_string();
                let fetched_at = record.fetched_at.clone();
                if let Ok(body) = serde_json::to_value(&record) {
                    if let Ok(bytes) = serde_json::to_vec(&body) {
                        let _ = store.save_vdp_record(&domain, &verdict, &fetched_at, &bytes);
                    }
                }
                Ok((tools::vdp_digest(&domain, &verdict, "live", &record), true))
            }
            Err(error) => Err(error.to_string()),
        }
    }
}

fn summarize_args(_name: &str, args: &Value) -> String {
    let mut bits: Vec<String> = Vec::new();
    for key in ["id", "domain", "type", "status", "limit", "q"] {
        let Some(value) = args.get(key) else { continue };
        let text = match value {
            Value::String(text) => text.clone(),
            Value::Number(number) => number.to_string(),
            _ => continue,
        };
        if text.is_empty() {
            continue;
        }
        let text = if key == "id" {
            text.chars().take(8).collect::<String>()
        } else {
            truncate_chars(&text, 60)
        };
        bits.push(format!("{key}={text}"));
    }
    bits.join(", ")
}

pub(crate) fn truncate_chars(text: &str, max: usize) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    if chars.len() <= max {
        return text.to_string();
    }
    chars.truncate(max);
    let mut out: String = chars.into_iter().collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gateway_hex_is_read_little_endian() {
        assert_eq!(hex_to_ipv4("0100A8C0"), "192.168.0.1");
        assert_eq!(hex_to_ipv4("00000000"), "0.0.0.0");
        assert_eq!(hex_to_ipv4("nothex"), "");
    }

    #[test]
    fn loopback_is_always_a_candidate() {
        assert!(host_candidates().contains(&"127.0.0.1".to_string()));
    }

    #[test]
    fn chunked_bodies_decode() {
        let body = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_or_plain(body), "hello world");
        assert_eq!(decode_chunked_or_plain("plain"), "plain");
    }

    #[test]
    fn tool_schemas_carry_all_ten_tools() {
        let schemas = tool_schemas();
        let names: Vec<&str> = schemas
            .as_array()
            .expect("array")
            .iter()
            .filter_map(|tool| tool["function"]["name"].as_str())
            .collect();
        assert_eq!(names.len(), 10, "{names:?}");
        assert!(names.contains(&"jsscan_scan_start"));
        assert!(names.contains(&"jsscan_vdp"));
        assert!(names.contains(&"jsscan_judge_secrets"));
    }

    #[test]
    fn a_second_chat_turn_waits_for_the_first() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = jsscan_core::testtemp::TestDir::new();
        let runtime = AgentRuntime::new(
            None,
            None,
            dir.path().join("policy.md"),
            String::new(),
            crate::agent::shared(),
        );
        let first = runtime.begin_turn();
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&done);
        let second_runtime = std::sync::Arc::clone(&runtime);
        let handle = std::thread::spawn(move || {
            let _second = second_runtime.begin_turn();
            flag.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!done.load(Ordering::SeqCst), "the second turn must wait");
        drop(first);
        handle.join().expect("join");
        assert!(done.load(Ordering::SeqCst));
    }

    #[test]
    fn a_blocked_tool_reports_a_block_event() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let runtime = AgentRuntime::new(
            Some(store.clone()),
            None,
            dir.path().join("policy.md"),
            dir.path().display().to_string(),
            crate::agent::shared(),
        );
        // No policy loaded: the gate must refuse before any store read.
        let text = runtime.dispatch(&store, "jsscan_scans_get", &json!({"id": "s1"}), Instant::now());
        assert!(text.contains("No triage policy loaded"), "{text}");
        let events = store.list_agent_events(10).expect("events");
        assert!(
            events.iter().any(|event| event.kind == "block"),
            "a refusal must be logged: {events:?}"
        );
    }
}

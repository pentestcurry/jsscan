//! The Pi RPC supervisor.
//!
//! Ported from `cmd/serve/pi_supervisor.go`. One long-lived `pi --mode rpc`
//! subprocess is kept alive so the Agent view works without a terminal. stdout
//! is protocol only and is drained continuously; the log keeps a bounded
//! summary and never message content, which can carry verbatim credentials.
//!
//! The extension supplies the heartbeat; the supervisor only spawns when no
//! fresh heartbeat exists, so an operator-run interactive Pi is never
//! duplicated. Auto-policy re-acks the operator-owned policy file when it
//! appears or changes; that is the only prompt this ever sends.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::agent::SharedAgentState;

const TICK: Duration = Duration::from_secs(5);
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);
const STOP_WAIT: Duration = Duration::from_secs(8);
const WARN_AFTER: Duration = Duration::from_secs(90);

/// The CLI flags that control the supervisor.
#[derive(Debug, Clone, Default)]
pub struct PiOptions {
    pub autostart: bool,
    pub auto_policy: bool,
    pub bin: String,
    pub model: String,
    pub log_path: String,
}

/// The resolved runtime configuration.
#[derive(Debug, Clone)]
pub struct PiSupervisorConfig {
    pub bin: String,
    pub api_base: String,
    pub cwd: PathBuf,
    pub policy_path: String,
    pub log_path: String,
    pub model: String,
    pub auto_policy: bool,
}

struct Inner {
    cmd_pid: Option<u32>,
    stdin: Option<ChildStdin>,
    started: Instant,
    failures: u32,
    next_try: Option<Instant>,
    last_sent: String,
    last_sent_at: Option<Instant>,
    warned: bool,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            cmd_pid: None,
            stdin: None,
            started: Instant::now(),
            failures: 0,
            next_try: None,
            last_sent: String::new(),
            last_sent_at: None,
            warned: false,
        }
    }
}

pub struct PiSupervisor {
    agent: SharedAgentState,
    bin: String,
    api_base: String,
    cwd: PathBuf,
    policy_path: String,
    model: Mutex<String>,
    auto_policy: bool,
    log: Arc<PiLogWriter>,
    inner: Mutex<Inner>,
    stop: AtomicBool,
    started: AtomicBool,
    done_rx: Mutex<Receiver<()>>,
    done_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl PiSupervisor {
    pub fn new(config: PiSupervisorConfig, agent: SharedAgentState) -> Self {
        let log = Arc::new(PiLogWriter::open(&config.log_path));
        let (done_tx, done_rx) = channel();
        Self {
            agent,
            bin: config.bin,
            api_base: config.api_base,
            cwd: config.cwd,
            policy_path: config.policy_path,
            model: Mutex::new(config.model),
            auto_policy: config.auto_policy,
            log,
            inner: Mutex::new(Inner::default()),
            stop: AtomicBool::new(false),
            started: AtomicBool::new(false),
            done_rx: Mutex::new(done_rx),
            done_tx: Mutex::new(Some(done_tx)),
        }
    }

    /// Launch the supervision loop. Calling twice is a no-op.
    pub fn start(self: &Arc<Self>) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let supervisor = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("pi-supervisor".to_string())
            .spawn(move || supervisor.loop_once());
    }

    fn current_model(&self) -> String {
        self.model
            .lock()
            .map(|model| model.clone())
            .unwrap_or_default()
    }

    /// Close stdin (the orderly-shutdown signal), then kill the process group if
    /// the session has not exited.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.shutdown();
        let received = self
            .done_rx
            .lock()
            .map(|receiver| receiver.recv_timeout(STOP_WAIT))
            .unwrap_or(Err(RecvTimeoutError::Disconnected));
        if received.is_err() {
            self.kill_running();
        }
    }

    fn loop_once(self: &Arc<Self>) {
        self.ensure();
        self.maybe_reload_policy();
        loop {
            let mut waited = Duration::ZERO;
            while waited < TICK && !self.stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(100));
                waited += Duration::from_millis(100);
            }
            if self.stop.load(Ordering::SeqCst) {
                self.shutdown();
                if let Ok(sender) = self.done_tx.lock() {
                    if let Some(sender) = sender.as_ref() {
                        let _ = sender.send(());
                    }
                }
                return;
            }
            self.ensure();
            self.maybe_reload_policy();
        }
    }

    fn ensure(self: &Arc<Self>) {
        if self.stop.load(Ordering::SeqCst) {
            return;
        }

        let (running, warned) = {
            let inner = self.lock_inner();
            (inner.cmd_pid.is_some(), inner.warned)
        };
        if running {
            let started = self.lock_inner().started;
            let since = started.elapsed();
            if !warned && since > WARN_AFTER && !self.connected() {
                let pid = {
                    let mut inner = self.lock_inner();
                    inner.warned = true;
                    inner.cmd_pid
                };
                if let Some(pid) = pid {
                    eprintln!(
                        "pi-supervisor: Pi pid {pid} has been running for {}s with no heartbeat — is the extension loading? (project trust is supplied by --approve)",
                        since.as_secs()
                    );
                }
            }
            return;
        }
        if let Some(next_try) = self.lock_inner().next_try {
            if Instant::now() < next_try {
                return;
            }
        }
        if self.connected() {
            return;
        }
        if let Err(error) = self.spawn() {
            let delay = {
                let mut inner = self.lock_inner();
                let delay = backoff(inner.failures);
                inner.failures = (inner.failures + 1).min(6);
                inner.next_try = Some(Instant::now() + delay);
                delay
            };
            eprintln!(
                "pi-supervisor: start failed: {error} (retry in {}s)",
                delay.as_secs()
            );
        }
    }

    fn spawn(self: &Arc<Self>) -> Result<(), String> {
        let model = self.current_model();
        let mut command = Command::new(&self.bin);
        command
            .args(["--mode", "rpc", "--no-session", "--approve"])
            .current_dir(&self.cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("JSSCAN_API")
            .env_remove("JSSCAN_POLICY")
            .env("JSSCAN_API", &self.api_base)
            .env("JSSCAN_POLICY", &self.policy_path);
        if !model.is_empty() {
            command.arg("--model").arg(&model);
        }
        if std::env::var_os("JSSCAN_AGENT_LOG").is_none() {
            command.env("JSSCAN_AGENT_LOG", "1");
        }
        if let Some((name, key)) = key_env(&model) {
            command.env(name, key);
        }
        configure_process(&mut command);

        let mut child = command
            .spawn()
            .map_err(|error| format!("spawn {}: {error}", self.bin))?;
        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            return Err("Pi has no stdin pipe".to_string());
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            return Err("Pi has no stdout pipe".to_string());
        };
        let Some(stderr) = child.stderr.take() else {
            let _ = child.kill();
            return Err("Pi has no stderr pipe".to_string());
        };
        let pid = child.id();
        {
            let mut inner = self.lock_inner();
            inner.cmd_pid = Some(pid);
            inner.stdin = Some(stdin);
            inner.started = Instant::now();
            inner.warned = false;
        }

        eprintln!(
            "pi-supervisor: started {} --mode rpc (pid {pid}, cwd {})",
            self.bin,
            self.cwd.display()
        );

        let log = Arc::clone(&self.log);
        let _ = std::thread::Builder::new()
            .name(format!("pi-out-{pid}"))
            .spawn(move || drain(stdout, true, log));
        let log = Arc::clone(&self.log);
        let _ = std::thread::Builder::new()
            .name(format!("pi-err-{pid}"))
            .spawn(move || drain(stderr, false, log));

        let supervisor = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name(format!("pi-wait-{pid}"))
            .spawn(move || supervisor.wait_finished(pid, &mut child));
        Ok(())
    }

    fn wait_finished(&self, pid: u32, child: &mut Child) {
        let status = child.wait();
        let mut inner = self.lock_inner();
        if inner.cmd_pid == Some(pid) {
            inner.cmd_pid = None;
            inner.stdin = None;
        }
        let run_for = inner.started.elapsed();
        if run_for > Duration::from_secs(60) {
            inner.failures = 0;
        }
        let delay = backoff(inner.failures);
        inner.failures = (inner.failures + 1).min(6);
        inner.next_try = Some(Instant::now() + delay);
        drop(inner);

        if self.stop.load(Ordering::SeqCst) {
            eprintln!("pi-supervisor: Pi stopped after {}s", run_for.as_secs());
            return;
        }
        let detail = match status {
            Ok(status) => format!("{status}"),
            Err(error) => error.to_string(),
        };
        eprintln!(
            "pi-supervisor: Pi exited after {}s: {detail} (retry in {}s)",
            run_for.as_secs(),
            delay.as_secs()
        );
    }

    fn running_pid(&self) -> Option<u32> {
        self.lock_inner().cmd_pid
    }

    fn connected(&self) -> bool {
        let Ok(state) = self.agent.lock() else {
            return false;
        };
        state.connected(Instant::now())
    }

    fn policy_hash(&self) -> String {
        self.agent
            .lock()
            .map(|state| state.policy_hash())
            .unwrap_or_default()
    }

    fn maybe_reload_policy(&self) {
        if !self.auto_policy || self.policy_path.is_empty() || !self.connected() {
            return;
        }
        let Ok(data) = std::fs::read(&self.policy_path) else {
            return;
        };
        let digest = Sha256::digest(&data);
        let hash: String = format!("{digest:x}").chars().take(12).collect();
        if self.policy_hash() == hash {
            return;
        }

        let now = Instant::now();
        {
            let mut inner = self.lock_inner();
            if inner.stdin.is_none() {
                return;
            }
            if inner
                .last_sent_at
                .is_some_and(|sent| now.duration_since(sent) < Duration::from_secs(10))
            {
                return;
            }
            if inner.last_sent == hash
                && inner
                    .last_sent_at
                    .is_some_and(|sent| now.duration_since(sent) < Duration::from_secs(60))
            {
                return;
            }
            inner.last_sent = hash.clone();
            inner.last_sent_at = Some(now);
        }

        let message = json!({
            "id": format!("policy-{}", now_nanos()),
            "type": "prompt",
            "message": "/jsscan-policy",
        });
        match self.send(&message) {
            Ok(()) => eprintln!(
                "pi-supervisor: asked Pi to load policy {hash} ({})",
                self.policy_path
            ),
            Err(error) => eprintln!("pi-supervisor: policy re-ack failed: {error}"),
        }
    }

    fn send(&self, value: &Value) -> Result<(), String> {
        let mut line = serde_json::to_vec(value).map_err(|error| error.to_string())?;
        line.push(b'\n');
        let mut inner = self.lock_inner();
        let Some(stdin) = inner.stdin.as_mut() else {
            return Err("no running session".to_string());
        };
        stdin.write_all(&line).map_err(|error| error.to_string())
    }

    /// Replace the running session with one on a different model. A session
    /// holds its model from the moment it starts, so a switch needs a new one.
    pub fn restart_with_model(&self, model: &str) -> bool {
        if model.is_empty() {
            return false;
        }
        if let Ok(mut current) = self.model.lock() {
            *current = model.to_string();
        }
        if self.running_pid().is_none() {
            return false;
        }
        eprintln!("pi-supervisor: restarting Pi on model {model}");
        self.shutdown();
        let mut inner = self.lock_inner();
        inner.cmd_pid = None;
        inner.stdin = None;
        inner.failures = 0;
        inner.next_try = None;
        true
    }

    fn shutdown(&self) {
        let (stdin, pid) = {
            let mut inner = self.lock_inner();
            (inner.stdin.take(), inner.cmd_pid)
        };
        drop(stdin);

        let deadline = Instant::now() + SHUTDOWN_WAIT;
        while Instant::now() < deadline {
            if self.running_pid().is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if let Some(pid) = pid {
            eprintln!(
                "pi-supervisor: Pi did not exit after stdin close; killing its process group"
            );
            kill_group(pid);
        }
    }

    fn kill_running(&self) {
        if let Some(pid) = self.running_pid() {
            kill_group(pid);
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn backoff(failures: u32) -> Duration {
    let mut delay = Duration::from_secs(5);
    for _ in 0..failures {
        if delay >= Duration::from_secs(60) {
            break;
        }
        delay *= 2;
    }
    delay.min(Duration::from_secs(60))
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

fn drain<R: std::io::Read>(reader: R, summarize: bool, log: Arc<PiLogWriter>) {
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = match reader.read_until(b'\n', &mut line) {
            Ok(read) => read,
            Err(error) => {
                log.line(&format!("stdout read error: {error}"));
                return;
            }
        };
        if read == 0 {
            return;
        }
        let text = String::from_utf8_lossy(&line)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if !summarize {
            log.line(&format!("stderr: {text}"));
            continue;
        }
        let summary = summarize_pi_line(&text);
        if !summary.is_empty() {
            log.line(&summary);
        }
    }
}

/// Keep the log useful without copying message content.
pub fn summarize_pi_line(line: &str) -> String {
    let Ok(record) = serde_json::from_str::<Value>(line) else {
        return format!("raw: {}", trim_chars(line, 240));
    };
    let kind = record
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if kind.is_empty() {
        return format!("raw: {}", trim_chars(line, 240));
    }
    match kind {
        "response" => {
            let command = record
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let success = record
                .get("success")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut out = format!("response command={command} success={success}");
            if let Some(error) = record.get("error").and_then(Value::as_str) {
                if !error.is_empty() {
                    out.push_str(" error=");
                    out.push_str(&trim_chars(error, 300));
                }
            }
            out
        }
        "message_update" | "message_start" | "message_end" | "turn_start" | "turn_end" => {
            String::new()
        }
        "agent_start"
        | "agent_end"
        | "agent_settled"
        | "session_start"
        | "session_shutdown"
        | "tool_execution_start"
        | "tool_execution_end"
        | "compaction_start"
        | "compaction_end"
        | "retry_start"
        | "retry_end" => {
            let mut out = format!("event {kind}");
            if let Some(tool) = record.get("toolName").and_then(Value::as_str) {
                if !tool.is_empty() {
                    out.push_str(" tool=");
                    out.push_str(tool);
                }
            }
            if record.get("isError").and_then(Value::as_bool) == Some(true) {
                out.push_str(" error=true");
            }
            out
        }
        other => format!("event {other}"),
    }
}

fn trim_chars(value: &str, max: usize) -> String {
    let mut chars: Vec<char> = value.chars().collect();
    if chars.len() <= max {
        return value.to_string();
    }
    chars.truncate(max);
    chars.into_iter().collect()
}

/// The environment variable Pi reads a provider's key from.
fn key_env(model: &str) -> Option<(String, String)> {
    let provider = model
        .find(['/', ':'])
        .filter(|index| *index > 0)
        .map(|index| &model[..index])
        .unwrap_or(model);
    if provider.is_empty() || !model.contains('/') {
        return None;
    }
    let dir = jsscan_pimodel::dir().ok()?;
    let key = jsscan_pimodel::key(&dir, provider)?;
    if key.is_empty() {
        return None;
    }
    Some((jsscan_pimodel::env_var_for(provider), key))
}

/// Prefer the repo-local install; an explicit flag wins.
pub fn resolve_pi_bin(explicit: &str, cwd: &Path) -> String {
    if !explicit.trim().is_empty() {
        return explicit.trim().to_string();
    }
    let names: &[&str] = if cfg!(windows) {
        &["pi.cmd", "pi.exe"]
    } else {
        &["pi"]
    };
    for name in names {
        let path = cwd
            .join(".pi-runtime")
            .join("node_modules")
            .join(".bin")
            .join(name);
        if path.is_file() {
            return path.display().to_string();
        }
    }
    "pi".to_string()
}

fn configure_process(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = command;
}

fn kill_group(pid: u32) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-9", &format!("-{pid}")])
            .status();
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .status();
    }
    let _ = pid;
}

/// Serialises the summary lines and Pi's stderr into one bounded file.
pub struct PiLogWriter {
    writer: Mutex<Box<dyn Write + Send>>,
}

impl PiLogWriter {
    fn open(path: &str) -> Self {
        if path.is_empty() {
            return Self {
                writer: Mutex::new(Box::new(std::io::stderr())),
            };
        }
        let file_path = PathBuf::from(path);
        if let Some(parent) = file_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::metadata(&file_path)
            .map(|metadata| metadata.len() > 10 * 1024 * 1024)
            .unwrap_or(false)
        {
            let _ = std::fs::rename(&file_path, format!("{path}.1"));
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&file_path) {
            Ok(file) => Self {
                writer: Mutex::new(Box::new(file)),
            },
            Err(_) => Self {
                writer: Mutex::new(Box::new(std::io::stderr())),
            },
        }
    }

    fn line(&self, message: &str) {
        if let Ok(mut writer) = self.writer.lock() {
            let _ = writeln!(writer, "{message}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    #[test]
    fn backoff_doubles_and_stops_at_a_minute() {
        assert_eq!(backoff(0), Duration::from_secs(5));
        assert_eq!(backoff(1), Duration::from_secs(10));
        assert_eq!(backoff(2), Duration::from_secs(20));
        assert_eq!(backoff(3), Duration::from_secs(40));
        assert_eq!(backoff(4), Duration::from_secs(60));
        assert_eq!(backoff(9), Duration::from_secs(60));
    }

    #[test]
    fn message_content_is_never_copied_to_the_log() {
        assert_eq!(
            summarize_pi_line(r#"{"type":"message_update","delta":"sk-live-secret"}"#),
            ""
        );
        assert_eq!(summarize_pi_line(r#"{"type":"turn_start"}"#), "");
    }

    #[test]
    fn responses_and_events_are_summarised() {
        assert_eq!(
            summarize_pi_line(r#"{"type":"response","command":"get_state","success":true}"#),
            "response command=get_state success=true"
        );
        assert_eq!(
            summarize_pi_line(r#"{"type":"tool_execution_end","toolName":"scan","isError":true}"#),
            "event tool_execution_end tool=scan error=true"
        );
        assert!(summarize_pi_line("not json").starts_with("raw: "));
    }

    #[test]
    fn the_repo_local_binary_is_preferred() {
        let dir = TestDir::new();
        let bin = dir
            .path()
            .join(".pi-runtime")
            .join("node_modules")
            .join(".bin");
        std::fs::create_dir_all(&bin).expect("mkdir");
        let name = if cfg!(windows) { "pi.cmd" } else { "pi" };
        std::fs::write(bin.join(name), b"#!/bin/sh\n").expect("write");
        let resolved = resolve_pi_bin("", dir.path());
        assert!(resolved.ends_with(name), "{resolved}");
        assert_eq!(resolve_pi_bin("/custom/pi", dir.path()), "/custom/pi");
    }

    #[test]
    fn a_provider_key_is_read_from_the_agent_directory() {
        let dir = TestDir::new();
        std::fs::write(
            dir.path().join("auth.json"),
            br#"{"openrouter":{"apiKey":"sk-or-test"}}"#,
        )
        .expect("write");
        let previous = std::env::var_os("PI_AGENT_DIR");
        std::env::set_var("PI_AGENT_DIR", dir.path());
        let key = key_env("openrouter/meta-llama/llama:free");
        match previous {
            Some(value) => std::env::set_var("PI_AGENT_DIR", value),
            None => std::env::remove_var("PI_AGENT_DIR"),
        }
        assert_eq!(
            key,
            Some(("OPENROUTER_API_KEY".to_string(), "sk-or-test".to_string()))
        );
    }

    #[test]
    fn a_model_without_a_provider_prefix_needs_no_environment_key() {
        assert_eq!(key_env("llama3"), None);
    }
}

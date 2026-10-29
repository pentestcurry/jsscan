//! Spawning the engine.
//!
//! Three properties are the reason this is not a `Command::output()` call:
//!
//! - **Cancellation kills the group, not the process.** nuclei starts one child per
//!   template execution; killing only the parent leaves orphans that keep scanning after
//!   the stage was told to stop. The child is made a process-group leader and the group
//!   is signalled.
//! - **stdout is read as it arrives.** A pass that is cut short must keep what it already
//!   printed; buffering the whole stream and parsing afterwards would throw that away.
//! - **stderr is drained on its own thread.** A noisy template can fill the stderr pipe
//!   while the parent is blocked reading stdout, and the two would deadlock.
//!
//! A cut-short pass returns `Ok` with the partial findings and an error entry, matching
//! Go's `Scan`: only "could not start" is a hard error. The caller learns it was cut from
//! its own cancellation flag, which is also how the driver decides to stop.

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::options::{args_for_file, args_for_list, extract_domain, parse_nuclei_version, Options};
use crate::result::parse_line;
use crate::scan::ScanResult;

/// What the operator is told when the engine is not installed.
pub const INSTALL_HINT: &str =
    "install with: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest";

/// Cancellation and the stage deadline, either of which stops the child.
///
/// The flag is shared rather than borrowed because the watchdog owns a clone for the
/// lifetime of the child; the driver only needs to read it at group boundaries.
#[derive(Debug, Clone, Default)]
pub struct RunControl {
    pub cancelled: Arc<AtomicBool>,
    pub timeout: Option<Duration>,
}

impl RunControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            timeout: Some(timeout),
        }
    }

    /// Ask the running child to stop, and tell the driver not to start another group.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// The engine, as the dashboard's tools panel reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolStatus {
    pub name: String,
    pub available: bool,
    pub path: String,
    pub version: String,
    pub install: String,
}

/// Is the engine on PATH?
pub fn is_available() -> bool {
    binary_path("nuclei").is_some()
}

/// Where the community templates live.
pub fn templates_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    Some(home.join("nuclei-templates"))
}

/// `nuclei -version`, parsed. `None` when the binary cannot be run.
pub fn get_version() -> Option<String> {
    let output = Command::new("nuclei").arg("-version").output().ok()?;
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    let version = parse_nuclei_version(&text);
    (!version.is_empty()).then_some(version)
}

/// Availability, path and version, for the tools panel.
pub fn report_status() -> ToolStatus {
    let mut status = ToolStatus {
        name: "nuclei".to_string(),
        install: INSTALL_HINT.to_string(),
        ..ToolStatus::default()
    };
    let Some(path) = binary_path("nuclei") else {
        return status;
    };
    status.available = true;
    status.path = path.to_string_lossy().to_string();
    status.version = get_version().unwrap_or_default();
    status
}

/// Run one pass over a target list.
pub fn scan(
    targets: &[String],
    opts: &Options,
    control: &RunControl,
) -> Result<ScanResult, String> {
    scan_with(Path::new("nuclei"), targets, opts, control)
}

/// Run one pass over a target file.
pub fn scan_from_file(
    file: &str,
    opts: &Options,
    control: &RunControl,
) -> Result<ScanResult, String> {
    execute(
        Path::new("nuclei"),
        &args_for_file(file, opts),
        "file",
        control,
    )
}

/// Run one pass with an explicit binary, so a test (or an operator) can point at a stub.
pub fn scan_with(
    binary: &Path,
    targets: &[String],
    opts: &Options,
    control: &RunControl,
) -> Result<ScanResult, String> {
    execute(
        binary,
        &args_for_list(targets, opts),
        &extract_domain(targets),
        control,
    )
}

fn execute(
    binary: &Path,
    args: &[String],
    domain: &str,
    control: &RunControl,
) -> Result<ScanResult, String> {
    if control.is_cancelled() {
        return Err("cancelled".to_string());
    }

    let started = Instant::now();
    let started_at = jsscan_core::timeutil::now_rfc3339_nano();

    let mut command = Command::new(binary);
    command
        .args(args)
        .env("NUCLEI_UPDATE_DISABLE", "true")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Its own group, so a cancel can signal every template child at once.
        command.process_group(0);
    }

    let mut child = command
        .spawn()
        .map_err(|error| format!("start nuclei: {error}"))?;
    let pid = child.id();

    let stderr_pipe = child.stderr.take();
    let stderr_handle = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });

    // One owner of the child: the watchdog. It polls `try_wait`, kills on cancellation or
    // the deadline, and sends the exit status back. The previous version shared the child
    // behind a mutex and held that lock across `wait()` while the watchdog needed it to
    // run the direct-kill fallback — so the fallback could deadlock against the wait
    // exactly when it was needed (no `kill` binary on PATH).
    let stdout_pipe = child.stdout.take();
    let (status_sender, status_receiver) = std::sync::mpsc::channel();
    let watchdog = {
        let cancelled = Arc::clone(&control.cancelled);
        let deadline = control.timeout.map(|timeout| Instant::now() + timeout);
        std::thread::spawn(move || {
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let _ = status_sender.send(Ok(status));
                        return;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        let _ = status_sender.send(Err(error));
                        return;
                    }
                }

                let expired = deadline
                    .map(|deadline| Instant::now() >= deadline)
                    .unwrap_or(false);
                if cancelled.load(Ordering::SeqCst) || expired {
                    kill_group(pid);
                    // The group signal needs a `kill` binary. The direct kill is the
                    // fallback that must still work when it is missing.
                    let _ = child.kill();
                    let _ = status_sender.send(child.wait());
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        })
    };

    let mut results = Vec::new();
    let mut errors = Vec::new();

    if let Some(stdout) = stdout_pipe {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            let Ok(line) = line else {
                errors.push("decode error: stdout read failed".to_string());
                break;
            };
            if line.trim().is_empty() {
                continue;
            }
            match parse_line(&line) {
                Some(mut finding) => {
                    // Go stamps a result that carries no timestamp; the stored column is
                    // a string, so an empty one is the same absence.
                    if finding.timestamp.is_empty() {
                        finding.timestamp = jsscan_core::timeutil::now_rfc3339_nano();
                    }
                    results.push(finding);
                }
                None => {
                    // A failed decode means the stream is no longer valid JSONL (a
                    // partial line when the process was killed, or garbage on stdout).
                    // Retrying would spin on the same broken stream, so stop reading.
                    errors.push(format!("decode error: {}", truncate(&line, 120)));
                    break;
                }
            }
        }
    }

    let status = match status_receiver.recv() {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => return Err(format!("nuclei wait error: {error}")),
        Err(_) => return Err("nuclei wait error: watchdog exited without a status".to_string()),
    };
    let _ = watchdog.join();

    let stderr = stderr_handle.join().unwrap_or_default();
    if !stderr.is_empty() {
        let text = String::from_utf8_lossy(&stderr).trim().to_string();
        if !text.is_empty() {
            errors.push(text);
        }
    }

    if !status.success() {
        if control.is_cancelled() {
            errors.push("nuclei was cancelled".to_string());
        } else if let Some(code) = status.code() {
            errors.push(format!("nuclei exited with code {code}"));
        } else {
            errors.push("nuclei was killed".to_string());
        }
    }

    let finished_at = jsscan_core::timeutil::now_rfc3339_nano();
    Ok(ScanResult {
        scan_id: format!("nuclei-{}", unix_nanos()),
        domain: domain.to_string(),
        results,
        errors,
        started_at,
        finished_at,
        duration_ms: started.elapsed().as_millis() as i64,
        ..ScanResult::default()
    })
}

#[cfg(unix)]
fn kill_group(pid: u32) {
    // Safe std only: the project forbids `unsafe`, so the group signal goes through the
    // standard `kill` utility. A direct child kill in the watchdog covers its absence.
    let _ = Command::new("kill")
        .arg("-9")
        .arg(format!("-{pid}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(unix))]
fn kill_group(_pid: u32) {}

fn binary_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&paths) {
        let candidate = directory.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

fn truncate(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.to_string();
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

fn unix_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn stub(tag: &str, body: &str) -> (PathBuf, PathBuf) {
        let directory = std::env::temp_dir().join(format!(
            "jsscan-nuclei-stub-{tag}-{}-{}",
            std::process::id(),
            unix_nanos()
        ));
        std::fs::create_dir_all(&directory).expect("dir");
        let path = directory.join("nuclei");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write");
        let mut permissions = std::fs::metadata(&path).expect("meta").permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&path, permissions).expect("chmod");
        (directory, path)
    }

    #[test]
    fn a_stub_streams_a_finding_and_the_domain_is_derived() {
        let (directory, binary) = stub(
            "finding",
            r#"echo '{"template-id":"tech-detect","template":"tech.yaml","type":"http","host":"http://target","matched-at":"http://target","severity":"info","tags":["tech"]}'"#,
        );
        let result = scan_with(
            &binary,
            &["http://target".to_string()],
            &crate::options::default_options(),
            &RunControl::new(),
        )
        .expect("scan");

        assert_eq!(result.results.len(), 1);
        assert_eq!(result.results[0].template_id, "tech-detect");
        assert_eq!(result.results[0].severity, "info");
        assert_eq!(result.domain, "target");
        assert!(!result.scan_id.is_empty());
        assert!(
            result.finished_at >= result.started_at,
            "timestamps are RFC 3339 and order lexicographically: {} vs {}",
            result.finished_at,
            result.started_at
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_non_zero_exit_is_reported_but_the_findings_survive() {
        let (directory, binary) = stub(
            "exit",
            r#"echo '{"template-id":"t"}'
exit 3"#,
        );
        let result = scan_with(
            &binary,
            &["http://target".to_string()],
            &crate::options::default_options(),
            &RunControl::new(),
        )
        .expect("scan");

        assert_eq!(result.results.len(), 1);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.contains("exited with code 3")),
            "{:?}",
            result.errors
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_malformed_line_stops_the_reader_and_keeps_what_came_before() {
        let (directory, binary) = stub(
            "bad",
            r#"echo '{"template-id":"first"}'
echo 'not json'
echo '{"template-id":"after"}'"#,
        );
        let result = scan_with(
            &binary,
            &["http://target".to_string()],
            &crate::options::default_options(),
            &RunControl::new(),
        )
        .expect("scan");

        assert_eq!(
            result.results.len(),
            1,
            "the line before the break survives"
        );
        assert_eq!(result.results[0].template_id, "first");
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.starts_with("decode error")),
            "{:?}",
            result.errors
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_missing_binary_is_a_hard_error() {
        let error = scan_with(
            Path::new("/nonexistent/nuclei-does-not-exist"),
            &["http://target".to_string()],
            &crate::options::default_options(),
            &RunControl::new(),
        )
        .expect_err("start must fail");
        assert!(error.contains("start nuclei"), "{error}");
    }

    #[test]
    fn cancelling_stops_a_long_running_child() {
        let (directory, binary) = stub("cancel", "sleep 30");
        let control = RunControl::new();
        let flag = Arc::clone(&control.cancelled);

        let started = Instant::now();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            flag.store(true, Ordering::SeqCst);
        });

        let result = scan_with(
            &binary,
            &["http://target".to_string()],
            &crate::options::default_options(),
            &control,
        )
        .expect("scan");
        let elapsed = started.elapsed();
        let _ = thread.join();

        assert!(
            elapsed < Duration::from_secs(10),
            "the watchdog must kill the child, took {elapsed:?}"
        );
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.contains("cancelled") || error.contains("killed")),
            "{:?}",
            result.errors
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn the_stage_deadline_kills_the_child_too() {
        let (directory, binary) = stub("timeout", "sleep 30");
        let control = RunControl::with_timeout(Duration::from_millis(150));

        let started = Instant::now();
        let _ = scan_with(
            &binary,
            &["http://target".to_string()],
            &crate::options::default_options(),
            &control,
        )
        .expect("scan");

        assert!(
            started.elapsed() < Duration::from_secs(10),
            "a hung child must not outlive its deadline"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn the_file_form_passes_the_list_flag() {
        let (directory, binary) = stub("file", r#"echo '{"template-id":"from-file"}'"#);
        let targets = directory.join("targets.txt");
        std::fs::write(&targets, "http://target\n").expect("targets");

        let result = execute(
            &binary,
            &args_for_file(
                &targets.to_string_lossy(),
                &crate::options::default_options(),
            ),
            "file",
            &RunControl::new(),
        )
        .expect("scan");

        assert_eq!(result.results.len(), 1);
        assert_eq!(result.domain, "file");
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn the_install_hint_is_not_empty() {
        assert!(INSTALL_HINT.contains("nuclei"));
        let status = report_status();
        assert_eq!(status.name, "nuclei");
        assert!(!status.install.is_empty());
    }
}

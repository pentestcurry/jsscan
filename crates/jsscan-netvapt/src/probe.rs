//! Running the raw-socket helper and reading its stream.
//!
//! Ported from the process half of `internal/netvapt`. The helper is a separate binary for
//! one reason: raw sockets need the kernel's permission, and the server must not hold it.
//! The parent owns the budget — a probe that outlives its derived time is killed, and a
//! killed probe writes no `done` event, so the run ends as cancelled rather than empty.

use std::fmt;
use std::io::BufReader;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use crate::{binary_path, decode_events, DecodeError, Options, ScanResult};

/// What the helper produced, and whether it was cut short.
#[derive(Debug, Clone, Default)]
pub struct ProbeOutcome {
    pub result: ScanResult,
    pub timed_out: bool,
    /// Killed at the operator's request (delete-while-running), not by the budget.
    pub cancelled: bool,
}

/// Why a probe did not produce a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeFailure {
    Missing(String),
    Permission(String),
    Helper(String),
}

impl fmt::Display for ProbeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProbeFailure::Missing(message)
            | ProbeFailure::Permission(message)
            | ProbeFailure::Helper(message) => f.write_str(message),
        }
    }
}

/// The whole run's budget, derived rather than fixed.
///
/// On-link a /24 costs one ARP per address, but a routed /24 costs one SYN per address per
/// port, so the probe time scales with hosts × ports ÷ rate. The 45% covers the pacer's
/// jitter plus the helper's retry and recheck passes; the 60 seconds are setup and teardown.
pub fn budget(opts: &Options) -> Duration {
    let counted = crate::host_count(&opts.cidr);
    let hosts = if counted <= 0 { 1.0 } else { counted as f64 };
    let ports = if opts.ports.is_empty() {
        11.0
    } else {
        opts.ports.len() as f64
    };
    let rate = if opts.rate_pps <= 0.0 {
        50.0
    } else {
        opts.rate_pps
    };
    let probe_seconds = hosts * ports / rate;
    let passive = Duration::from_millis(opts.passive_ms.max(0) as u64);
    let total = passive + Duration::from_secs_f64(probe_seconds * 1.45) + Duration::from_secs(60);
    total.min(Duration::from_secs(25 * 60))
}

/// Run the helper for `opts`, persisting nothing: the caller owns the store.
pub fn probe(opts: &Options) -> Result<ProbeOutcome, ProbeFailure> {
    probe_with_cancel(opts, None)
}

/// [`probe`] with an operator cancellation switch: setting the flag kills the
/// helper at the next poll (100 ms) and the outcome comes back `cancelled`.
pub fn probe_with_cancel(
    opts: &Options,
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<ProbeOutcome, ProbeFailure> {
    let helper = binary_path().map_err(ProbeFailure::Missing)?;
    let mut command = Command::new(&helper);
    // Own process group: the watchdog kill must reach the helper alone, and a
    // cancelled run must not leave a forked child still sending — the same
    // process_group(0) the nuclei spawner arms (no unsafe; std libc wrapper).
    #[cfg(unix)]
    command.process_group(0);
    command
        .arg("--iface")
        .arg(&opts.iface)
        .arg("--cidr")
        .arg(&opts.cidr)
        .arg("--mode")
        .arg(if opts.routed { "routed" } else { "arp" })
        .arg("--passive-ms")
        .arg(opts.passive_ms.max(0).to_string())
        .arg("--rate-pps")
        .arg(format!("{:.3}", opts.rate_pps))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if !opts.ports.is_empty() {
        let ports: Vec<String> = opts.ports.iter().map(|port| port.to_string()).collect();
        command.arg("--ports").arg(ports.join(","));
    }

    let mut child = command.spawn().map_err(|error| match error.kind() {
        // A helper path that does not exist is the same condition as no helper at all,
        // and it must read that way: "not found" sends the operator to install it, while
        // "did not start" suggests the tool is broken.
        std::io::ErrorKind::NotFound => {
            ProbeFailure::Missing(crate::ERR_HELPER_MISSING.to_string())
        }
        std::io::ErrorKind::PermissionDenied => {
            ProbeFailure::Permission(crate::ERR_PERMISSION.to_string())
        }
        _ => ProbeFailure::Helper(format!("netvapt: helper did not start: {error}")),
    })?;

    let stdout = child.stdout.take();
    let shared = Arc::new(Mutex::new(child));
    let timed_out = Arc::new(AtomicBool::new(false));
    let cancelled = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicBool::new(false));

    let watchdog = {
        let shared = Arc::clone(&shared);
        let timed_out = Arc::clone(&timed_out);
        let cancelled = Arc::clone(&cancelled);
        let operator_cancel = cancel.cloned();
        let finished = Arc::clone(&finished);
        let budget = budget(opts);
        let deadline = std::time::Instant::now() + budget;
        std::thread::spawn(move || loop {
            // A finished run must not be killed: the pid may already belong to another
            // process by the time the budget expires.
            if finished.load(Ordering::Relaxed) {
                return;
            }
            if operator_cancel
                .as_ref()
                .map(|flag| flag.load(Ordering::Relaxed))
                .unwrap_or(false)
            {
                if let Ok(mut child) = shared.lock() {
                    cancelled.store(true, Ordering::Relaxed);
                    let _ = child.kill();
                }
                return;
            }
            if std::time::Instant::now() >= deadline {
                if let Ok(mut child) = shared.lock() {
                    timed_out.store(true, Ordering::Relaxed);
                    let _ = child.kill();
                }
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        })
    };

    let Some(stdout) = stdout else {
        let _ = shared.lock().map(|mut child| child.kill());
        return Err(ProbeFailure::Helper(
            "netvapt: helper produced no output pipe".into(),
        ));
    };
    let decoded = decode_events(BufReader::new(stdout));
    let waited = shared
        .lock()
        .map(|mut child| child.wait())
        .ok()
        .and_then(Result::ok);
    finished.store(true, Ordering::Relaxed);
    drop(watchdog);

    let was_cut = timed_out.load(Ordering::Relaxed);
    match decoded {
        Ok(result) => {
            if let Some(status) = waited {
                if !status.success() && !was_cut {
                    if status.code() == Some(3) {
                        return Err(ProbeFailure::Permission(crate::ERR_PERMISSION.into()));
                    }
                    return Err(ProbeFailure::Helper(format!(
                        "netvapt: helper exited with {}",
                        status
                    )));
                }
            }
            Ok(ProbeOutcome {
                result,
                timed_out: was_cut,
                cancelled: cancelled.load(Ordering::Relaxed),
            })
        }
        Err(DecodeError::Permission(message)) => Err(ProbeFailure::Permission(message)),
        Err(error) => {
            if was_cut {
                return Ok(ProbeOutcome {
                    result: ScanResult::default(),
                    timed_out: true,
                    cancelled: cancelled.load(Ordering::Relaxed),
                });
            }
            Err(ProbeFailure::Helper(error.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_budget_scales_with_hosts_and_ports() {
        let small = Options {
            cidr: "192.168.1.0/30".into(),
            passive_ms: 5_000,
            rate_pps: 50.0,
            ports: vec![443],
            ..Options::default()
        };
        let large = Options {
            cidr: "192.168.0.0/22".into(),
            passive_ms: 5_000,
            rate_pps: 50.0,
            ports: vec![22, 80, 443, 445, 3389, 8080],
            ..Options::default()
        };
        assert!(budget(&large) > budget(&small));
        assert!(budget(&large) <= Duration::from_secs(25 * 60));
    }

    #[test]
    fn a_missing_helper_is_named_not_faked() {
        std::env::set_var("JSSCAN_NETPROBE", "/nonexistent/netprobe");
        let failure = probe(&Options {
            iface: "eth0".into(),
            cidr: "192.168.1.0/24".into(),
            ..Options::default()
        })
        .expect_err("no helper");
        std::env::remove_var("JSSCAN_NETPROBE");
        assert!(failure.to_string().contains("not found"), "{failure}");
    }
}

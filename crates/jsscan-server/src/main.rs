//! The Rust server, startable.
//!
//! Usage: `jsscan-server [db-path]` — defaults to `data/scans.db`, the same store the
//! dashboard reads. **This binary is not the default yet.** The Go server still serves
//! the operator's dashboard, and two processes writing one SQLite file is a corruption
//! risk, not a migration. Point it at a copy until the port is complete.

use std::sync::Arc;

use jsscan_net::client::{profile, Stage};
use jsscan_runner::Queue;
use jsscan_server::pi_supervisor::{resolve_pi_bin, PiSupervisor, PiSupervisorConfig};
use jsscan_server::{App, Server};
use jsscan_store::Store;

fn main() -> std::io::Result<()> {
    // Release is panic=abort: unwinding past the single SQLite writer would leave
    // the connection in an unknown transaction state, which is worse than a
    // restart. The hook still runs before abort, so a release crash names itself.
    std::panic::set_hook(Box::new(|info| {
        eprintln!("jsscan-server panic: {info}");
        if std::env::var_os("RUST_BACKTRACE").is_some() {
            eprintln!("{}", std::backtrace::Backtrace::force_capture());
        }
    }));

    // The Go server's flags, honoured so a launcher works against either binary:
    // the store is the positional path, `--policy` is where the policy pen writes,
    // and `--addr` overrides the environment the way JSSCAN_ADDR does.
    let mut path = "data/scans.db".to_string();
    let mut policy_path: Option<String> = None;
    let mut address: Option<String> = None;
    let mut pi_autostart = false;
    let mut pi_auto_policy = false;
    let mut pi_bin = String::new();
    let mut pi_model = String::new();
    let mut pi_log = String::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name.to_string(), Some(value.to_string())),
            None => (arg.clone(), None),
        };
        match name.as_str() {
            "--policy" | "-policy" => {
                policy_path = Some(inline.or_else(|| args.next()).unwrap_or_default());
            }
            "--addr" | "-addr" => {
                address = Some(inline.or_else(|| args.next()).unwrap_or_default());
            }
            "--pi-autostart" => pi_autostart = inline.map(|value| value != "false").unwrap_or(true),
            "--pi-auto-policy" => {
                pi_auto_policy = inline.map(|value| value != "false").unwrap_or(true);
            }
            "--pi-bin" => pi_bin = inline.or_else(|| args.next()).unwrap_or_default(),
            "--pi-model" => pi_model = inline.or_else(|| args.next()).unwrap_or_default(),
            "--pi-log" => pi_log = inline.or_else(|| args.next()).unwrap_or_default(),
            _ if !name.starts_with('-') => path = arg.clone(),
            _ => {}
        }
    }
    if let Some(address) = &address {
        std::env::set_var("JSSCAN_ADDR", address);
    }

    let store = Store::open(&path)
        .map_err(|error| std::io::Error::other(format!("cannot open {path}: {error}")))?;
    match store.recover_interrupted_checks() {
        Ok(0) => {}
        Ok(count) => eprintln!("requeued {count} interrupted safe check(s) for retry"),
        Err(error) => eprintln!("cannot recover interrupted safe checks: {error}"),
    }
    match store.recover_interrupted_scans() {
        Ok(0) => {}
        Ok(count) => eprintln!("recovered {count} interrupted scan(s) as errors"),
        Err(error) => eprintln!("cannot recover interrupted scans: {error}"),
    }
    match store.recover_interrupted_net_runs() {
        Ok(0) => {}
        Ok(count) => eprintln!("recovered {count} interrupted net run(s) as cancelled"),
        Err(error) => eprintln!("cannot recover interrupted net runs: {error}"),
    }
    // The automated VAPT chain is a process thread too: resume the ones that were
    // interrupted, before the listener can start a second worker for the same
    // engagement. Unauthorised engagements stay parked.
    let resumed = jsscan_server::vapt_assistant::resume_interrupted_chains(&store);
    if resumed > 0 {
        eprintln!("resumed {resumed} interrupted safe-check chain(s)");
    }

    // The crawl stage's profile: h2 offered, certificates not verified, both because
    // an expired certificate on a target is a finding rather than a reason to stop.
    let crawl_profile = profile(Stage::Crawl, 20);
    let user_agent = "jsscan/0.1 (rust port)".to_string();

    // One session for the whole process: the queue runs one scan at a time, so a
    // shared session lets the second page of a host skip the TLS handshake.
    // One hub for the process: the queue publishes into it and the dashboard's live
    // routes subscribe, so a scan started here is the same scan a reader is watching.
    let hub = jsscan_runner::Hub::new();
    let session = Arc::new(std::sync::Mutex::new(jsscan_crawl::Session::new()));
    let fetch_session = Arc::clone(&session);
    let fetch_user_agent = user_agent.clone();
    let fetch = Arc::new(
        move |url: &str,
              headers: &[(String, String)]|
              -> std::io::Result<jsscan_crawl::fetch::Fetched> {
            let mut session = fetch_session
                .lock()
                .map_err(|_| std::io::Error::other("session lock poisoned"))?;
            session.fetch_with_headers(url, &crawl_profile, &fetch_user_agent, headers)
        },
    );
    let post_session = Arc::clone(&session);
    let post_user_agent = user_agent.clone();
    let post: jsscan_runner::Post = Arc::new(
        move |method: &str,
              url: &str,
              headers: &[(String, String)],
              body: &[u8]|
              -> std::io::Result<jsscan_crawl::fetch::Fetched> {
            let mut session = post_session
                .lock()
                .map_err(|_| std::io::Error::other("session lock poisoned"))?;
            session.probe(
                method,
                url,
                &profile(Stage::Crawl, 1),
                &post_user_agent,
                headers,
                body,
            )
        },
    );
    let queue = Arc::new(Queue::start_with_transports(
        store.clone(),
        fetch,
        post,
        Some(hub.clone()),
    ));

    // The post-crawl nuclei pass is opt-in at the process level so library tests never
    // shell out; the server is the production entry point and turns it on here.
    jsscan_runner::enable_nuclei_stage(true);
    // The live probe pipeline is on the same switch: library tests inject fake
    // transports and must not touch the network; the server runs the full Check —
    // DoH resolution, TLS analysis, the port sweep, takeover and ECH.
    jsscan_runner::live::enable_live_full_check(true);

    let mut app = App::with_queue(store, queue).with_hub(hub);
    if let Some(policy_path) = &policy_path {
        app = app.with_policy_path(policy_path);
    }
    // The platform dumps cache beside the store, the layout the Go server keeps.
    let data_dir = std::path::Path::new(&path)
        .parent()
        .map(|parent| parent.join("vdp"))
        .unwrap_or_else(|| std::path::PathBuf::from("data/vdp"));
    app = app.with_vdp_dumps_dir(&data_dir.display().to_string());
    // The port is settable so a gate can run this binary beside the operator's Go
    // dashboard instead of fighting it for 8080.
    let address = std::env::var("JSSCAN_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    // The dashboard carries verbatim credentials and controls scans: Go refuses
    // non-loopback listen addresses and so does this port. A LAN-exposed dashboard
    // is not a hardening item, it is a different threat model.
    {
        let host = address
            .rsplit_once(':')
            .map(|(head, _)| head)
            .unwrap_or(&address);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let loopback = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => ip.is_loopback(),
            Err(_) => host == "localhost",
        };
        if !loopback {
            return Err(std::io::Error::other(format!(
                "refusing to bind {host} — the dashboard serves verbatim credentials and only accepts loopback listen addresses"
            )));
        }
    }
    // Bind before starting the supervisor: the extension's first heartbeat must
    // find a listening dashboard.
    let mut supervisor: Option<Arc<PiSupervisor>> = None;
    if pi_autostart {
        let cwd = std::env::current_dir()
            .map_err(|error| std::io::Error::other(format!("current directory: {error}")))?;
        let log_path = if pi_log.is_empty() {
            std::path::Path::new(&path)
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("pi-agent.log")
                .display()
                .to_string()
        } else {
            pi_log.clone()
        };
        let policy_abs = std::path::absolute(app.policy_path())
            .unwrap_or_else(|_| std::path::PathBuf::from(app.policy_path()));
        let config = PiSupervisorConfig {
            bin: resolve_pi_bin(&pi_bin, &cwd),
            api_base: format!("http://{address}"),
            cwd,
            policy_path: policy_abs.display().to_string(),
            log_path: log_path.clone(),
            model: pi_model.clone(),
            auto_policy: pi_auto_policy,
        };
        let built = Arc::new(PiSupervisor::new(config, app.agent_state()));
        built.start();
        app = app.with_pi(Arc::clone(&built));
        supervisor = Some(built);
        eprintln!("Pi supervisor: autostart on (auto-policy {pi_auto_policy}, log {log_path})");
    }

    let server = Server::bind(&address, 64, app)?;
    println!(
        "jsscan-server listening on http://{} (store: {path})",
        server.local_addr()?
    );
    let outcome = server.run();
    if let Some(supervisor) = &supervisor {
        supervisor.stop();
    }
    outcome
}

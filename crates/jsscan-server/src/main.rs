//! The Rust server, startable.
//!
//! Usage: `jsscan-server [db-path]` — defaults to `data/scans.db`, the same store the
//! dashboard reads. **This binary is not the default yet.** The Go server still serves
//! the operator's dashboard, and two processes writing one SQLite file is a corruption
//! risk, not a migration. Point it at a copy until the port is complete.

use std::sync::Arc;

use jsscan_net::client::{profile, Stage};
use jsscan_runner::Queue;
use jsscan_server::{App, Server};
use jsscan_store::Store;

fn main() -> std::io::Result<()> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "data/scans.db".to_string());

    let store = Store::open(&path)
        .map_err(|error| std::io::Error::other(format!("cannot open {path}: {error}")))?;

    // The crawl stage's profile: h2 offered, certificates not verified, both because
    // an expired certificate on a target is a finding rather than a reason to stop.
    let crawl_profile = profile(Stage::Crawl, 20);
    let user_agent = "jsscan/0.1 (rust port)".to_string();

    // One session for the whole process: the queue runs one scan at a time, so a
    // shared session lets the second page of a host skip the TLS handshake.
    // One hub for the process: the queue publishes into it and the dashboard's live
    // routes subscribe, so a scan started here is the same scan a reader is watching.
    let hub = jsscan_runner::Hub::new();
    let session = std::sync::Mutex::new(jsscan_crawl::Session::new());
    let queue = Arc::new(Queue::start_with_hub(
        store.clone(),
        Box::new(move |url: &str| {
            let mut session = session
                .lock()
                .map_err(|_| std::io::Error::other("session lock poisoned"))?;
            session.fetch(url, &crawl_profile, &user_agent)
        }),
        Some(hub.clone()),
    ));

    // The post-crawl nuclei pass is opt-in at the process level so library tests never
    // shell out; the server is the production entry point and turns it on here.
    jsscan_runner::enable_nuclei_stage(true);

    let app = App::with_queue(store, queue).with_hub(hub);
    // The port is settable so a gate can run this binary beside the operator's Go
    // dashboard instead of fighting it for 8080.
    let address = std::env::var("JSSCAN_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let server = Server::bind(&address, 64, app)?;
    println!(
        "jsscan-server listening on http://{} (store: {path})",
        server.local_addr()?
    );
    server.run()
}

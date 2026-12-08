//! The opt-in WebSocket handshake probe, run after a crawl.
//!
//! Only rows the passive parser recorded as `ws-discovery` are dialled, never a
//! page, and never more than [`jsscan_crawl::realtime::WS_PROBE_CAP`]. No frame is
//! sent: the verdict is the upgrade's status line. Off unless the stored
//! `probe_websockets` switch says otherwise, read back from the store so a toggle
//! flipped mid-scan wins.

use jsscan_store::Store;

use jsscan_crawl::realtime::{self, WsVerdict};

/// The probe as a seam: tests substitute a closure, production dials for real.
pub type ProbeFn<'a> = dyn FnMut(&str) -> WsVerdict + 'a;

/// Read the stored switch and probe when it is on. Returns rows written.
pub fn probe_if_requested(store: &Store, scan_id: &str) -> usize {
    let requested = jsscan_store::read_scan::load_scan_row(store, scan_id)
        .ok()
        .flatten()
        .map(|scan| scan.options.probe_websockets)
        .unwrap_or(false);
    if !requested {
        return 0;
    }
    probe_rows(store, scan_id, &mut |url| realtime::probe(url, &[]).0)
}

/// Probe every `ws-discovery` row of the scan (capped), writing `ws_status`.
pub fn probe_rows(store: &Store, scan_id: &str, probe: &mut ProbeFn<'_>) -> usize {
    let rows = match jsscan_store::read_urls::load_urls(store, scan_id) {
        Ok(rows) => rows,
        Err(_) => return 0,
    };
    let hosts = jsscan_store::read_scan::load_hosts(store, scan_id).unwrap_or_default();
    let mut written = 0;
    for row in rows
        .iter()
        .filter(|row| row.source.eq_ignore_ascii_case("ws-discovery"))
        .take(realtime::WS_PROBE_CAP)
    {
        // A relative endpoint inherits the host's scheme: wss only when the
        // host actually answered HTTPS.
        let https = hosts
            .iter()
            .find(|host| host.host.eq_ignore_ascii_case(&row.host))
            .map(|host| host.tls_valid.unwrap_or(false))
            .unwrap_or(false);
        let target = realtime::probe_url(&row.host, &row.url, https);
        let verdict = probe(&target);
        if jsscan_store::write::set_ws_status(store, scan_id, &row.host, &row.url, verdict.as_str())
            .is_ok()
        {
            written += 1;
        }
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn only_ws_rows_are_probed_and_the_verdict_is_stored() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");

        let writer = jsscan_store::BatchWriter::new(store.clone(), "s1", 0, Duration::ZERO);
        for (url, source) in [
            ("wss://a.test/socket", "ws-discovery"),
            ("/api/ordinary", "js"),
        ] {
            let row = serde_json::from_value::<jsscan_core::model::UrlRow>(json!({
                "host": "a.test",
                "url": url,
                "kind": "route",
                "source": source,
                "unverified": true,
            }))
            .expect("row");
            writer.add_url(row).expect("add");
        }
        writer.flush().expect("flush");

        let mut seen: Vec<String> = Vec::new();
        let written = probe_rows(&store, "s1", &mut |url| {
            seen.push(url.to_string());
            WsVerdict::Connected
        });

        assert_eq!(written, 1);
        assert_eq!(seen, vec!["wss://a.test/socket".to_string()]);
        let rows = jsscan_store::read_urls::load_urls(&store, "s1").expect("read");
        let ws = rows
            .iter()
            .find(|row| row.url == "wss://a.test/socket")
            .expect("ws row");
        assert_eq!(ws.ws_status, "connected");
        let plain = rows
            .iter()
            .find(|row| row.url == "/api/ordinary")
            .expect("js row");
        assert_eq!(plain.ws_status, "", "a page is never probed");
    }
}

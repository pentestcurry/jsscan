//! The config-path probe stage: request the files nothing links to.
//!
//! The crawl discovers what is reachable from what it fetched; a `.env` or a
//! `service-account.json` is reachable from nothing. This stage asks for the paths the
//! deployment is most likely to have left behind, on top of the crawl, under the same
//! passive analysis as any fetched page: a 200 is stored and scanned like any other
//! response.
//!
//! Only a 200 is recorded. A 404 on `/.env` is not a finding, and writing it as a URL row
//! would fill the URI table with four hundred misses per scan.

use std::collections::HashMap;
use std::time::Duration;

use jsscan_crawl::config_probe::{
    extra_paths, is_root_url, CONFIG_PROBE_PATHS, MAX_CONFIG_PROBES_PER_HOST,
};
use jsscan_crawl::fetch::Fetched;
use jsscan_store::Store;

/// What one probe pass added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub requested: usize,
    pub urls: usize,
    pub secrets: usize,
    pub findings: usize,
    pub routes: usize,
    pub params: usize,
}

/// The root response of a host, kept so the fingerprint can select the conditional sets.
#[derive(Default)]
pub struct RootFingerprints {
    hosts: HashMap<String, (jsscan_crawl::http1::Head, Vec<u8>)>,
}

impl RootFingerprints {
    /// Remember a root response. Bounded: a 500-host crawl must not hold 500 bodies.
    pub fn observe(&mut self, url: &str, fetched: &Fetched) {
        if !is_root_url(url) || self.hosts.len() >= 200 {
            return;
        }
        let Some(host) = url::Url::parse(url)
            .ok()
            .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
        else {
            return;
        };
        self.hosts.entry(host).or_insert_with(|| {
            let mut body = fetched.body.clone();
            body.truncate(256 * 1024);
            (fetched.headers.clone(), body)
        });
    }

    pub fn get(&self, host: &str) -> Option<(&jsscan_crawl::http1::Head, &[u8])> {
        self.hosts
            .get(host)
            .map(|(headers, body)| (headers, body.as_slice()))
    }
}

/// Ask each host for the config paths, bounded per host and per run.
pub fn run<F>(
    store: &Store,
    scan_id: &str,
    hosts: &[String],
    roots: &RootFingerprints,
    names: &std::collections::HashSet<String>,
    mut fetch: F,
) -> ProbeOutcome
where
    F: FnMut(&str) -> std::io::Result<Fetched>,
{
    let mut outcome = ProbeOutcome::default();
    let mut seen_signals: HashMap<String, ()> = HashMap::new();
    let mut seen_hosts = std::collections::HashSet::new();

    for host in hosts {
        if outcome.requested >= jsscan_crawl::config_probe::MAX_CONFIG_PROBES_PER_RUN {
            break;
        }
        if !seen_hosts.insert(host.clone()) {
            continue;
        }
        let empty = jsscan_crawl::http1::Head {
            status: 0,
            headers: Vec::new(),
        };
        let (headers, body) = match roots.get(host) {
            Some((headers, body)) => (headers, String::from_utf8_lossy(body).to_string()),
            None => (&empty, String::new()),
        };
        let mut paths: Vec<String> = CONFIG_PROBE_PATHS
            .iter()
            .map(|path| (*path).to_string())
            .collect();
        paths.extend(extra_paths(headers, &body));
        paths.truncate(MAX_CONFIG_PROBES_PER_HOST);

        for path in paths {
            if outcome.requested >= jsscan_crawl::config_probe::MAX_CONFIG_PROBES_PER_RUN {
                break;
            }
            outcome.requested += 1;
            let url = format!("https://{host}{path}");
            let Ok(fetched) = fetch(&url) else {
                continue;
            };
            if fetched.status != 200 {
                continue;
            }

            outcome.urls += crate::store_url(store, scan_id, &url, &fetched);
            outcome.secrets += crate::scan_and_store(store, scan_id, &url, &fetched.body, names);
            outcome.findings += crate::signals_stage::store_signals(
                store,
                scan_id,
                &url,
                &fetched.headers,
                &fetched.body,
                &mut seen_signals,
            );

            let javascript = url.ends_with(".js")
                || fetched
                    .header("content-type")
                    .unwrap_or("")
                    .contains("javascript");
            if javascript {
                let text = String::from_utf8_lossy(&fetched.body);
                outcome.routes += crate::routes::store_routes(store, scan_id, &url, &text, &[]);
                outcome.params += crate::params::store_params(store, scan_id, &url, &text);
            }
        }
    }

    // A response body is held only while it is scanned; the rows above are the record.
    let _ = Duration::from_secs(0);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn store_with_scan(dir: &TestDir) -> Store {
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(serde_json::json!({"domain": "a.test"})).expect("options");
        store.create_scan("c1", &options).expect("create");
        store
    }

    fn fetched(status: u16, body: &[u8]) -> Fetched {
        Fetched {
            status,
            headers: jsscan_crawl::http1::Head {
                status,
                headers: vec![("content-type".to_string(), "text/plain".to_string())],
            },
            body: body.to_vec(),
            body_hash: "h".to_string(),
        }
    }

    #[test]
    fn a_served_config_file_is_stored_and_a_missing_one_is_not() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let roots = RootFingerprints::default();
        let outcome = run(
            &store,
            "c1",
            &["a.test".to_string()],
            &roots,
            &std::collections::HashSet::new(),
            |url| {
                if url.ends_with("/.env") {
                    Ok(fetched(
                        200,
                        b"API_KEY=sk-live-abcdefghijklmnopqrstuvwxyz012345",
                    ))
                } else {
                    Ok(fetched(404, b"not found"))
                }
            },
        );
        assert_eq!(outcome.urls, 1, "only the served path is a URL row");
        assert_eq!(outcome.secrets, 1, "the served body is scanned");

        let rows = jsscan_store::read_urls::load_urls(&store, "c1").expect("urls");
        assert_eq!(rows.len(), 1);
        assert!(rows[0].url.ends_with("/.env"));
    }

    #[test]
    fn the_probe_is_bounded_per_host() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let roots = RootFingerprints::default();
        let outcome = run(
            &store,
            "c1",
            &["a.test".to_string()],
            &roots,
            &std::collections::HashSet::new(),
            |_url| Ok(fetched(404, b"")),
        );
        assert!(outcome.requested <= MAX_CONFIG_PROBES_PER_HOST);
        assert!(outcome.urls == 0);
    }

    #[test]
    fn a_root_fingerprint_does_not_grow_unbounded() {
        let mut roots = RootFingerprints::default();
        for index in 0..250 {
            let host = format!("h{index}.test");
            let url = format!("https://{host}/");
            roots.observe(&url, &fetched(200, b"<html>__NEXT_DATA__</html>"));
        }
        assert_eq!(roots.hosts.len(), 200);
        roots.observe("https://later.test/", &fetched(200, b"x"));
        assert_eq!(roots.hosts.len(), 200, "the cap is final");
    }
}

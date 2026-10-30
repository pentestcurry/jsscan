//! Parameters bound to the requests a bundle makes.
//!
//! The extraction is `jsscan-jsparse::params`; this module owns the shape the store expects.
//! An unbound row is kept on purpose: the name is evidence of what the application asks for
//! even when the tree cannot say which request carries it.

use std::time::Duration;

use jsscan_store::Store;
use serde_json::json;

/// Extract and store the parameter rows of one JavaScript body.
pub fn store_params(store: &Store, scan_id: &str, source_url: &str, body: &str) -> usize {
    let host = jsscan_crawl::normalize::host_of(source_url);
    if host.is_empty() {
        return 0;
    }
    let candidates = jsscan_jsparse::params::extract(body, source_url);
    if candidates.is_empty() {
        return 0;
    }

    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    let mut written = 0;
    for candidate in candidates {
        let row = match serde_json::from_value::<jsscan_core::model::ParamRow>(json!({
            "host": host,
            "param_name": candidate.name,
            "source_url": candidate.source_url,
            "param_type": candidate.param_type,
            "http_method": candidate.method,
            "endpoint": candidate.endpoint,
            "body_shape": candidate.body_shape,
            "content_type": candidate.content_type,
            "bound": candidate.bound,
            "value_kind": candidate.value_kind,
            "occurrences": candidate.occurrences.max(0) as u32,
        })) {
            Ok(row) => row,
            Err(_) => continue,
        };
        if writer.add_param(row).is_ok() {
            written += 1;
        }
    }
    if writer.flush().is_err() {
        return 0;
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn store_with_scan(dir: &TestDir) -> Store {
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("p1", &options).expect("create");
        store
    }

    #[test]
    fn a_body_key_is_stored_with_its_verb_and_endpoint() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let body =
            r#"fetch("/api/v1/orders", { method: "POST", body: JSON.stringify({ orderId: 1 }) });"#;
        let written = store_params(&store, "p1", "https://a.test/app.js", body);
        assert_eq!(written, 1);

        let rows = jsscan_store::load_params(&store, "p1").expect("read");
        let row = rows
            .iter()
            .find(|row| row.param_name == "orderId")
            .expect("param row");
        assert_eq!(row.param_type, "body_json");
        assert_eq!(row.http_method, "POST");
        assert_eq!(row.endpoint, "/api/v1/orders");
        assert!(row.bound);
        assert_eq!(row.value_kind, "int");
    }

    #[test]
    fn a_query_name_is_stored_as_a_query() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let body = r#"axios.get("/api/v1/items?limit=10");"#;
        assert_eq!(store_params(&store, "p1", "https://a.test/app.js", body), 1);
        let rows = jsscan_store::load_params(&store, "p1").expect("read");
        let row = rows
            .iter()
            .find(|row| row.param_name == "limit")
            .expect("param row");
        assert_eq!(row.param_type, "query");
        assert_eq!(row.http_method, "GET");
    }
}

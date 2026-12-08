//! Scanning a WebAssembly module's string table.
//!
//! The module is a binary, so the ordinary body scan cannot see its strings. This walks the
//! printable runs, takes the typed detectors over each, and records the runs that look like
//! endpoints as unverified route candidates.
//!
//! Two budgets, both per module: 2,000 strings read, 200 routes recorded. A wasm file is one
//! response, not a frontier.

use std::time::Duration;

use jsscan_store::Store;
use serde_json::json;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WasmOutcome {
    pub secrets: usize,
    pub routes: usize,
}

pub fn scan(
    store: &Store,
    scan_id: &str,
    source_url: &str,
    body: &[u8],
    names: &std::collections::HashSet<String>,
) -> WasmOutcome {
    let mut outcome = WasmOutcome::default();
    let host = jsscan_crawl::normalize::host_of(source_url);
    if host.is_empty() {
        return outcome;
    }
    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    let mut seen_secrets = std::collections::HashSet::new();

    for text in jsscan_crawl::wasm::strings(body) {
        if outcome.routes < jsscan_crawl::wasm::MAX_WASM_ROUTES
            && jsscan_crawl::wasm::route_string(&text)
        {
            if let Ok(row) = serde_json::from_value::<jsscan_core::model::UrlRow>(json!({
                "host": host,
                "url": text,
                "kind": "route",
                "source": "wasm",
                "candidate_type": "wasm-string",
                "unverified": true,
            })) {
                if writer.add_url(row).is_ok() {
                    outcome.routes += 1;
                }
            }
        }

        if text.len() < 8 {
            continue;
        }
        for hit in jsscan_secrets::extract_typed(text.as_bytes(), source_url) {
            if !seen_secrets.insert((hit.type_name.to_string(), hit.value.clone())) {
                continue;
            }
            // Every SecretRow construction site runs the ingest enrichment:
            // the syntactic role is a fact, and the source-map name (when one
            // exists) is the stronger symbol path.
            let site = jsscan_astsink::analyze_window(&hit.context, &hit.value);
            let source_label =
                crate::stages::source_name_label(&hit.context, &hit.value, names);
            let symbol_path = if source_label.is_empty() {
                site.prop_path.clone()
            } else {
                source_label
            };
            let row = match serde_json::from_value::<jsscan_core::model::SecretRow>(json!({
                "type": hit.type_name,
                "value": hit.value,
                "context": hit.context,
                "source_url": source_url,
                "line_number": hit.line_number,
                "severity": hit.severity,
                "description": hit.description,
                "entropy": hit.entropy,
                "confidence": hit.confidence,
                "ast_sink_type": site.sink,
                "enclosing_symbol_path": symbol_path,
            })) {
                Ok(row) => row,
                Err(_) => continue,
            };
            if writer.add_secret(row).is_ok() {
                outcome.secrets += 1;
            }
        }
    }
    let _ = writer.flush();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn store_with_scan(dir: &TestDir) -> Store {
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("w1", &options).expect("create");
        store
    }

    #[test]
    fn a_module_string_table_yields_routes_and_typed_secrets() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let mut body = b"\x00asm\x01\x00\x00\x00".to_vec();
        body.extend_from_slice(b"/api/v1/orders\x00");
        body.extend_from_slice(b"github_pat_11ABCDEFG0abcdefghijklmnopqrstuvwxyz0123456789\x00");

        let outcome = scan(
            &store,
            "w1",
            "https://a.test/app.wasm",
            &body,
            &std::collections::HashSet::new(),
        );
        assert_eq!(outcome.routes, 1);
        assert_eq!(
            outcome.secrets, 1,
            "a provider prefix is found without entropy"
        );

        let rows = jsscan_store::read_urls::load_urls(&store, "w1").expect("urls");
        assert!(rows
            .iter()
            .any(|row| row.url == "/api/v1/orders" && row.unverified));
        let secrets = jsscan_store::load_secrets(&store, "w1").expect("secrets");
        assert_eq!(secrets.len(), 1);
    }

    #[test]
    fn a_bare_file_string_is_not_a_route() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let mut body = b"\x00asm".to_vec();
        body.extend_from_slice(b"/app.wasm\x00");
        let outcome = scan(
            &store,
            "w1",
            "https://a.test/app.wasm",
            &body,
            &std::collections::HashSet::new(),
        );
        assert_eq!(outcome.routes, 0);
    }
}

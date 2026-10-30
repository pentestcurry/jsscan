//! WebAssembly string tables.
//!
//! Ported from `internal/crawl/wasm.go`. A module is a binary, but its data section is a
//! string table: endpoint paths and, occasionally, a provider key. The text scanner cannot
//! see them, so the printable runs are extracted and scanned.
//!
//! Secrets here use the **typed detectors only**. The generic entropy family over an
//! arbitrary binary's strings is noise — every opcode run looks random — while a real key in
//! wasm carries a provider prefix.
//!
//! Budgets are per module: a wasm file is a single response, not a crawl frontier.

pub const MAX_WASM_STRINGS: usize = 2000;
pub const MAX_WASM_ROUTES: usize = 200;
pub const MAX_WASM_STRING: usize = 512;

/// The WebAssembly magic.
pub fn is_wasm_body(body: &[u8]) -> bool {
    body.len() >= 4 && &body[..4] == b"\x00asm"
}

/// The printable ASCII runs of a module, de-duplicated.
///
/// A run shorter than four bytes is an instruction fragment, not a string.
pub fn strings(body: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut start: Option<usize> = None;

    for index in 0..=body.len() {
        let printable = index < body.len() && (0x20..=0x7e).contains(&body[index]);
        if printable {
            if start.is_none() {
                start = Some(index);
            }
            continue;
        }
        if let Some(begin) = start.take() {
            let run = index - begin;
            if (4..=MAX_WASM_STRING).contains(&run) {
                let text = String::from_utf8_lossy(&body[begin..index]).to_string();
                if seen.insert(text.clone()) {
                    out.push(text);
                    if out.len() >= MAX_WASM_STRINGS {
                        return out;
                    }
                }
            }
        }
    }
    out
}

/// An absolute http(s) URL, or a rooted path with at least one segment.
///
/// A bare file (`/app.wasm`) is not an endpoint.
pub fn route_string(text: &str) -> bool {
    if text.starts_with("http://") || text.starts_with("https://") {
        return true;
    }
    if !text.starts_with('/') || text.len() > 300 {
        return false;
    }
    if text
        .chars()
        .any(|ch| ch == ' ' || ch == '"' || ch == '\'' || ch == '\\')
    {
        return false;
    }
    text.matches('/').count() >= 2 || text.contains('?')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_runs_of_four_or_more_printables_are_strings() {
        let mut body = b"\x00asm\x01\x00".to_vec();
        body.extend_from_slice(b"/api/v1/orders");
        body.push(0);
        body.extend_from_slice(b"abc");
        body.push(0);
        let found = strings(&body);
        assert!(found.contains(&"/api/v1/orders".to_string()));
        assert!(!found.iter().any(|text| text == "abc"));
    }

    #[test]
    fn a_rooted_path_with_one_segment_is_not_an_endpoint() {
        assert!(route_string("/api/v1/orders"));
        assert!(route_string("/graphql?query=x"));
        assert!(route_string("https://a.test/x"));
        assert!(!route_string("/app.wasm"));
        assert!(!route_string("orders"));
        assert!(!route_string("/api/v1/has space"));
    }

    #[test]
    fn the_magic_is_the_only_wasm_marker() {
        assert!(is_wasm_body(b"\x00asm\x01\x00\x00\x00"));
        assert!(!is_wasm_body(b"<html>"));
        assert!(!is_wasm_body(b"\x00as"));
    }
}

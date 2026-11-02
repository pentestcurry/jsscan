//! The raw base64-blob pass.
//!
//! Ported from `base64BlobPattern`, `decodeBase64Text` and `isMostlyPrintable` in
//! `internal/secrets/secrets.go`.
//!
//! Runtime config is often shipped as a blob and decoded with `atob()` at load
//! time, which leaves every detector blind to it. The blob has to be long enough to
//! carry something (32 characters), and the decoded result has to read as text —
//! `isMostlyPrintable` at 80% is what keeps a base64-encoded image or font from
//! being scanned as if it were configuration.
//!
//! One level only: a blob inside a blob stays out.

use std::sync::OnceLock;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use regex::Regex;

/// A candidate blob: 32+ base64 characters with optional padding.
#[allow(clippy::expect_used)]
pub fn base64_blob_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{32,}={0,2}").expect("base64 blob regex"))
}

/// Decode a blob and report whether the result is text worth scanning.
pub fn decode_base64_text(blob: &str) -> Option<String> {
    let raw = STANDARD
        .decode(blob)
        .or_else(|_| STANDARD_NO_PAD.decode(blob.trim_end_matches('=')))
        .ok()?;
    if raw.len() < 16 || !is_mostly_printable(&raw) {
        return None;
    }
    Some(String::from_utf8_lossy(&raw).into_owned())
}

/// Does the decoded body read as text? Tabs, newlines and printable ASCII count;
/// everything else does not.
fn is_mostly_printable(raw: &[u8]) -> bool {
    let printable = raw
        .iter()
        .filter(|byte| {
            let byte = **byte;
            matches!(byte, b'\t' | b'\n' | b'\r') || (0x20..0x7f).contains(&byte)
        })
        .count();
    // Go's integer arithmetic: printable*100/len >= 80.
    printable * 100 / raw.len() >= 80
}

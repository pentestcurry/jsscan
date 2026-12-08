//! Recovering values the bundler hid.
//!
//! Ported from `internal/secrets/decode.go`. A secret that only exists after the
//! bundler has run is invisible to a regex over the raw bytes: the value is a
//! concatenation, a list of character codes, an escape sequence or a
//! percent-encoded string.
//!
//! Every recovered string is scanned by the same patterns as the raw body, with the
//! severity capped and the description labelled, so a reader knows the value was not
//! sitting in the file as written. The values are never masked: the point of the
//! exercise is that a reader can copy one into a provider's checker.
//!
//! **Not here yet:** the raw base64-blob pass (`base64BlobPattern` /
//! `decodeBase64Text` in `secrets.go`). The four decoders below are the
//! bundler-shaped ones; the base64 pass is a separate scan of `atob()`-style config.
//!
//! **Array/hex/template decoders (2026-12-07):** the obfuscator shapes a
//! regex over literals cannot see — a rotated string array indexed through a
//! decoder function (`_0x4f2a = ['sk_live_', …]`, `d(1)+d(0)`), a hex string
//! fed to `Buffer.from(x,'hex')`, and template-literal assembly
//! (`` `sk_${'live'}…' ``). Each recovers the joined string; the engine then
//! scans it with the same typed detectors, capped and labelled.

use std::sync::OnceLock;

use regex::Regex;

/// Bounds the literal-folding chain. A fold is one pass over the chain, so this
/// only caps how long a chain may be.
pub const MAX_DECODE_STEPS: usize = 8;
/// A decoder that produces a megabyte is not carrying a credential.
pub const MAX_DECODED_LENGTH: usize = 4096;

/// One string recovered from a body, with the technique and the line it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBlob {
    pub text: String,
    pub label: &'static str,
    pub line: usize,
}

#[allow(clippy::expect_used)]
fn fold_chain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // `"a" + "b" + "c"` — a key split across literals so no pattern sees it whole.
    // The chain is matched whole and the literals are read out of it, because a
    // repeated capture group keeps only the last repetition.
    RE.get_or_init(|| {
        Regex::new(r#"(?:"[^"\\\n]*"|'[^'\\\n]*')(?:\s*\+\s*(?:"[^"\\\n]*"|'[^'\\\n]*')){1,7}"#)
            .expect("fold chain regex")
    })
}

#[allow(clippy::expect_used)]
fn string_lit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#""([^"\\\n]{1,200})"|'([^'\\\n]{1,200})'"#).expect("literal regex")
    })
}

#[allow(clippy::expect_used)]
fn char_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"String\.fromCharCode\(\s*((?:0[xX][0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0[xX][0-9a-fA-F]+|\d+))*)\s*\)",
        )
        .expect("charcode regex")
    })
}

#[allow(clippy::expect_used)]
fn escape_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#""[^"\n]*\\[xu][0-9a-fA-F]{2,4}[^"\n]*"|'[^'\n]*\\[xu][0-9a-fA-F]{2,4}[^'\n]*'"#,
        )
        .expect("escape regex")
    })
}

#[allow(clippy::expect_used)]
fn percent_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:unescape|decodeURIComponent)\(\s*["']([^"'\n]{1,1000})["']\s*\)"#)
            .expect("percent regex")
    })
}

#[allow(clippy::expect_used)]
fn array_literal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // `(var|const|let) NAME = [ ... ]` and bare `NAME = [ ... ]` — the
    // obfuscator string table. The body is read out whole and its literals
    // extracted by position, because indexed access needs the order.
    RE.get_or_init(|| {
        Regex::new(
            r"(?:\b(?:var|const|let)\s+|[\[{;,]\s*)([A-Za-z_$][\w$]*)\s*=\s*\[([^\[\]\n]{3,2000})\]",
        )
        .expect("array literal regex")
    })
}

#[allow(clippy::expect_used)]
fn decoder_fn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // `function d(i){ return ARR[i]; }` — the one-hop decoder the obfuscator
    // wraps the table in.
    RE.get_or_init(|| {
        Regex::new(
            r"function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{\s*return\s+([A-Za-z_$][\w$]*)\s*\[",
        )
        .expect("decoder fn regex")
    })
}

#[allow(clippy::expect_used)]
fn inline_decoder_fn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // `function d(i){ return ['a','b'][i]; }` — the table lives inside the
    // decoder body; the function name itself is the table key.
    RE.get_or_init(|| {
        Regex::new(
            r"function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{\s*return\s*\[([^\[\]\n]{3,2000})\]",
        )
        .expect("inline decoder fn regex")
    })
}

#[allow(clippy::expect_used)]
fn index_chain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // `ARR[0]+ARR[1]+'…'` or `d(0)+d(1)` — an assembly of two or more pieces.
    // Matched whole; pieces are resolved left to right.
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:[A-Za-z_$][\w$]*(?:\[\d+\]|\([^)\n]{0,20}\))\s*(?:\+\s*(?:"[^"\n]*"|'[^'\n]*'|[A-Za-z_$][\w$]*(?:\[\d+\]|\([^)\n]{0,20}\)))\s*)+)"#,
        )
        .expect("index chain regex")
    })
}

#[allow(clippy::expect_used)]
fn piece_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"([A-Za-z_$][\w$]*)\[(\d+)\]\s*|([A-Za-z_$][\w$]*)\((\d+)\)\s*|"([^"\\\n]*)"|'([^'\\\n]*)'"#,
        )
        .expect("piece regex")
    })
}

#[allow(clippy::expect_used)]
fn hex_decode_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // `Buffer.from('736b…','hex')` / `Buffer.from("736b…", "hex")`.
    RE.get_or_init(|| {
        Regex::new(r#"Buffer\.from\(\s*["']([0-9a-fA-F]{16,})["']\s*,\s*["']hex["']\s*\)"#)
            .expect("hex decode regex")
    })
}

#[allow(clippy::expect_used)]
fn hex_var_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // `const h = '736b…'` — a variable holding a long hex literal, resolved
    // only when the chunk also feeds it to Buffer.from(..., 'hex').
    RE.get_or_init(|| {
        Regex::new(r#"(?:\b(?:var|const|let)\s+)?([A-Za-z_$][\w$]*)\s*=\s*["']([0-9a-fA-F]{32,})["']"#)
            .expect("hex var regex")
    })
}

#[allow(clippy::expect_used)]
fn template_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // `` `prefix${'part'}${expr}` `` with at least one ${...} interpolation.
    RE.get_or_init(|| {
        Regex::new(r"`[^`\n]*\$\{[^`\n]*`").expect("template literal regex")
    })
}

#[allow(clippy::expect_used)]
fn template_expr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // A `${...}` body that is a plain string literal or number — the only
    // interpolations a static fold may resolve.
    RE.get_or_init(|| {
        Regex::new(r#"^\s*(?:\"([^\"\\\n]*)\"|'([^'\\\n]*)'|(\d+))\s*$"#).expect("template expr regex")
    })
}

/// Recover the strings a chunk hides, up to `budget` of them.
pub fn decode_chunk(chunk: &str, line: usize, budget: usize) -> Vec<DecodedBlob> {
    let mut out = Vec::new();
    if budget == 0 {
        return out;
    }

    // A value split across literals: "AKIA" + "IOSFODNN7EXAMPLE".
    for chain in fold_chain_re().find_iter(chunk) {
        let literals: Vec<&str> = string_lit_re()
            .captures_iter(chain.as_str())
            .map(|caps| {
                caps.get(1)
                    .or_else(|| caps.get(2))
                    .map(|group| group.as_str())
                    .unwrap_or("")
            })
            .collect();
        if literals.len() < 2 {
            continue;
        }
        let folded: String = literals.concat();
        push(&mut out, folded, "decoded: folded", line, budget);
    }

    // A value as a list of character codes.
    for caps in char_code_re().captures_iter(chunk) {
        if let Some(args) = caps.get(1) {
            let decoded = decode_char_codes(args.as_str());
            if !decoded.is_empty() {
                push(&mut out, decoded, "decoded: charcode", line, budget);
            }
        }
    }

    // A value behind \xNN or \uNNNN escapes.
    for literal in escape_re().find_iter(chunk) {
        let inner = literal.as_str().trim_matches(['"', '\'']);
        let decoded = decode_escapes(inner);
        if decoded != inner {
            push(&mut out, decoded, "decoded: escape", line, budget);
        }
    }

    // A percent-encoded value.
    for caps in percent_re().captures_iter(chunk) {
        if let Some(raw) = caps.get(1) {
            if let Some(decoded) = percent_decode(raw.as_str()) {
                if decoded != raw.as_str() {
                    push(&mut out, decoded, "decoded: percent", line, budget);
                }
            }
        }
    }

    // An obfuscator string table indexed by position, directly or through a
    // one-hop decoder function. Every resolvable assembly is recovered whole;
    // a chain piece that does not resolve drops the chain (a partial join is
    // a different string than the bundle build at runtime).
    let tables = collect_string_tables(chunk);
    if !tables.is_empty() {
        for chain in index_chain_re().find_iter(chunk) {
            if let Some(joined) = resolve_index_chain(chain.as_str(), &tables) {
                push(&mut out, joined, "decoded: array", line, budget);
            }
        }
    }

    // A hex-encoded value fed to Buffer.from(x,'hex') — literal inline, or a
    // variable assigned the hex literal earlier in the same chunk.
    for caps in hex_decode_re().captures_iter(chunk) {
        if let Some(hex) = caps.get(1) {
            if let Some(decoded) = hex_decode(hex.as_str()) {
                if is_mostly_printable_text(&decoded) {
                    push(&mut out, decoded, "decoded: hex", line, budget);
                }
            }
        }
    }
    for caps in hex_var_re().captures_iter(chunk) {
        let (Some(var), Some(hex)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        if chunk.contains(&format!("Buffer.from({}", var.as_str())) {
            if let Some(decoded) = hex_decode(hex.as_str()) {
                if is_mostly_printable_text(&decoded) {
                    push(&mut out, decoded, "decoded: hex", line, budget);
                }
            }
        }
    }

    // A template literal assembled from literal interpolations.
    for literal in template_re().find_iter(chunk) {
        if let Some(folded) = fold_template(literal.as_str()) {
            push(&mut out, folded, "decoded: template", line, budget);
        }
    }

    out
}

/// The string tables in a chunk: name → ordered elements, plus decoder
/// function names mapped onto the table they index into.
fn collect_string_tables(chunk: &str) -> std::collections::HashMap<String, Vec<String>> {
    let mut tables: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for caps in array_literal_re().captures_iter(chunk) {
        let (Some(name), Some(body)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        let elements: Vec<String> = string_lit_re()
            .captures_iter(body.as_str())
            .filter_map(|lit| {
                lit.get(1)
                    .or_else(|| lit.get(2))
                    .map(|group| group.as_str().to_string())
            })
            .collect();
        if elements.len() >= 2 {
            tables.insert(name.as_str().to_string(), elements);
        }
    }
    for caps in decoder_fn_re().captures_iter(chunk) {
        let (Some(fn_name), Some(arr_name)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        if let Some(elements) = tables.get(arr_name.as_str()).cloned() {
            tables.insert(fn_name.as_str().to_string(), elements);
        }
    }
    for caps in inline_decoder_fn_re().captures_iter(chunk) {
        let (Some(fn_name), Some(body)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        let elements: Vec<String> = string_lit_re()
            .captures_iter(body.as_str())
            .filter_map(|lit| {
                lit.get(1)
                    .or_else(|| lit.get(2))
                    .map(|group| group.as_str().to_string())
            })
            .collect();
        if elements.len() >= 2 {
            tables.insert(fn_name.as_str().to_string(), elements);
        }
    }
    tables
}

/// Join an index chain (`ARR[0]+ARR[1]`, `d(0)+d(1)`, `ARR[0]+'x'`) into the
/// string it builds. Returns None when any piece cannot be resolved or the
/// chain holds fewer than two pieces.
fn resolve_index_chain(
    chain: &str,
    tables: &std::collections::HashMap<String, Vec<String>>,
) -> Option<String> {
    let mut joined = String::new();
    let mut pieces = 0usize;
    for caps in piece_re().captures_iter(chain) {
        if let Some(name) = caps.get(1) {
            let index: usize = caps.get(2)?.as_str().parse().ok()?;
            joined.push_str(tables.get(name.as_str())?.get(index)?);
            pieces += 1;
        } else if let Some(name) = caps.get(3) {
            let index: usize = caps.get(4)?.as_str().parse().ok()?;
            joined.push_str(tables.get(name.as_str())?.get(index)?);
            pieces += 1;
        } else if let Some(lit) = caps.get(5).or_else(|| caps.get(6)) {
            joined.push_str(lit.as_str());
            pieces += 1;
        }
    }
    if pieces >= 2 && !joined.is_empty() {
        Some(joined)
    } else {
        None
    }
}

/// Decode an even-length hex string, or None when it is not valid hex text.
fn hex_decode(hex: &str) -> Option<String> {
    if hex.len() % 2 != 0 || hex.is_empty() {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        let hi = char::from(raw[i]).to_digit(16)?;
        let lo = char::from(raw[i + 1]).to_digit(16)?;
        bytes.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Does the decoded text read as text (the b64 pass's 80% printable rule)?
fn is_mostly_printable_text(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let printable = text
        .chars()
        .filter(|ch| matches!(ch, '\t' | '\n' | '\r') || (' '..='\x7e').contains(ch))
        .count();
    printable * 100 / text.len() >= 80
}

/// Fold `` `a${'b'}${42}c` `` to `ab42c`. Returns None when any interpolation
/// is not a plain literal (a variable interpolation is runtime data).
fn fold_template(literal: &str) -> Option<String> {
    let inner = literal.strip_prefix('`')?.strip_suffix('`')?;
    let mut out = String::new();
    let mut rest = inner;
    loop {
        match rest.find("${") {
            None => {
                out.push_str(rest);
                break;
            }
            Some(start) => {
                out.push_str(&rest[..start]);
                let after = &rest[start + 2..];
                let end = after.find('}')?;
                let expr = &after[..end];
                let caps = template_expr_re().captures(expr)?;
                let piece = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .map(|g| g.as_str().to_string())
                    .or_else(|| caps.get(3).map(|g| g.as_str().to_string()))?;
                out.push_str(&piece);
                rest = &after[end + 1..];
            }
        }
    }
    if out.len() > MAX_DECODED_LENGTH {
        return None;
    }
    Some(out)
}

fn push(out: &mut Vec<DecodedBlob>, text: String, label: &'static str, line: usize, budget: usize) {
    if out.len() >= budget || text.is_empty() || text.len() > MAX_DECODED_LENGTH {
        return;
    }
    out.push(DecodedBlob { text, label, line });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(chunk: &str) -> Vec<String> {
        decode_chunk(chunk, 1, 50).into_iter().map(|b| b.text).collect()
    }

    #[test]
    fn string_array_direct_index_joins() {
        let got = texts("var _0xa=['sk_live_','51H7xK2m']; const k=_0xa[0]+_0xa[1];");
        assert!(got.iter().any(|t| t == "sk_live_51H7xK2m"), "{got:?}");
    }

    #[test]
    fn decoder_fn_rotation_resolves() {
        let got = texts(
            "function d(i){return ['live','sk_','51H7','xK2m'][i];} const k=d(1)+d(0)+'_'+d(2)+d(3);",
        );
        assert!(got.iter().any(|t| t == "sk_live_51H7xK2m"), "{got:?}");
    }

    #[test]
    fn hex_buffer_decodes() {
        let got = texts(
            "const h='736b5f6c6976655f396638613762366335643465336632613162'; const k=Buffer.from(h,'hex').toString();",
        );
        assert!(
            got.iter().any(|t| t == "sk_live_9f8a7b6c5d4e3f2a1b"),
            "{got:?}"
        );
    }

    #[test]
    fn template_literal_folds() {
        let got = texts("const k = `sk_${'live'}${'_9f8a'}${'7b6c5d'}`;");
        assert!(got.iter().any(|t| t == "sk_live_9f8a7b6c5d"), "{got:?}");
    }

    #[test]
    fn unresolvable_chain_is_dropped_not_guessed() {
        // Index 9 does not exist in a 2-element table: the chain must not
        // produce a partial join.
        let got = texts("var _0xa=['sk_live_','51H7']; const k=_0xa[0]+_0xa[9];");
        assert!(!got.iter().any(|t| t.contains("sk_live_51H7")), "{got:?}");
    }

    #[test]
    fn decode_escapes_multibyte_before_u_escape_does_not_panic() {
        let got = decode_escapes("�\\u0041");
        assert_eq!(got, "�A");
    }

    #[test]
    fn non_literal_template_is_not_folded() {
        let got = texts("const k = `sk_live_${userId}`;");
        assert!(!got.iter().any(|t| t.starts_with("sk_live_")), "{got:?}");
    }
}

/// Turn `105,102,114` into `ifr`.
fn decode_char_codes(args: &str) -> String {
    let mut out = String::new();
    for part in args.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let parsed = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"))
        {
            u32::from_str_radix(hex, 16)
        } else {
            part.parse::<u32>()
        };
        match parsed {
            Ok(code) if code <= 0x10FFFF => match char::from_u32(code) {
                Some(ch) => out.push(ch),
                None => return String::new(),
            },
            _ => return String::new(),
        }
    }
    out
}

/// Turn the escapes in a literal into the characters they stand for. A `\xNN`
/// escape is one byte, so a multi-byte character written as several escapes comes
/// back byte for byte.
fn decode_escapes(value: &str) -> String {
    if !value.contains('\\') {
        return value.to_string();
    }
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 1 < bytes.len() {
            match bytes[index + 1] {
                b'x' if index + 3 < bytes.len() => {
                    if let Some(hex) = std::str::from_utf8(&bytes[index + 2..index + 4]).ok() {
                        if let Ok(byte) = u8::from_str_radix(hex, 16) {
                            out.push(byte);
                            index += 4;
                            continue;
                        }
                    }
                }
                b'u' if index + 5 < bytes.len() => {
                    if let Some(hex) = std::str::from_utf8(&bytes[index + 2..index + 6]).ok() {
                        if let Ok(code) = u32::from_str_radix(hex, 16) {
                        if let Some(ch) = char::from_u32(code) {
                            let mut buffer = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
                            index += 6;
                            continue;
                        }
                        }
                    }
                }
                b'n' => {
                    out.push(b'\n');
                    index += 2;
                    continue;
                }
                b'r' => {
                    out.push(b'\r');
                    index += 2;
                    continue;
                }
                b't' => {
                    out.push(b'\t');
                    index += 2;
                    continue;
                }
                b'\\' => {
                    out.push(b'\\');
                    index += 2;
                    continue;
                }
                b'\'' => {
                    out.push(b'\'');
                    index += 2;
                    continue;
                }
                b'"' => {
                    out.push(b'"');
                    index += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Go's `url.PathUnescape`. Returns `None` on a malformed escape, which the caller
/// treats as "nothing recovered".
fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok()?;
            let byte = u8::from_str_radix(hex, 16).ok()?;
            out.push(byte);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

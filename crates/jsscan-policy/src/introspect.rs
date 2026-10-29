//! Decoding credential structure offline.
//!
//! Ported from `internal/introspect`. Three decoders, one rule: **an inconclusive
//! check is never evidence of anything.** Nothing here verifies a signature, calls a
//! provider, or claims a token is invalid.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

/// The offline view of a JWT payload.
///
/// `expired` means the `exp` claim lies in the past — recorded as metadata, never as
/// a verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub iss: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sub: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub aud: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub exp: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub expired: bool,
    pub valid: bool,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Parse the middle segment of a three-segment JWT. The signature is never
/// verified offline — there is no key — so only structure is read.
pub fn decode_jwt(token: &str) -> Result<Claims, String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
        return Err("not a three-segment JWT".to_string());
    }
    let raw = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|err| format!("payload not base64url: {err}"))?;
    let payload: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|err| format!("payload not JSON: {err}"))?;

    let mut claims = Claims {
        valid: true,
        ..Claims::default()
    };
    claims.iss = string_field(&payload, "iss");
    claims.sub = string_field(&payload, "sub");
    claims.role = string_field(&payload, "role");

    if let Some(aud) = payload.get("aud") {
        claims.aud = match aud {
            serde_json::Value::String(value) => value.clone(),
            serde_json::Value::Array(values) => values
                .first()
                .map(|value| match value {
                    serde_json::Value::String(text) => text.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default(),
            _ => String::new(),
        };
    }

    if let Some(exp) = payload.get("exp").and_then(|value| value.as_f64()) {
        if exp > 0.0 {
            claims.exp = exp as i64;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            claims.expired = claims.exp < now;
        }
    }

    Ok(claims)
}

fn string_field(payload: &serde_json::Value, name: &str) -> String {
    payload
        .get(name)
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string()
}

/// Reconstruct the 48-bit AWS account number from an access key id.
///
/// AWS generates ids in RFC4648 base32: the 16 characters after the 4-character
/// prefix decode to 80 bits, of which the low 48 are the account number. A body
/// character outside `A-Z2-7` cannot be decoded by this scheme, and the function
/// reports `None` rather than guessing.
pub fn aws_account_id(value: &str) -> Option<String> {
    if value.len() != 20 {
        return None;
    }
    match &value[..4] {
        "AKIA" | "ASIA" | "ABIA" | "ACCA" => {}
        _ => return None,
    }
    let mut bits: u64 = 0;
    for byte in value.as_bytes()[4..].iter() {
        let index = base32_index(*byte)?;
        bits = (bits << 5) | index as u64;
    }
    let account = bits & ((1u64 << 48) - 1);
    Some(format!("{account:012}"))
}

fn base32_index(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}

/// The checksum state of a GitHub classic token.
///
/// GitHub documents a CRC32 encoded Base62 in the last six characters of a classic
/// token's body. That scheme could **not** be reproduced offline against documented
/// samples: three CRC variants times five plausible alphabets times two digit
/// orders all miss. Following the repo's standing rule that an inconclusive check is
/// never evidence of anything, this always answers `unknown` — no
/// `INVALID_CHECKSUM` demote is emitted, and changing that requires a pinned sample
/// from a genuinely issued token.
pub const GH_CHECKSUM_UNKNOWN: &str = "unknown";

/// Kept as a function because that is the Go shape; the answer is constant.
pub fn gh_checksum_status(value: &str) -> &'static str {
    let bytes = value.as_bytes();
    if bytes.len() < 4 || bytes[3] != b'_' || !value.starts_with("gh") {
        return GH_CHECKSUM_UNKNOWN;
    }
    match bytes[2] {
        b'p' | b'o' | b'u' | b's' | b'r' => GH_CHECKSUM_UNKNOWN,
        _ => GH_CHECKSUM_UNKNOWN,
    }
}

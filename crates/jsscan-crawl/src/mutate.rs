//! Mutating an identifier into a different value of the same shape.
//!
//! Ported from `kindPreference` and `differentValue` in `internal/crawl/authdiff.go`.
//! This is the step that turns "the endpoint answered both clients" into "a *different*
//! identifier still returned a matching object" — without it, auth-diff has nothing to
//! compare.
//!
//! Two rules decide which value is mutated and what it becomes:
//!
//! - **The most unambiguous kind wins.** `int` (0) beats `uuid` (1), `email` (2),
//!   `token` (3), `slug` (4). An endpoint that answers identically for `42` and `43` is
//!   a much stronger statement than one that answers identically for two slugs.
//! - **The replacement keeps the shape.** An int increments, a UUID is regenerated, a
//!   slug gains a suffix, and email/token take a *different exemplar the crawl actually
//!   saw* — never an invented one, because a made-up token tests nothing.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::observed::{ObservedValues, KIND_EMAIL, KIND_INT, KIND_SLUG, KIND_TOKEN, KIND_UUID};

/// Lower is more unambiguous. `hash` and `date` are absent on purpose: the Go table
/// omits them, so they never win the choice.
pub fn kind_preference(kind: &str) -> u8 {
    match kind {
        KIND_INT => 0,
        KIND_UUID => 1,
        KIND_EMAIL => 2,
        KIND_TOKEN => 3,
        KIND_SLUG => 4,
        // An unranked kind sorts last rather than first, so it can never displace a
        // ranked candidate.
        _ => u8::MAX,
    }
}

/// A value of the same kind as `current` that is not `current`.
pub fn different_value(kind: &str, current: &str, observed: &ObservedValues) -> Option<String> {
    match kind {
        KIND_INT => {
            let number: i64 = current.parse().ok()?;
            Some((number + 1).to_string())
        }
        KIND_UUID => {
            let generated = random_uuid_v4();
            if generated.is_empty() {
                None
            } else {
                Some(generated)
            }
        }
        KIND_SLUG => Some(format!("{current}-2")),
        KIND_EMAIL | KIND_TOKEN => observed.alternative(kind, current).map(str::to_string),
        _ => None,
    }
}

/// A version-4-shaped UUID.
///
/// Seeded from the clock and mixed with a xorshift: this is a probe value that must not
/// collide with the previous one, not key material. Go uses `crypto/rand` here; the
/// distinction is recorded because a reader would otherwise assume these were
/// unpredictable.
pub fn random_uuid_v4() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);

    let mut state = nanos | 1;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut bytes = [0u8; 16];
    for chunk in bytes.chunks_mut(8) {
        let word = next().to_be_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant

    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_int_increments() {
        let observed = ObservedValues::new();
        assert_eq!(
            different_value(KIND_INT, "42", &observed),
            Some("43".to_string())
        );
        assert_eq!(different_value(KIND_INT, "not-a-number", &observed), None);
    }

    #[test]
    fn a_slug_gains_a_suffix() {
        let observed = ObservedValues::new();
        assert_eq!(
            different_value(KIND_SLUG, "bottom-left", &observed),
            Some("bottom-left-2".to_string())
        );
    }

    #[test]
    fn a_uuid_is_regenerated_and_stays_version_4() {
        let observed = ObservedValues::new();
        let first = different_value(KIND_UUID, "3f1a9c72-5b8e-4d06-9a12-7c4e8b05a1c3", &observed)
            .expect("generated");
        assert_ne!(first, "3f1a9c72-5b8e-4d06-9a12-7c4e8b05a1c3");
        assert_eq!(&first[14..15], "4", "version nibble: {first}");
        assert!(matches!(&first[19..20], "8" | "9" | "a" | "b"), "{first}");
    }

    #[test]
    fn an_email_or_token_needs_a_witnessed_alternative() {
        let empty = ObservedValues::new();
        assert_eq!(different_value(KIND_EMAIL, "a@b.test", &empty), None);
        assert_eq!(
            different_value(KIND_TOKEN, "0123456789abcdef0123456789abcdef", &empty),
            None
        );

        let observed = ObservedValues::collect([
            "https://a.test/u/someone@example.test",
            "https://a.test/u/other@example.test",
        ]);
        assert_eq!(
            different_value(KIND_EMAIL, "someone@example.test", &observed),
            Some("other@example.test".to_string())
        );
    }

    #[test]
    fn the_ranking_prefers_an_int_over_a_slug() {
        assert!(kind_preference(KIND_INT) < kind_preference(KIND_SLUG));
        assert!(kind_preference(KIND_UUID) < kind_preference(KIND_TOKEN));
        assert_eq!(kind_preference("unranked"), u8::MAX);
    }
}

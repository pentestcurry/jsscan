//! The entropy layer: what makes a long string candidate key material.
//!
//! Ported from `internal/secrets/secrets.go`: the constants block, `commonWordList`
//! / `commonWordSet`, `calculateEntropy`, `containsCommonWord`, `entropyOk` and
//! `validateHighEntropy`.
//!
//! `entropyOk` is a chain of rejections, and every one of them is a shape that a
//! minified bundle is full of: a short value, a single character class, a digit
//! run, an identifier, a repeated character, a path or URL, short hex, and finally
//! a value whose entropy sits below the floor. The common-word escape is the subtle
//! one: genuine random material almost never spells a dictionary word across fifty
//! characters, but a `test`-stuffed sample string sits well below 5.0 bits.
//!
//! **One Go quirk is reproduced deliberately.** `calculateEntropy` counts runes but
//! divides by the *byte* length. For ASCII the two agree; for a non-ASCII value the
//! result differs from a pure-rune implementation. The port keeps the quirk,
//! because the stored entropy column of every existing row was computed this way.

use crate::filters::{is_false_positive, is_value_stopword, looks_like_identifier};
use crate::util::{all_digits, has_mixed_character_classes, is_hex_only};

/// Below this, a value is too short to be a key.
pub const ENTROPY_MIN_LENGTH: usize = 20;
/// The generic family's floor.
pub const ENTROPY_THRESHOLD: f64 = 4.2;
/// The common-word escape: at or above this, a dictionary word inside the value
/// does not disqualify it.
pub const ENTROPY_WORD_ESCAPE: f64 = 5.0;
/// A config-like source (`.env`, `config.json`) is scanned with this lower floor:
/// that is where weaker-but-real credentials live.
pub const CFG_ENTROPY_FLOOR: f64 = 3.5;
/// Keep the highest-entropy N hits per body.
pub const MAX_ENTROPY_HITS_PER_BODY: usize = 50;

/// The SecretBench "has_words" test distilled: words that appear, tokenised, in
/// the placeholder/sample strings people put where a key belongs.
const COMMON_WORDS: &str = "account alerts always appear application asset Bucket changeme \
client code complete compute connection console content continue cookie credential credential \
database default deleted demo develop enable entire establish environment expired example fail \
folder format function global headers hidden include invalid item localhost location message \
missing module network object option outdated password placeholder please private prompt public \
replace request required response result sample schema schema search secret security service \
setting signin simple site stack standard status string table temporary test testing timeout \
token under update usage user value variable version word";

/// Shannon entropy with the Go implementation's exact arithmetic: rune
/// frequencies, byte length.
pub fn calculate_entropy(value: &str) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts: std::collections::HashMap<char, usize> = std::collections::HashMap::new();
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    let length = value.len() as f64;
    let mut entropy = 0.0;
    for count in counts.values() {
        let p = *count as f64 / length;
        entropy -= p * p.log2();
    }
    entropy
}

/// Does a common word of length 4+ appear anywhere inside the lowercased value,
/// regardless of word boundaries? Sample strings name themselves; random
/// credential material does not spell words.
pub fn contains_common_word(value: &str) -> bool {
    if value.len() < 4 {
        return false;
    }
    let lower = value.to_lowercase();
    COMMON_WORDS
        .split_whitespace()
        .any(|word| lower.contains(word))
}

/// `validateHighEntropy`: the generic family's acceptance rule.
pub fn validate_high_entropy(value: &str) -> bool {
    entropy_ok(value, ENTROPY_THRESHOLD)
}

/// The floor is a parameter so a config-like source can be scanned at
/// [`CFG_ENTROPY_FLOOR`].
pub fn entropy_ok(value: &str, floor: f64) -> bool {
    if value.len() < ENTROPY_MIN_LENGTH {
        return false;
    }
    if is_value_stopword(value) {
        return false;
    }
    if !has_mixed_character_classes(value) {
        return false;
    }
    if all_digits(value) {
        return false;
    }
    if looks_like_identifier(value) {
        return false;
    }
    // A single repeated character is not a key, however long.
    let mut chars = value.chars();
    if let Some(first) = chars.next() {
        if chars.all(|ch| ch == first) {
            return false;
        }
    }
    if value.starts_with('/') || value.contains("://") {
        return false;
    }
    if is_hex_only(value) && value.len() < 32 {
        return false;
    }
    // An alphabet constant (base64/base32/Crockford tables, "abcdef…ABCDEF…")
    // carries long sequential runs no random credential produces. This gate is
    // generic-only: a typed detector's own validator decides its shape.
    if has_sequential_run(value, 8) {
        return false;
    }
    // A known false-positive shape is never a high-entropy finding.
    if is_false_positive(value, true) {
        return false;
    }
    let entropy = calculate_entropy(value);
    if contains_common_word(value) && entropy < ENTROPY_WORD_ESCAPE {
        return false;
    }
    entropy >= floor
}

/// Whether the value contains `n` or more consecutive characters stepping by
/// one inside a single class (a-z, A-Z or 0-9), in either direction. Alphabet
/// constants are built from exactly such runs; credential material is not.
fn has_sequential_run(value: &str, n: usize) -> bool {
    let runes: Vec<char> = value.chars().collect();
    if runes.len() < n {
        return false;
    }
    let mut run = 1usize;
    for pair in runes.windows(2) {
        let (prev, cur) = (pair[0], pair[1]);
        let step = cur as i64 - prev as i64;
        let same_class = matches!(
            (prev, cur),
            ('a'..='z', 'a'..='z') | ('A'..='Z', 'A'..='Z') | ('0'..='9', '0'..='9')
        );
        if same_class && (step == 1 || step == -1) {
            run += 1;
            if run >= n {
                return true;
            }
        } else {
            run = 1;
        }
    }
    false
}

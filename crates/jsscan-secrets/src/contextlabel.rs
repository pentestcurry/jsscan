//! The binding-name rule: a value the source *names* as a credential.
//!
//! Ported from `internal/secrets/contextlabel.go` and
//! `contextlabel_extract.go`. The byte-window detector guesses from nearby
//! characters; this reads the name the source binds the value to, which is a
//! fact about it. The name is still evidence, not a verdict: the value's own
//! shape has to pass the same gate, so a placeholder under `apiKey` is still
//! not reported.

use std::collections::BTreeMap;

use crate::engine::{extract, Hit};
use crate::patterns::claimless::valid_context_value;

/// Names that say "credential" on their own.
const WORDS: [&str; 7] = [
    "secret",
    "token",
    "password",
    "passwd",
    "passphrase",
    "credential",
    "credentials",
];

/// Names that say it only in combination: `apiKey` yes, `notAKey` no.
const COMPOUNDS: [&str; 15] = [
    "apikey",
    "apisecret",
    "secretkey",
    "masterkey",
    "accesskey",
    "privatekey",
    "signingkey",
    "encryptionkey",
    "clientsecret",
    "authtoken",
    "accesstoken",
    "refreshtoken",
    "sessiontoken",
    "idtoken",
    "bearertoken",
];

/// The unnamed high-entropy family — the noise the label rule promotes.
pub const HIGH_ENTROPY_TYPE: &str = "high_entropy_string";
/// The type a value gets when the source names it a credential and the shape agrees.
pub const LABELLED_CREDENTIAL_TYPE: &str = "labelled_credential";

/// Whether a binding name says the value is a credential and the value itself
/// is worth reporting.
pub fn context_label(label: &str, value: &str) -> bool {
    if label.is_empty() || value.is_empty() {
        return false;
    }
    label_says_credential(label) && valid_context_value(value)
}

/// Whether a binding name names a credential, ignoring the value's shape.
pub(crate) fn label_says_credential(label: &str) -> bool {
    let words = label_words(label);
    let Some(last) = words.last() else {
        return false;
    };
    if WORDS.contains(&last.as_str()) {
        return true;
    }
    let joined = words.join("");
    COMPOUNDS.iter().any(|compound| joined.ends_with(compound))
}

/// Split a binding name on its separators and camel-case humps.
fn label_words(label: &str) -> Vec<String> {
    let runes: Vec<char> = label.chars().collect();
    let mut words = Vec::new();
    let mut current = String::new();
    let flush = |current: &mut String, words: &mut Vec<String>| {
        if !current.is_empty() {
            words.push(current.to_lowercase());
            current.clear();
        }
    };

    for (index, &character) in runes.iter().enumerate() {
        match character {
            '_' | '-' | '.' | ' ' | '/' => flush(&mut current, &mut words),
            _ if character.is_uppercase() && index > 0 => {
                let previous = runes[index - 1];
                let next = runes.get(index + 1).copied().unwrap_or('\0');
                if previous.is_lowercase()
                    || previous.is_numeric()
                    || (previous.is_uppercase() && next.is_lowercase())
                {
                    flush(&mut current, &mut words);
                }
                current.push(character);
            }
            _ => current.push(character),
        }
    }
    flush(&mut current, &mut words);
    words
}

/// Extract, then apply the source's binding names.
///
/// A named high-entropy value is promoted to `labelled_credential`; a value the
/// byte-window detector claimed but the source names something else goes back to
/// being an unnamed string. A typed finding keeps its type.
pub fn extract_with_labels(
    body: &[u8],
    source_url: &str,
    labels: &BTreeMap<String, String>,
) -> Vec<Hit> {
    let mut found = extract(body, source_url);
    if labels.is_empty() {
        return found;
    }
    for hit in &mut found {
        let Some(label) = labels.get(&hit.value) else {
            continue;
        };
        if label.is_empty() {
            continue;
        }
        match hit.type_name {
            HIGH_ENTROPY_TYPE => {
                if !context_label(label, &hit.value) {
                    continue;
                }
                hit.type_name = LABELLED_CREDENTIAL_TYPE;
                hit.severity = "medium".to_string();
                hit.description =
                    "Credential-named value (the source's binding name says so)".to_string();
                hit.label = label.clone();
            }
            "credential_context_string" => {
                if label_says_credential(label) {
                    continue;
                }
                hit.type_name = HIGH_ENTROPY_TYPE;
                hit.severity = "low".to_string();
                hit.description =
                    "Unnamed high-entropy string (the source names it something else)".to_string();
                hit.label = label.clone();
            }
            _ => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_name_is_not_a_credential() {
        assert!(!context_label("key", "Xq7bRt2mK9pLwZ4vN8cY"));
        assert!(!context_label("keyboard", "Xq7bRt2mK9pLwZ4vN8cY"));
    }

    #[test]
    fn a_camel_hump_names_the_credential() {
        assert!(context_label("masterKey", "Xq7bRt2mK9pLwZ4vN8cY"));
        assert!(context_label("client_secret", "Xq7bRt2mK9pLwZ4vN8cY"));
    }
}

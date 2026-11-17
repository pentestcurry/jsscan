//! Secret detection, ported from `internal/secrets`.
//!
//! The detection half is pure: no network, no clock unless a caller supplies one. The
//! verifier lives beside it in [`verify`] and owns no HTTP client either — its transport
//! is injected, so the rules are testable without a provider and the runner owns the
//! egress, the pacing and the SSRF guard.

use std::sync::OnceLock;

pub mod b64;
pub mod confidence;
pub mod contextlabel;
pub mod decode;
pub mod discipline;
pub mod engine;
pub mod entropy;
pub mod filters;
pub mod note;
pub mod pattern;
pub mod patterns;
pub mod util;
pub mod verify;
pub mod verify_aws;

#[cfg(test)]
mod tests_port;

pub use b64::{base64_blob_pattern, decode_base64_text};
pub use confidence::determine_confidence;
pub use contextlabel::{
    context_label, extract_with_labels, HIGH_ENTROPY_TYPE, LABELLED_CREDENTIAL_TYPE,
};
pub use decode::{decode_chunk, DecodedBlob};
pub use discipline::{
    no_bench_row_reason, no_validator_reason, no_verifier_reason, MAX_NO_BENCH_ROW, NO_BENCH_ROW,
    NO_VALIDATOR, NO_VERIFIER,
};
pub use engine::{extract, extract_typed, Hit};
pub use entropy::{
    calculate_entropy, contains_common_word, entropy_ok, validate_high_entropy, CFG_ENTROPY_FLOOR,
    ENTROPY_THRESHOLD, ENTROPY_WORD_ESCAPE,
};
pub use filters::{
    config_like_url, is_false_positive, looks_like_identifier, public_by_design_type,
};
pub use note::{is_public_by_design, note_for};
pub use pattern::{Pattern, REGISTRY_ORDER};
pub use patterns::{
    ai_patterns, claimless_patterns, core_mid_patterns, core_patterns, core_tail_patterns,
    entropy_pattern, extended_patterns, keyword_patterns, monday_patterns, provider_patterns,
    provider_patterns2, wave9_patterns,
};
pub use verify::{
    check, is_verifiable, run_check, verify_all, Candidate, Check, Context, Dialer, Endpoint,
    ProbeRequest, ProbeResponse, Transport, Verdict, MAX_CHECKS, VERIFIABLE,
};

/// The whole registry, in the order that decides who claims a value.
///
/// This is `patterns` in `internal/secrets/secrets.go` line 106, transcribed:
///
/// ```text
/// extended, ai, provider, provider2, monday, keyword, wave9, core, entropy
/// ```
///
/// The split of `core` into three files is a port artefact — `core_mid` and
/// `core_tail` are contiguous parts of the same Go slice — so they concatenate in
/// their source order, with the claimless supplements at the end of `core` and the
/// generic entropy family last.
///
/// **Do not reorder this.** A specific detector must get first claim on a value, so
/// a routable GitLab token is not reported as a plain one, and a value a specific
/// pattern claimed is not also reported as an unnamed high-entropy string.
pub fn registry() -> &'static [&'static Pattern] {
    static ALL: OnceLock<Vec<&'static Pattern>> = OnceLock::new();

    ALL.get_or_init(|| {
        let slices: [&[Pattern]; 11] = [
            extended_patterns(),
            ai_patterns(),
            provider_patterns(),
            provider_patterns2(),
            monday_patterns(),
            keyword_patterns(),
            wave9_patterns(),
            core_patterns(),
            core_mid_patterns(),
            core_tail_patterns(),
            claimless_patterns(),
        ];

        let mut all: Vec<&'static Pattern> = Vec::new();
        for slice in slices {
            all.extend(slice.iter());
        }
        // The generic family is appended last, never inside the loop above: it is
        // the one entry whose position is a correctness property.
        all.extend(entropy_pattern().iter());
        all
    })
}

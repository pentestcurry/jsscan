//! The detector record and the ordering rule that arbitrates between detectors.
//!
//! Ported from the `pattern` struct in `internal/secrets/secrets.go`.
//!
//! **Order is the arbitration rule, and it is not incidental.** The registry is
//! one ordered list:
//!
//! 1. specific shapes (a provider's own prefix and alphabet),
//! 2. supplemental detectors that are `claimless` — they may only claim a value
//!    no specific detector named,
//! 3. the generic entropy family, last.
//!
//! A value claimed by a specific detector is recorded as named, and the generic
//! family skips it. Turning this into a map keyed by type would silently change
//! which detector owns a value, and therefore its severity and its verifier.
//! `REGISTRY_ORDER` names the slices so the assembly code reads in that order.

use regex::Regex;

/// One detector.
pub struct Pattern {
    /// The detector's regex. RE2 syntax: no lookbehind and no backreferences,
    /// which is why the length rules live in `validate`, not in the pattern.
    pub regex: Regex,
    /// The type written to `scan_secrets.type`.
    pub type_name: &'static str,
    pub severity: &'static str,
    pub description: &'static str,
    /// Length/alphabet rule. RE2 cannot express a counted repeat that will not
    /// truncate a longer value, so the shape is checked here instead.
    pub validate: Option<fn(&str) -> bool>,
    /// A context the match must not appear in — used only for AWS presigned
    /// URLs, which look like credentials and are not.
    pub exclude_context: Option<Regex>,
    /// A stronger body check where the regex is a necessary but not sufficient
    /// condition (PEM bodies).
    pub body_check: Option<fn(&str) -> bool>,
    /// Runs last; the unnamed high-entropy family.
    pub generic: bool,
    /// May only claim a value no specific detector already named.
    pub claimless: bool,
}

/// The order the registry is assembled in.
///
/// Specific shapes first, supplemental claimless detectors next, the generic
/// entropy family last. The detector files fill these slices; the extraction
/// engine walks the concatenation and never reorders it.
pub const REGISTRY_ORDER: [&str; 8] = [
    "extended",
    "ai",
    "provider",
    "provider2",
    "monday",
    "keyword",
    "wave9",
    "core",
];

//! The detector slices, in registry order.
//!
//! Each module owns one slice of `Pattern`s. The registry concatenates them in
//! the order declared here — specific shapes first, supplemental claimless
//! detectors next, the generic entropy family last — because that order is what
//! arbitrates between two detectors that both match a value.

pub mod ai;
pub mod claimless;
pub mod core;
pub mod core_mid;
pub mod core_tail;
pub mod extended;
pub mod families;
pub mod keyword;
pub mod providers2;
pub mod wave9;

pub use ai::ai_patterns;
pub use claimless::claimless_patterns;
pub use core::core_patterns;
pub use core_mid::core_mid_patterns;
pub use core_tail::core_tail_patterns;
pub use extended::{entropy_pattern, extended_patterns};
pub use families::provider_patterns;
pub use keyword::keyword_patterns;
pub use providers2::{monday_patterns, provider_patterns2};
pub use wave9::wave9_patterns;

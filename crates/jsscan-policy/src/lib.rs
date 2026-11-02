//! Offline credential introspection and the triage policy.
//!
//! Ported from `internal/introspect` and (next) `internal/policy`. Everything here
//! is offline and deterministic: no network, no key material, no verification. The
//! output is metadata that backfills `scan_secrets.token_meta_json` next to the
//! policy verdict.

#[cfg(test)]
mod go_suite;
pub mod introspect;
pub mod policy;

pub use introspect::{aws_account_id, decode_jwt, gh_checksum_status, Claims, GH_CHECKSUM_UNKNOWN};
pub use policy::{
    classify, Finding, Meta, Peer, Result as PolicyResult, STATUS_DEMOTED, STATUS_ESCALATED,
    STATUS_INVALID, STATUS_NEEDS_BIND, STATUS_UNCLASSIFIED,
};

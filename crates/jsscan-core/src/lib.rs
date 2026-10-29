//! Shared types and helpers for the platform.
//!
//! Phase 0 delivered the test helper every later crate depends on. Phase 1 adds
//! the stored data shapes and the timestamp format, because the store has to
//! write them and the API will later serve them.

pub mod model;
pub mod testtemp;
pub mod timeutil;
pub mod tlsinfo;

pub use model::{
    Event, FindingRow, Options, ParamRow, Scan, ScanListItem, SecretRow, Status, UrlRow,
};
pub use timeutil::now_rfc3339_nano;

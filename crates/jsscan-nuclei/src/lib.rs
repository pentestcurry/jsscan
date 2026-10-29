//! Nuclei: the result shape, smart targeting, and the scan driver.
//!
//! The one rule that matters in [`result`] is in `normalise`: **nuclei v3 nests
//! `severity`, `tags`, `reference` and `description` under `info`, while v2 put them at
//! the top level.** The Go comment records what reading only the top level cost — every
//! finding arrived with an empty severity, so the severity filters and the severity
//! summary never had anything to work with. The nested block wins when it is present,
//! because that is what the running binaries write.
//!
//! Parsing is line-oriented because nuclei emits one JSON object per line; a malformed
//! line is skipped rather than failing the run, since a scan's worth of results should
//! not be lost to one bad line.
//!
//! Two behaviours in [`smart`] are the difference between a stage that finishes and one
//! that cannot: the default tag set is the measured one (1,366 requests per target, not
//! 12,978), and structural path deduplication keeps one `/users/{int}` instead of every
//! id a crawl found.
//!
//! [`scan`] is the driver. It owns grouping, the target cap and coverage accounting, but
//! **not** the process: the binary invocation is injected, so a cancelled pass, a partial
//! result and a missing binary are all testable without nuclei on PATH. [`process`] is
//! the real invocation, with a watchdog that kills the whole process group.
//!
//! Ported from `internal/nuclei/nuclei.go`.

pub mod options;
pub mod process;
pub mod result;
pub mod scan;
pub mod smart;

pub use options::{
    args_for_file, args_for_list, default_options, default_smart_options, extract_domain,
    parse_nuclei_version, Options, SmartOptions,
};
pub use process::{
    get_version, is_available, report_status, scan, scan_from_file, scan_with, templates_dir,
    RunControl, ToolStatus, INSTALL_HINT,
};
pub use result::{parse_jsonl, parse_line, Info, Result};
pub use scan::{scan_smart, ScanResult};
pub use smart::{
    merge_tags, normalize_path_pattern, prioritize_targets, select_templates_for_tech, tech_tags,
    SmartTarget, TECH_TECHNOLOGIES,
};

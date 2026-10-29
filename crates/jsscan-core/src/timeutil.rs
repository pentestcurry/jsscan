//! Time formatting that matches Go's `time.RFC3339Nano`.
//!
//! The store writes timestamps as text and compares them as text, so the port
//! has to produce the same shape: `2026-10-27T10:43:31.123456789Z`, with the
//! fractional part trimmed of trailing zeros and omitted entirely when zero.
//! A different spelling would still sort correctly to the second, but it would
//! make a row-level diff between the two implementations show differences that
//! are not differences.

use std::time::{SystemTime, UNIX_EPOCH};

/// The current UTC time in RFC 3339 with nanosecond precision, `Z` suffix.
pub fn now_rfc3339_nano() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format_unix_nanos(nanos)
}

/// Format nanoseconds since the Unix epoch the way Go's RFC3339Nano does.
pub fn format_unix_nanos(nanos: u128) -> String {
    let secs = (nanos / 1_000_000_000) as i64;
    let frac = (nanos % 1_000_000_000) as u32;

    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let mut out = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if frac != 0 {
        let digits = format!("{frac:09}");
        let trimmed = digits.trim_end_matches('0');
        out.push('.');
        out.push_str(trimmed);
    }
    out.push('Z');
    out
}

/// Days since the Unix epoch to a civil date. Howard Hinnant's algorithm, which
/// is exact for the whole proleptic Gregorian range.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_the_epoch() {
        assert_eq!(format_unix_nanos(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn trims_trailing_zeros_in_the_fraction() {
        assert_eq!(
            format_unix_nanos(1_700_000_000_500_000_000),
            "2023-11-14T22:13:20.5Z"
        );
        assert_eq!(
            format_unix_nanos(1_700_000_000_000_000_001),
            "2023-11-14T22:13:20.000000001Z"
        );
    }

    #[test]
    fn keeps_nine_digits_of_precision() {
        assert_eq!(
            format_unix_nanos(1_700_000_000_123_456_789),
            "2023-11-14T22:13:20.123456789Z"
        );
    }

    #[test]
    fn handles_a_leap_day() {
        // 2024-02-29T12:00:00Z
        assert_eq!(
            format_unix_nanos(1_709_208_000_000_000_000),
            "2024-02-29T12:00:00Z"
        );
    }

    #[test]
    fn now_is_utc_rfc3339() {
        let stamp = now_rfc3339_nano();
        assert!(stamp.ends_with('Z'), "{stamp}");
        assert!(stamp.len() >= 20, "{stamp}");
        assert!(stamp.as_bytes()[4] == b'-', "{stamp}");
    }
}

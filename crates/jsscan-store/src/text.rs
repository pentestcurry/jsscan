//! Reading TEXT columns without panicking on invalid UTF-8.
//!
//! SQLite TEXT is bytes. Go strings are bytes and accept anything; Rust's
//! `String` is UTF-8. The live store contains values that are not valid UTF-8
//! (one finding evidence snippet and 75 secret contexts, both truncated at a
//! byte boundary by the Go implementation), so a strict read fails the whole
//! query for the sake of one row.
//!
//! Lossy is also what the Go API already shows: `encoding/json` substitutes
//! U+FFFD for invalid bytes when it marshals a string. So the read side of both
//! implementations agrees; only the stored bytes differ, and only for rows
//! written before the port.

use rusqlite::types::ValueRef;
use rusqlite::Row;

/// Read a text column, replacing invalid UTF-8 rather than failing.
///
/// A NULL becomes the empty string, matching how the Go store scans an optional
/// text column into a `string` (or leaves its zero value).
pub fn read_text(row: &Row<'_>, index: usize) -> rusqlite::Result<String> {
    Ok(match row.get_ref(index)? {
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
            String::from_utf8_lossy(bytes).into_owned()
        }
        ValueRef::Null => String::new(),
        ValueRef::Integer(value) => value.to_string(),
        ValueRef::Real(value) => value.to_string(),
    })
}

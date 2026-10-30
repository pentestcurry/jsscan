//! JavaScript extraction, on a pure-Rust parser.
//!
//! This crate exists to delete a build-tag fork. The Go implementation parses with
//! `jsluice` (which needs cgo via tree-sitter) and, when cgo is unavailable, falls
//! back to string-literal regexes that find fewer routes and bind no parameters —
//! so a Windows build of the scanner is quietly a worse scanner. `oxc` is pure Rust,
//! which means one implementation everywhere.
//!
//! **Version note.** oxc 0.156 requires rustc 1.97 and this toolchain is 1.95, so the
//! crate pins **0.145** — the newest release that builds here. That pin is a real
//! constraint on the port, not an arbitrary choice, and `docs/RUST_PORT.md` records
//! it.
//!
//! The extraction itself (URLs, call-expression targets, template-literal paths,
//! parameter binding) lands next. This module proves the parser builds and its tree is
//! walkable on this toolchain, which is the dependency risk worth retiring first.

pub mod calls;
pub mod params;
pub mod routes;
pub mod walk;

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

/// Parse a body and report how many top-level statements it has.
///
/// Deliberately a structural answer rather than a boolean: "did it parse" is not
/// observable through this version's `ParserReturn`, and the extractor needs the tree
/// rather than a verdict anyway.
pub fn top_level_statements(source: &str) -> usize {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::mjs()).parse();
    parsed.program.body.len()
}

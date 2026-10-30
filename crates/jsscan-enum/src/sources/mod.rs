//! The free passive sources, one module each.
//!
//! Every source has the same shape — `collect(domain, endpoint, fetch) -> Result<names,
//! error>` — because the differences between them are in the response, not the protocol.
//! The HTTP call is injected everywhere, so every parser in here is tested over canned
//! bytes and none of them needs a network.
//!
//! | source | response | behaviour it preserves |
//! | --- | --- | --- |
//! | [`hackertarget`] | `host,ip` text lines | an error can arrive as `200 OK`; the address is dropped, the host kept |
//! | [`wayback`] | CDX `[[header],[row],…]` | header row skipped; **no** dedupe; wildcards kept so the parent can be recorded |
//! | [`anubis`] | JSON array of names | nothing filtered — junk is the normaliser's to reject |
//! | [`urlscan`] | JSON search results | other domains are **kept**; scope is the caller's job |
//!
//! The two "kept" rows are the ones a tidy-minded port would get wrong. Deduplication
//! belongs to the union in `compare` (a source's repetition is information), and scope
//! belongs to the caller (a source's job is to report what it saw, not to decide what is
//! in bounds).

pub mod anubis;
pub mod certspotter;
pub mod ct;
pub mod github;
pub mod hackertarget;
pub mod urlscan;
pub mod wayback;

/// Build a source URL from its template. **The only place `{domain}` is substituted**,
/// so a prefetch and a parser cannot disagree about the URL — a disagreement shows up as
/// a missing body and a source that silently reports nothing.
pub fn build_url(template: &str, domain: &str) -> String {
    let mut escaped = String::with_capacity(domain.len());
    for byte in domain.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            escaped.push(byte as char);
        } else {
            escaped.push_str(&format!("%{byte:02X}"));
        }
    }
    template.replace("{domain}", &escaped)
}

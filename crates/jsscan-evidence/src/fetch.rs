//! Fetching the evidence sources and turning what answers into rows.
//!
//! Ported from the fetch halves of `internal/evidence/*.go`. The transport is injected:
//! the caller owns the client (public sources get a clean one, the target gets the scan's
//! credentials), and this module owns the URLs, the retry policy, the caps and the mapping
//! from a parse to a row.
//!
//! One source's failure never discards another's rows: each adapter returns its own
//! warnings, and the caller concatenates them.

use std::time::Duration;

use crate::archive::{commoncrawl, wayback_cdx};
use crate::archived::{archive_rows, list_archived, MAX_BODIES, MAX_BYTES};
use crate::collect::collect_openapi;
use crate::hostlists::{certspotter, rapiddns, urlscan};
use crate::openapi::Row;

/// One GET: URL plus extra headers, returning status and body, or why it failed.
pub type Get<'a> = dyn FnMut(&str, &[(String, String)]) -> Result<(u16, Vec<u8>), String> + 'a;

pub const WAYBACK_CDX: &str = "https://web.archive.org/cdx/search/cdx";
pub const WAYBACK_REPLAY: &str = "https://web.archive.org/web";
pub const COMMONCRAWL_INDEX: &str = "https://index.commoncrawl.org";
const ARCHIVE_USER_AGENT: &str = "jsscan-archive/1.0 (authorized security assessment)";

/// Bounds one collection run.
#[derive(Debug, Clone)]
pub struct CollectOptions {
    pub domain: String,
    pub hosts: Vec<String>,
    pub wayback_limit: usize,
    pub wayback_delay: Duration,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            domain: String::new(),
            hosts: Vec::new(),
            wayback_limit: 200,
            wayback_delay: Duration::from_secs(3),
        }
    }
}

#[derive(Debug, Default)]
pub struct Collected {
    pub rows: Vec<Row>,
    pub warnings: Vec<String>,
}

pub fn collect(sources: &[String], opts: &CollectOptions, get: &mut Get<'_>) -> Collected {
    let mut out = Collected::default();
    let mut seen = std::collections::HashSet::new();
    for raw in sources {
        let source = raw.trim().to_lowercase();
        if source.is_empty() || !seen.insert(source.clone()) {
            continue;
        }
        match source.as_str() {
            "openapi" => {
                for host in &opts.hosts {
                    let base = format!("https://{host}");
                    let mut probe = |url: &str| match get(url, &[]) {
                        Ok((status, body)) => Some((status, body)),
                        Err(_) => None,
                    };
                    let found = collect_openapi(&base, host, &mut probe);
                    out.rows.extend(found.rows);
                    out.warnings.extend(found.warnings);
                }
            }
            "wayback" => {
                let mut collected = collect_wayback(opts, get);
                out.rows.append(&mut collected.rows);
                out.warnings.append(&mut collected.warnings);
            }
            "commoncrawl" => {
                let mut collected = collect_commoncrawl(opts, get);
                out.rows.append(&mut collected.rows);
                out.warnings.append(&mut collected.warnings);
            }
            "certspotter" => {
                let endpoint = format!(
                    "https://api.certspotter.com/v1/issuances?domain={}&include_subdomains=true&expand=dns_names",
                    opts.domain.trim()
                );
                let mut parsed = match get(&endpoint, &[]) {
                    Ok((200, body)) => certspotter(&opts.domain, &body),
                    Ok((status, _)) => {
                        let mut parsed = crate::hostlists::Parsed::default();
                        parsed.warnings.push(format!("certspotter: HTTP {status}"));
                        parsed
                    }
                    Err(error) => {
                        let mut parsed = crate::hostlists::Parsed::default();
                        parsed.warnings.push(format!("certspotter: {error}"));
                        parsed
                    }
                };
                out.rows.append(&mut parsed.rows);
                out.warnings.append(&mut parsed.warnings);
            }
            "rapiddns" => {
                let endpoint = format!(
                    "https://rapiddns.io/subdomain/{}?full=1",
                    opts.domain.trim()
                );
                let mut parsed = match get(&endpoint, &[]) {
                    Ok((200, body)) => rapiddns(&opts.domain, &body),
                    Ok((status, _)) => {
                        let mut parsed = crate::hostlists::Parsed::default();
                        parsed.warnings.push(format!("rapiddns: HTTP {status}"));
                        parsed
                    }
                    Err(error) => {
                        let mut parsed = crate::hostlists::Parsed::default();
                        parsed.warnings.push(format!("rapiddns: {error}"));
                        parsed
                    }
                };
                out.rows.append(&mut parsed.rows);
                out.warnings.append(&mut parsed.warnings);
            }
            "urlscan" => {
                let endpoint = format!(
                    "https://urlscan.io/api/v1/search/?q=domain%3A{}&size=100",
                    opts.domain.trim()
                );
                let mut parsed = match get(&endpoint, &[]) {
                    Ok((200, body)) => urlscan(&opts.domain, &body),
                    Ok((status, _)) => {
                        let mut parsed = crate::hostlists::Parsed::default();
                        parsed.warnings.push(format!("urlscan: HTTP {status}"));
                        parsed
                    }
                    Err(error) => {
                        let mut parsed = crate::hostlists::Parsed::default();
                        parsed.warnings.push(format!("urlscan: {error}"));
                        parsed
                    }
                };
                out.rows.append(&mut parsed.rows);
                out.warnings.append(&mut parsed.warnings);
            }
            "archived-bundles" => {
                let mut collected = collect_archived(opts, get);
                out.rows.append(&mut collected.rows);
                out.warnings.append(&mut collected.warnings);
            }
            other => out
                .warnings
                .push(format!("unknown evidence source: {other}")),
        }
    }
    out
}

/// Query the CDX index per host, sequentially, with the archive's own backoff.
fn collect_wayback(opts: &CollectOptions, get: &mut Get<'_>) -> Collected {
    let mut out = Collected::default();
    for (index, host) in opts.hosts.iter().enumerate() {
        if index > 0 && !opts.wayback_delay.is_zero() {
            std::thread::sleep(opts.wayback_delay);
        }
        let endpoint = format!(
            "{WAYBACK_CDX}?url={host}%2F*&output=json&fl=original%2Cstatuscode%2Cmimetype&collapse=urlkey&limit={}",
            opts.wayback_limit
        );
        let mut attempt = 1;
        loop {
            match get(&endpoint, &[("accept".into(), "application/json".into())]) {
                Ok((200, body)) => {
                    let mut parsed = wayback_cdx(host, opts.wayback_limit, &body);
                    out.rows.append(&mut parsed.rows);
                    out.warnings.append(&mut parsed.warnings);
                    break;
                }
                Ok((status, _))
                    if (status == 429 || status == 503 || status == 504) && attempt < 3 =>
                {
                    std::thread::sleep(Duration::from_secs(10 * attempt as u64));
                    attempt += 1;
                }
                Ok((status, _)) => {
                    out.warnings.push(format!("wayback {host}: HTTP {status}"));
                    break;
                }
                Err(error) => {
                    if attempt < 3 {
                        std::thread::sleep(Duration::from_secs(10 * attempt as u64));
                        attempt += 1;
                        continue;
                    }
                    out.warnings.push(format!("wayback {host}: {error}"));
                    break;
                }
            }
        }
    }
    out
}

/// The newest Common Crawl index for the domain.
fn collect_commoncrawl(opts: &CollectOptions, get: &mut Get<'_>) -> Collected {
    let mut out = Collected::default();
    let limit = if opts.wayback_limit == 0 {
        500
    } else {
        opts.wayback_limit
    };
    let listing = match get(
        &format!("{COMMONCRAWL_INDEX}/collinfo.json"),
        &[("accept".into(), "application/json".into())],
    ) {
        Ok((200, body)) => body,
        Ok((status, _)) => {
            out.warnings.push(format!("commoncrawl: HTTP {status}"));
            return out;
        }
        Err(error) => {
            out.warnings.push(format!("commoncrawl: {error}"));
            return out;
        }
    };
    let indexes: Vec<serde_json::Value> = serde_json::from_slice(&listing).unwrap_or_default();
    let Some(id) = indexes
        .first()
        .and_then(|entry| entry.get("id"))
        .and_then(|id| id.as_str())
    else {
        out.warnings.push("commoncrawl: no index list".into());
        return out;
    };
    let endpoint = format!(
        "{COMMONCRAWL_INDEX}/{id}?url={}%2F*&output=json&fl=url%2Cstatus%2Cmime&collapse=urlkey&limit={limit}",
        opts.domain.trim()
    );
    match get(&endpoint, &[("accept".into(), "application/json".into())]) {
        Ok((200, body)) => {
            let mut parsed = commoncrawl(limit, &body);
            out.rows.append(&mut parsed.rows);
            out.warnings.append(&mut parsed.warnings);
        }
        Ok((status, _)) => out.warnings.push(format!("commoncrawl: HTTP {status}")),
        Err(error) => out.warnings.push(format!("commoncrawl: {error}")),
    }
    out
}

/// The archived-bundle **bodies**, not just their rows.
///
/// Ported from `CollectArchivedBundles`. The crawl pass analyses the code the archive kept,
/// so it needs the bytes; the evidence tab only needs the rows and uses `collect` above.
pub fn collect_archived_bodies(
    domain: &str,
    limit: usize,
    max_bodies: usize,
    get: &mut Get<'_>,
) -> (Vec<(crate::archived::ArchivedItem, Vec<u8>)>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut bundles = Vec::new();
    let limit = if limit == 0 { 200 } else { limit };
    let max_bodies = if max_bodies == 0 { 25 } else { max_bodies };

    let endpoint = format!(
        "{WAYBACK_CDX}?url={}%2F*&output=json&fl=timestamp%2Coriginal%2Cmimetype%2Cdigest&collapse=digest&filter=statuscode%3A200&filter=mimetype%3A%28javascript%7Cjson%29&limit={limit}",
        domain.trim()
    );
    let body = match get(&endpoint, &[("accept".into(), "application/json".into())]) {
        Ok((200, body)) => body,
        Ok((status, _)) => {
            warnings.push(format!("archived: cdx HTTP {status}"));
            return (bundles, warnings);
        }
        Err(error) => {
            warnings.push(format!("archived: cdx: {error}"));
            return (bundles, warnings);
        }
    };
    let list = list_archived(limit, &body);
    warnings.extend(list.warnings);

    let mut bytes = 0usize;
    for item in list.items.iter().take(max_bodies) {
        let url = item.replay_url();
        match get(&url, &[("user-agent".into(), ARCHIVE_USER_AGENT.into())]) {
            Ok((200, body)) => {
                if body.len() > MAX_BYTES || bytes + body.len() > MAX_BYTES {
                    warnings.push(format!(
                        "archived: {} byte budget exhausted at {}",
                        MAX_BYTES, item.original
                    ));
                    break;
                }
                bytes += body.len();
                bundles.push((item.clone(), body));
            }
            Ok((status, _)) => warnings.push(format!("archived {}: HTTP {status}", item.original)),
            Err(error) => warnings.push(format!("archived {}: {error}", item.original)),
        }
    }
    (bundles, warnings)
}

/// The opt-in archived-bundle pass: list the captures, then fetch a bounded number.
fn collect_archived(opts: &CollectOptions, get: &mut Get<'_>) -> Collected {
    let mut out = Collected::default();
    let limit = if opts.wayback_limit == 0 {
        200
    } else {
        opts.wayback_limit
    };
    let endpoint = format!(
        "{WAYBACK_CDX}?url={}%2F*&output=json&fl=timestamp%2Coriginal%2Cmimetype%2Cdigest&collapse=digest&filter=statuscode%3A200&filter=mimetype%3A%28javascript%7Cjson%29&limit={limit}",
        opts.domain.trim()
    );
    let body = match get(&endpoint, &[("accept".into(), "application/json".into())]) {
        Ok((200, body)) => body,
        Ok((status, _)) => {
            out.warnings.push(format!("archived: cdx HTTP {status}"));
            return out;
        }
        Err(error) => {
            out.warnings.push(format!("archived: cdx: {error}"));
            return out;
        }
    };
    let list = list_archived(limit, &body);
    let mut bundles: Vec<(crate::archived::ArchivedItem, usize)> = Vec::new();
    let mut bytes = 0usize;
    for item in list.items.iter().take(MAX_BODIES) {
        let url = item.replay_url();
        match get(&url, &[("user-agent".into(), ARCHIVE_USER_AGENT.into())]) {
            Ok((200, body)) => {
                if body.len() > MAX_BYTES || bytes + body.len() > MAX_BYTES {
                    out.warnings.push(format!(
                        "archived: {} byte budget exhausted at {}",
                        MAX_BYTES, item.original
                    ));
                    break;
                }
                bytes += body.len();
                bundles.push((item.clone(), body.len()));
            }
            Ok((status, _)) => out
                .warnings
                .push(format!("archived {}: HTTP {status}", item.original)),
            Err(error) => out
                .warnings
                .push(format!("archived {}: {error}", item.original)),
        }
    }
    let mut parsed = archive_rows(&bundles);
    out.rows.append(&mut parsed.rows);
    out.warnings.append(&mut parsed.warnings);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cdx() -> Vec<u8> {
        br#"[["timestamp","original","mimetype","digest"],
["20240101000000","https://app.test/a.js","text/javascript","aa"],
["20240102000000","https://app.test/b.js","text/javascript","bb"]]"#
            .to_vec()
    }

    #[test]
    fn the_archive_body_pass_enforces_its_byte_budget() {
        assert_eq!(list_archived(10, &cdx()).items.len(), 2);
        let mut served = 0;
        let mut get = |url: &str, _headers: &[(String, String)]| -> Result<(u16, Vec<u8>), String> {
            if url.contains("cdx") {
                return Ok((200, cdx()));
            }
            served += 1;
            // 5 MiB then 4 MiB: the second would cross the 8 MiB pass budget.
            let size = if served == 1 { 5 << 20 } else { 4 << 20 };
            Ok((200, vec![b'x'; size]))
        };
        let (bundles, warnings) = collect_archived_bodies("app.test", 10, 10, &mut get);
        assert_eq!(bundles.len(), 1, "the second body must not be kept");
        assert_eq!(bundles[0].1.len(), 5 << 20);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("byte budget exhausted")),
            "{warnings:?}"
        );
    }
}

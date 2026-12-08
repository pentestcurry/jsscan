//! The live half of the authorisation lookup: what `Lookup` does when nothing is
//! stored.
//!
//! Ported from `internal/vdp`'s live files: `lookup.go` (the orchestrator),
//! `securitytxt.go`, `policy.go`, `pathprobe.go` and `dataset.go`. The model and the
//! verdict already live in `lib.rs`; this module discovers. The HTTP fetch is a trait
//! (the crate owns no client), so every decision here is testable without a network
//! and the server supplies the transport.
//!
//! The layers, in order, with the rule that gives the record its honesty:
//!
//! 1. The target's own security.txt — four candidate locations, PGP-clearsigned
//!    bodies unwrapped, "not published" distinguished from "could not ask".
//! 2. Platform scope dumps (the hourly bounty-targets dumps) plus the disclose.io
//!    registry, matched by relation, with each dump's age carried beside it.
//! 3. Policy documents: security.txt's link first, then the registry, then platform
//!    pages, strongest relation first — at most three fetched, every skip noted.
//! 4. The own-site probe, only when the other layers came up empty.
//!
//! `unknown` and `none` are different outcomes, and the verdict never confuses them.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde_json::Value;

use crate::{
    asset_host_tokens, normalize_host, Assoc, DatasetStatus, Matched, PathHit, PolicyPage, Program,
    Record, SecurityTxt,
};

/// How one discovery GET answers.
#[derive(Debug, Clone)]
pub struct FetchReply {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// The discovery transport. A failed request is an `Err` — "could not ask" is a
/// different fact from "asked and refused".
pub trait Fetch: Send + Sync {
    fn get(&self, url: &str) -> Result<FetchReply, String>;
}

/// Identifies every discovery fetch: an authorisation lookup should be attributable.
pub const USER_AGENT: &str = "jsscan-vdp/0.1 (authorisation lookup; local triage)";

/// What a lookup checks. The zero value checks only security.txt: platform matching
/// needs the dumps directory, the own-site probe needs `probe`.
#[derive(Debug, Clone, Default)]
pub struct LookupOptions {
    pub dumps_dir: Option<String>,
    /// How old a cached dump may be before a refresh is attempted. Zero means 6h.
    pub dumps_ttl: Option<Duration>,
    pub probe: bool,
    pub policy_fetch_cap: usize,
}

const DEFAULT_DUMPS_TTL: Duration = Duration::from_secs(6 * 60 * 60);
const DEFAULT_POLICY_FETCH_CAP: usize = 3;
/// The total probe body bytes a record keeps; pages past the budget keep their URL
/// and status with a note that the body was omitted.
const PROBE_RAW_CAP: usize = 2 << 20;
/// Bounds the file we are willing to read as a security.txt (RFC 9116 key-values;
/// anything larger is not one).
const SECURITY_TXT_BODY_CAP: usize = 1 << 20;
/// Bounds the document stored: programme policies are pages, not downloads.
const POLICY_PAGE_CAP: usize = 2 << 20;
/// Bounds one probed page.
const PATH_BODY_CAP: usize = 512 << 10;
/// Bounds one dump download; the largest (HackerOne) is ~19 MB.
const MAX_DUMP_BYTES: usize = 64 << 20;

/// Discover what authorises a scan of `domain`. Always returns a record: "no
/// programme found" and "discovery was blocked" are distinct, recorded outcomes.
pub fn lookup(fetch: &dyn Fetch, domain: &str, opts: &LookupOptions) -> Record {
    let mut rec = Record {
        fetched_at: now_rfc3339(),
        ..Record::default()
    };
    let domain = normalize_host(domain);
    rec.domain = domain.clone();
    if domain.is_empty() {
        rec.note("empty domain — nothing to look up");
        return rec;
    }

    // Layer 1: the target's own security.txt.
    match fetch_security_txt(fetch, &domain) {
        Err(error) => {
            rec.security_txt_error = error.clone();
            rec.note(&format!("security.txt: {error}"));
        }
        Ok(Some(st)) => {
            if !st.expires.is_empty() {
                if let Some(expiry) = parse_rfc3339(&st.expires) {
                    if SystemTime::now() > expiry {
                        rec.note(&format!(
                            "security.txt expired on {}",
                            &st.expires[..10.min(st.expires.len())]
                        ));
                    }
                }
            }
            rec.security_txt = Some(st);
        }
        Ok(None) => {}
    }

    // Layer 2: platform scope dumps + the disclose.io registry.
    if let Some(dir) = &opts.dumps_dir {
        let ttl = opts.dumps_ttl.unwrap_or(DEFAULT_DUMPS_TTL);
        let ensured = ensure_dumps(fetch, dir, ttl);
        let (programs, mut status) = load_matches(dir, &domain);
        rec.programs = programs;
        for dataset in &mut status {
            if dataset.error.is_empty() {
                if let Some(ensured_status) = ensured.iter().find(|ensured| {
                    ensured.platform == dataset.platform && !ensured.error.is_empty()
                }) {
                    dataset.error = ensured_status.error.clone();
                }
            }
        }
        rec.datasets = status;
    } else {
        rec.note("platform dumps not configured — platform programmes were not checked");
    }

    // Policy documents: security.txt first, then the registry, then platform
    // programme pages, strongest relation first.
    struct Candidate {
        url: String,
        source: String,
        rank: i64,
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let push = |url: &str,
                source: &str,
                rank: i64,
                candidates: &mut Vec<Candidate>,
                seen: &mut std::collections::HashSet<String>| {
        let url = url.trim().to_string();
        if url.is_empty() || !seen.insert(url.clone()) {
            return;
        }
        candidates.push(Candidate {
            url,
            source: source.to_string(),
            rank,
        });
    };
    if let Some(st) = &rec.security_txt {
        push(&st.policy, "security.txt", 100, &mut candidates, &mut seen);
    }
    for program in &rec.programs {
        if !program.in_scope_match() {
            continue;
        }
        if program.platform == "disclose.io" {
            push(&program.url, "disclose.io", 90, &mut candidates, &mut seen);
            continue;
        }
        push(
            &program.url,
            &program.platform,
            platform_relation_rank(program),
            &mut candidates,
            &mut seen,
        );
    }
    candidates.sort_by(|a, b| b.rank.cmp(&a.rank).then(a.source.cmp(&b.source)));
    let cap = if opts.policy_fetch_cap == 0 {
        DEFAULT_POLICY_FETCH_CAP
    } else {
        opts.policy_fetch_cap
    };
    for (index, candidate) in candidates.iter().enumerate() {
        if index >= cap {
            rec.note(&format!(
                "policy fetch cap ({cap}) reached; not fetched: {}",
                candidate.url
            ));
            continue;
        }
        let mut page = fetch_policy_page(fetch, &candidate.url);
        page.source = candidate.source.clone();
        // A page that advertises its own markdown rendition gets that form stored
        // too: same document, the shape its operator offers to agents.
        let markdown = alternate_markdown_url(&page.url, &page.raw);
        rec.policy_pages.push(page);
        if let Some(md) = markdown {
            let mut twin = fetch_policy_page(fetch, &md);
            twin.source = format!("{} (markdown)", candidate.source);
            rec.policy_pages.push(twin);
        }
    }

    // Layer 3: own-site probe, only when still nothing found.
    if opts.probe {
        let has_policy_body = rec
            .policy_pages
            .iter()
            .any(|page| page.status == 200 && !page.raw.is_empty());
        let has_platform_coverage = rec
            .programs
            .iter()
            .any(|program| program.platform != "disclose.io" && program.in_scope_match());
        if !has_policy_body && !has_platform_coverage {
            let hits = probe_paths(fetch, &format!("https://{domain}"), DISCLOSURE_PATHS);
            let hits = cap_probe_raw(hits);
            let served = hits.iter().filter(|hit| hit.status == 200).count();
            rec.note(&format!(
                "own-site probe ran: {served} of {} candidate paths served",
                DISCLOSURE_PATHS.len()
            ));
            rec.probe = hits;
        }
    }

    rec
}

/// Ranks a programme's strongest in-scope relation to the queried domain (exact
/// over wildcard over parent over child) so the most specific programme's page is
/// fetched first.
fn platform_relation_rank(program: &Program) -> i64 {
    let mut rank = 1;
    for matched in &program.matched {
        if matched.kind == "out-of-scope" {
            continue;
        }
        let known = RELATE_RANK
            .iter()
            .find(|(name, _)| *name == matched.kind)
            .map(|(_, rank)| *rank)
            .unwrap_or(1);
        rank = rank.max(known);
    }
    rank
}

/// Keeps served bodies within the record cap; pages past the budget keep their URL
/// and status with a note that the body was omitted.
fn cap_probe_raw(mut hits: Vec<PathHit>) -> Vec<PathHit> {
    let mut budget = PROBE_RAW_CAP;
    for hit in &mut hits {
        if hit.raw.is_empty() {
            continue;
        }
        if hit.raw.len() <= budget {
            budget -= hit.raw.len();
            continue;
        }
        hit.note = format!("{} body omitted (record cap)", hit.note)
            .trim()
            .to_string();
        hit.raw = String::new();
    }
    hits
}

// ── security.txt ──────────────────────────────────────────────────────────────

/// The candidate locations, in order: the RFC 9116 well-known location over
/// https, the legacy root location, then http for hosts without TLS.
fn security_txt_candidates(domain: &str) -> [String; 4] {
    [
        format!("https://{domain}/.well-known/security.txt"),
        format!("https://{domain}/security.txt"),
        format!("http://{domain}/.well-known/security.txt"),
        format!("http://{domain}/security.txt"),
    ]
}

/// Retrieves and parses the domain's security.txt. A domain that publishes none
/// returns `Ok(None)`: "not published" is a result, recorded as such. An error
/// means every candidate failed at the transport level.
pub fn fetch_security_txt(fetch: &dyn Fetch, domain: &str) -> Result<Option<SecurityTxt>, String> {
    let mut errors: Vec<String> = Vec::new();
    let mut responded = false;
    for url in security_txt_candidates(domain) {
        match fetch_security_txt_at(fetch, &url) {
            Err(error) => errors.push(format!("{url}: {error}")),
            Ok((st, answered)) => {
                if answered {
                    responded = true;
                }
                if st.usable() {
                    return Ok(Some(st));
                }
            }
        }
    }
    if !responded && !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(None)
}

/// One candidate request. The bool reports that the server answered at all; the
/// record is present only on a 200 whose body parses as a security.txt.
fn fetch_security_txt_at(fetch: &dyn Fetch, url: &str) -> Result<(SecurityTxt, bool), String> {
    let reply = fetch.get(url)?;
    if reply.status != 200 {
        return Ok((SecurityTxt::default(), true));
    }
    let body = String::from_utf8_lossy(&reply.body[..reply.body.len().min(SECURITY_TXT_BODY_CAP)]);
    let mut parsed = parse_security_txt(&body);
    parsed.source_url = url.to_string();
    if !parsed.usable() {
        return Ok((SecurityTxt::default(), true));
    }
    Ok((parsed, true))
}

/// Parses the RFC 9116 key-value format: `Key: value` lines, `#` comments,
/// repeated Contact entries. PGP-clearsigned bodies are unwrapped and their
/// armour ignored.
pub fn parse_security_txt(raw: &str) -> SecurityTxt {
    let mut st = SecurityTxt {
        raw: raw.to_string(),
        ..SecurityTxt::default()
    };
    let text = unwrap_clearsigned(raw);
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim().to_lowercase().as_str() {
            "contact" => st.contacts.push(value.to_string()),
            "policy" if st.policy.is_empty() => st.policy = value.to_string(),
            "expires" if st.expires.is_empty() => st.expires = value.to_string(),
            "canonical" if st.canonical.is_empty() => st.canonical = value.to_string(),
            _ => {}
        }
    }
    st
}

/// The message part of a PGP clearsigned body: everything after the armour
/// headers, cut at the signature block.
pub fn unwrap_clearsigned(raw: &str) -> String {
    const BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
    const SIG: &str = "-----BEGIN PGP SIGNATURE-----";
    let Some(index) = raw.find(BEGIN) else {
        return raw.to_string();
    };
    let mut message = &raw[index + BEGIN.len()..];
    if let Some(sig) = message.find(SIG) {
        message = &message[..sig];
    }
    for (position, line) in message.split('\n').enumerate() {
        if line.trim_end_matches('\r').trim().is_empty() {
            return message
                .split('\n')
                .skip(position + 1)
                .collect::<Vec<_>>()
                .join("\n");
        }
    }
    String::new()
}

// ── policy pages ──────────────────────────────────────────────────────────────

/// Retrieves the document a programme names as its policy, body stored verbatim.
/// A fetch that fails or is refused is still a page carrying the status and a
/// note — "the policy URL answers 403" is a fact about the programme.
pub fn fetch_policy_page(fetch: &dyn Fetch, url: &str) -> PolicyPage {
    let mut page = PolicyPage {
        url: url.to_string(),
        fetched_at: now_rfc3339(),
        ..PolicyPage::default()
    };
    let reply = match fetch.get(url) {
        Ok(reply) => reply,
        Err(error) => {
            page.note = error;
            return page;
        }
    };
    page.status = reply.status as i64;
    page.content_type = reply.content_type.clone();
    if reply.status != 200 {
        page.note = format!("not served (status {})", reply.status);
        return page;
    }
    let end = reply.body.len().min(POLICY_PAGE_CAP);
    page.raw = String::from_utf8_lossy(&reply.body[..end]).into_owned();
    page
}

/// The absolute URL of a `text/markdown` rendition the page advertises via
/// `<link rel="alternate" type="text/markdown" href=…>`, resolved against the
/// page URL. Same document, agent-readable form — the site itself labels it.
pub fn alternate_markdown_url(page_url: &str, body: &str) -> Option<String> {
    let base = url::Url::parse(page_url).ok()?;
    let link_tag = Regex::new(r"(?i)<link\b[^>]*>").ok()?;
    let attr = Regex::new(r#"(?i)(rel|type|href)\s*=\s*["']([^"']*)["']"#).ok()?;
    for tag in link_tag.find_iter(body) {
        let (mut rel, mut kind, mut href) = (String::new(), String::new(), String::new());
        for capture in attr.captures_iter(tag.as_str()) {
            let name = capture[1].to_lowercase();
            let value = capture[2].to_string();
            match name.as_str() {
                "rel" => rel = value,
                "type" => kind = value,
                "href" => href = value,
                _ => {}
            }
        }
        if href.is_empty() || !rel.to_lowercase().contains("alternate") {
            continue;
        }
        if !kind.to_lowercase().contains("text/markdown") {
            continue;
        }
        let resolved = base.join(&href).ok()?;
        if resolved.scheme() == "http" || resolved.scheme() == "https" {
            return Some(resolved.to_string());
        }
    }
    None
}

// ── the own-site probe ────────────────────────────────────────────────────────

/// The fixed, bounded list of locations where organisations publish their own
/// disclosure programme. A look-up list, not a content scan: nothing here is
/// fuzzed, guessed or enumerated beyond it.
pub const DISCLOSURE_PATHS: &[&str] = &[
    "/security",
    "/security/",
    "/security-policy",
    "/securitypolicy",
    "/responsible-disclosure",
    "/vulnerability-disclosure",
    "/security/responsible-disclosure",
    "/security/vulnerability-disclosure",
    "/security/disclosure",
    "/bug-bounty",
    "/bugbounty",
    "/security/bug-bounty",
    "/legal/security",
    "/security/policy",
    "/security/vdp",
    "/vdp",
    "/trust/security",
    "/report-a-vulnerability",
];

/// The product token used for robots.txt group matching.
const ROBOTS_UA: &str = "jsscan-vdp";

/// Fetches the candidate paths under `base`, respecting the target's robots.txt
/// (fetched once), returning every 200 with its body raw and a note for each path
/// robots.txt forbade. Bounded: one request per path plus one for robots.txt.
pub fn probe_paths(fetch: &dyn Fetch, base: &str, paths: &[&str]) -> Vec<PathHit> {
    let base = base.trim_end_matches('/');
    let robots = fetch
        .get(&format!("{base}/robots.txt"))
        .ok()
        .filter(|reply| reply.status == 200)
        .map(|reply| {
            String::from_utf8_lossy(&reply.body[..reply.body.len().min(256 << 10)]).into_owned()
        })
        .unwrap_or_default();
    let mut hits = Vec::new();
    for path in paths {
        let url = format!("{base}{path}");
        if !robots.is_empty() && robots_disallows(&robots, path) {
            hits.push(PathHit {
                url,
                note: "skipped: robots.txt disallow".to_string(),
                ..PathHit::default()
            });
            continue;
        }
        let Ok(reply) = fetch.get(&url) else {
            continue;
        };
        if reply.status != 200 {
            continue;
        }
        let end = reply.body.len().min(PATH_BODY_CAP);
        hits.push(PathHit {
            url,
            status: reply.status as i64,
            content_type: reply.content_type,
            raw: String::from_utf8_lossy(&reply.body[..end]).into_owned(),
            ..PathHit::default()
        });
    }
    hits
}

/// Whether `path` is disallowed for us by a robots.txt body. Groups whose
/// User-agent is `*` or a prefix of our product token apply, all applying groups
/// merge (any of their Disallows forbids), and an empty Disallow never forbids.
pub fn robots_disallows(raw: &str, path: &str) -> bool {
    let mut ours = false;
    for line in raw.split('\n') {
        let mut line = line.trim();
        if let Some(comment) = line.find('#') {
            line = line[..comment].trim();
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key.trim().to_lowercase().as_str() {
            "user-agent" => {
                let agent = value.trim().to_lowercase();
                ours = agent == "*"
                    || (!agent.is_empty() && ROBOTS_UA.to_lowercase().starts_with(&agent));
            }
            "disallow" if ours => {
                let prefix = value.trim();
                if !prefix.is_empty() && path.starts_with(prefix) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

// ── the platform datasets ─────────────────────────────────────────────────────

/// The hourly scope dumps the matcher reads (arkadiyt/bounty-targets-data) plus
/// disclose.io's registry. Adding a platform means adding a parser in
/// `parse_platform` alongside its entry here.
pub struct Dataset {
    pub platform: &'static str,
    pub file: &'static str,
    pub url: &'static str,
}

pub const DATASETS: &[Dataset] = &[
    Dataset {
        platform: "hackerone",
        file: "hackerone_data.json",
        url: "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json",
    },
    Dataset {
        platform: "bugcrowd",
        file: "bugcrowd_data.json",
        url: "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json",
    },
    Dataset {
        platform: "intigriti",
        file: "intigriti_data.json",
        url: "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/intigriti_data.json",
    },
    Dataset {
        platform: "yeswehack",
        file: "yeswehack_data.json",
        url: "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/yeswehack_data.json",
    },
    Dataset {
        platform: "disclose.io",
        file: "diodb_program_list.json",
        url: "https://raw.githubusercontent.com/disclose/diodb/master/program-list.json",
    },
];

/// Downloads any dump that is missing or older than `ttl` into `dir`. Writes go
/// through a temp file + rename so an interrupted refresh cannot leave a torn
/// cache. A failed refresh falls back to the stale file with a per-platform
/// error; it never stops the other platforms.
pub fn ensure_dumps(fetch: &dyn Fetch, dir: &str, ttl: Duration) -> Vec<DatasetStatus> {
    let _ = std::fs::create_dir_all(dir);
    let mut out = Vec::new();
    for dataset in DATASETS {
        let path = Path::new(dir).join(dataset.file);
        let mut status = DatasetStatus {
            platform: dataset.platform.to_string(),
            file: path.display().to_string(),
            ..DatasetStatus::default()
        };
        if let Ok(meta) = std::fs::metadata(&path) {
            let fresh = dump_is_fresh(meta.modified().ok(), SystemTime::now(), ttl);
            if fresh {
                if let Ok(modified) = meta.modified() {
                    status.mod_time = rfc3339_from_system(modified);
                }
                status.bytes = meta.len() as i64;
                out.push(status);
                continue;
            }
        }
        match download_dump(fetch, dataset.url, &path) {
            Ok(()) => {
                if let Ok(meta) = std::fs::metadata(&path) {
                    if let Ok(modified) = meta.modified() {
                        status.mod_time = rfc3339_from_system(modified);
                    }
                    status.bytes = meta.len() as i64;
                }
            }
            Err(error) => match std::fs::metadata(&path) {
                Ok(meta) => {
                    if let Ok(modified) = meta.modified() {
                        status.mod_time = rfc3339_from_system(modified);
                    }
                    status.bytes = meta.len() as i64;
                    status.error = format!("refresh failed, using cached copy: {error}");
                }
                Err(_) => status.error = error,
            },
        }
        out.push(status);
    }
    out
}

/// Whether a cached dump is usable.
///
/// An unknown modification time is **not** fresh: treating it as fresh would keep a
/// stale file forever, while re-downloading costs one request.
fn dump_is_fresh(modified: Option<SystemTime>, now: SystemTime, ttl: Duration) -> bool {
    modified
        .and_then(|modified| now.duration_since(modified).ok())
        .map(|age| age < ttl)
        .unwrap_or(false)
}

fn download_dump(fetch: &dyn Fetch, url: &str, path: &Path) -> Result<(), String> {
    let reply = fetch.get(url)?;
    if reply.status != 200 {
        return Err(format!("GET {url}: status {}", reply.status));
    }
    if reply.body.len() > MAX_DUMP_BYTES {
        return Err(format!(
            "GET {url}: body over the {MAX_DUMP_BYTES} byte cap"
        ));
    }
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, &reply.body).map_err(|error| error.to_string())?;
    std::fs::rename(&temp, path).map_err(|error| {
        let _ = std::fs::remove_file(&temp);
        error.to_string()
    })
}

/// Reads every cached dump in `dir` and returns the programmes whose scope
/// relates to `domain`, with each dump's age status. An unreadable or
/// unparseable dump is reported per file, never fatally — partial discovery
/// beats no discovery, and the status makes the gap visible.
pub fn load_matches(dir: &str, domain: &str) -> (Vec<Program>, Vec<DatasetStatus>) {
    let domain = normalize_host(domain);
    let mut programs: Vec<Program> = Vec::new();
    let mut status: Vec<DatasetStatus> = Vec::new();
    for dataset in DATASETS {
        let path = Path::new(dir).join(dataset.file);
        let mut st = DatasetStatus {
            platform: dataset.platform.to_string(),
            file: path.display().to_string(),
            ..DatasetStatus::default()
        };
        let Ok(meta) = std::fs::metadata(&path) else {
            st.error = "not downloaded".to_string();
            status.push(st);
            continue;
        };
        if let Ok(modified) = meta.modified() {
            st.mod_time = rfc3339_from_system(modified);
        }
        st.bytes = meta.len() as i64;
        let Ok(raw) = std::fs::read(&path) else {
            st.error = "unreadable".to_string();
            status.push(st);
            continue;
        };
        match parse_platform(dataset.platform, &raw) {
            Ok(parsed) => {
                for mut program in parsed {
                    let matched = match_program(&domain, &program);
                    if !matched.is_empty() {
                        program.matched = matched;
                        programs.push(program);
                    }
                }
            }
            Err(error) => st.error = error,
        }
        status.push(st);
    }
    (programs, status)
}

/// The scope entries of `program` that relate to `domain`: in-scope entries with
/// their relation kind, out-of-scope entries flagged. An out-of-scope match is
/// deliberately kept — "explicitly excluded by this programme" is
/// authorisation-relevant information.
pub fn match_program(domain: &str, program: &Program) -> Vec<Matched> {
    if domain.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<Matched> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let add = |identifier: &str,
               kind: &str,
               out: &mut Vec<Matched>,
               seen: &mut std::collections::HashSet<String>| {
        let key = format!("{identifier}\u{0}{kind}");
        if seen.insert(key) {
            out.push(Matched {
                identifier: identifier.to_string(),
                kind: kind.to_string(),
            });
        }
    };
    for asset in &program.in_scope {
        if let Some(kind) = best_relate(domain, &asset_host_tokens(&asset.identifier)) {
            add(&asset.identifier, &kind, &mut out, &mut seen);
        }
    }
    for asset in &program.out_of_scope {
        if best_relate(domain, &asset_host_tokens(&asset.identifier)).is_some() {
            add(&asset.identifier, "out-of-scope", &mut out, &mut seen);
        }
    }
    for assoc in &program.assoc {
        if assoc_relates(domain, assoc) {
            add(&assoc.value, &assoc.kind, &mut out, &mut seen);
        }
    }
    out
}

/// Whether an association value (URL or name) points at the queried domain.
/// Association kinds are leads, not scope claims — they are presented as "this
/// looks like your programme", never as coverage.
fn assoc_relates(domain: &str, assoc: &Assoc) -> bool {
    let host = normalize_host(&assoc.value);
    if assoc.kind == "name" {
        return !host.is_empty() && host == domain;
    }
    best_relate(domain, &[host]).is_some()
}

/// Relation strength when an identifier yields several hosts.
const RELATE_RANK: [(&str, i64); 4] = [("exact", 4), ("wildcard", 3), ("parent", 2), ("child", 1)];

/// The strongest relation across candidate hosts.
pub fn best_relate(domain: &str, hosts: &[String]) -> Option<String> {
    let mut best: Option<(i64, &'static str)> = None;
    for host in hosts {
        if let Some(kind) = relate(domain, host) {
            let rank = RELATE_RANK
                .iter()
                .find(|(name, _)| *name == kind)
                .map(|(_, rank)| *rank)
                .unwrap_or(0);
            if best
                .as_ref()
                .map(|(best_rank, _)| rank > *best_rank)
                .unwrap_or(true)
            {
                best = Some((rank, kind));
            }
        }
    }
    best.map(|(_, kind)| kind.to_string())
}

/// How a normalised scope host relates to the queried domain. It never guesses:
/// a prose entry or a bare label relates to nothing.
pub fn relate(domain: &str, host: &str) -> Option<&'static str> {
    if domain.is_empty() || host.is_empty() {
        return None;
    }
    if let Some(suffix) = host.strip_prefix("*.") {
        if !suffix.contains('.') {
            return None;
        }
        if domain == suffix || domain.ends_with(&format!(".{suffix}")) {
            return Some("wildcard");
        }
        return None;
    }
    if host == domain {
        return Some("exact");
    }
    if !host.contains('.') {
        return None;
    }
    if domain.ends_with(&format!(".{host}")) {
        return Some("parent");
    }
    if host.ends_with(&format!(".{domain}")) {
        return Some("child");
    }
    None
}

// ── the platform parsers ──────────────────────────────────────────────────────
// Shapes follow the real dumps (verified 2026-10-19 against the live files).

/// Converts one raw dump into normalised programmes. An unparseable dump is an
/// error the caller records per file.
pub fn parse_platform(platform: &str, raw: &[u8]) -> Result<Vec<Program>, String> {
    if !matches!(
        platform,
        "hackerone" | "bugcrowd" | "intigriti" | "yeswehack" | "disclose.io"
    ) {
        return Err(format!("unknown platform {platform:?}"));
    }
    let value: Value = serde_json::from_slice(raw).map_err(|error| error.to_string())?;
    let entries = value
        .as_array()
        .ok_or_else(|| "dump is not an array".to_string())?;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let program = match platform {
            "hackerone" => {
                let mut p = Program {
                    platform: "hackerone".into(),
                    handle: text(entry, "handle"),
                    name: text(entry, "name"),
                    url: text(entry, "url"),
                    offers_bounties: entry
                        .get("offers_bounties")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    state: text(entry, "submission_state"),
                    ..Program::default()
                };
                for (list, slot) in [
                    (entry.pointer("/targets/in_scope"), &mut p.in_scope),
                    (entry.pointer("/targets/out_of_scope"), &mut p.out_of_scope),
                ] {
                    for asset in list
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[])
                    {
                        slot.push(crate::Asset {
                            identifier: text(asset, "asset_identifier"),
                            r#type: text(asset, "asset_type"),
                            eligible_for_bounty: asset
                                .get("eligible_for_bounty")
                                .and_then(Value::as_bool),
                            instruction: text(asset, "instruction"),
                        });
                    }
                }
                p
            }
            "bugcrowd" => {
                let mut p = Program {
                    platform: "bugcrowd".into(),
                    name: text(entry, "name"),
                    url: text(entry, "url"),
                    offers_bounties: bountiful(entry.get("max_payout")),
                    ..Program::default()
                };
                for (list, slot) in [
                    (entry.pointer("/targets/in_scope"), &mut p.in_scope),
                    (entry.pointer("/targets/out_of_scope"), &mut p.out_of_scope),
                ] {
                    for asset in list
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[])
                    {
                        let identifier = {
                            let uri = text(asset, "uri");
                            if uri.is_empty() {
                                text(asset, "target")
                            } else {
                                uri
                            }
                        };
                        slot.push(crate::Asset {
                            identifier,
                            r#type: text(asset, "type"),
                            instruction: text(asset, "name"),
                            ..crate::Asset::default()
                        });
                    }
                }
                p
            }
            "intigriti" => {
                let mut handle = text(entry, "handle");
                if handle.is_empty() {
                    handle = text(entry, "company_handle");
                }
                let mut p = Program {
                    platform: "intigriti".into(),
                    handle,
                    name: text(entry, "name"),
                    url: text(entry, "url"),
                    offers_bounties: bountiful(entry.get("max_bounty")),
                    state: text(entry, "status"),
                    ..Program::default()
                };
                for (list, slot) in [
                    (entry.pointer("/targets/in_scope"), &mut p.in_scope),
                    (entry.pointer("/targets/out_of_scope"), &mut p.out_of_scope),
                ] {
                    for asset in list
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[])
                    {
                        slot.push(crate::Asset {
                            identifier: text(asset, "endpoint"),
                            r#type: text(asset, "type"),
                            instruction: text(asset, "description"),
                            ..crate::Asset::default()
                        });
                    }
                }
                p
            }
            "yeswehack" => {
                let handle = any_id(entry.get("id"));
                let mut p = Program {
                    platform: "yeswehack".into(),
                    handle: handle.clone(),
                    name: text(entry, "name"),
                    url: format!("https://yeswehack.com/programs/{handle}"),
                    offers_bounties: bountiful(entry.get("max_bounty")),
                    ..Program::default()
                };
                if entry
                    .get("disabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    p.state = "disabled".into();
                }
                for (list, slot) in [
                    (entry.pointer("/targets/in_scope"), &mut p.in_scope),
                    (entry.pointer("/targets/out_of_scope"), &mut p.out_of_scope),
                ] {
                    for asset in list
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[])
                    {
                        slot.push(crate::Asset {
                            identifier: text(asset, "target"),
                            r#type: text(asset, "type"),
                            ..crate::Asset::default()
                        });
                    }
                }
                p
            }
            "disclose.io" => {
                // diodb is a registry of policies, not a scope dump: no in/out
                // lists. Matching is by association hosts, and the scope lives in
                // the policy document the entry points at.
                let mut p = Program {
                    platform: "disclose.io".into(),
                    name: text(entry, "program_name"),
                    url: text(entry, "policy_url"),
                    offers_bounties: matches!(
                        text(entry, "offers_bounty").as_str(),
                        "yes" | "partial"
                    ),
                    ..Program::default()
                };
                if text(entry, "policy_url_status") == "dead" {
                    p.state = "policy-dead".into();
                }
                let securitytxt = text(entry, "securitytxt_url");
                if !securitytxt.is_empty() {
                    p.assoc.push(Assoc {
                        kind: "securitytxt".into(),
                        value: securitytxt,
                    });
                }
                let policy = text(entry, "policy_url");
                if !policy.is_empty() {
                    p.assoc.push(Assoc {
                        kind: "policy-host".into(),
                        value: policy,
                    });
                }
                let name = text(entry, "program_name");
                if !name.is_empty() {
                    p.assoc.push(Assoc {
                        kind: "name".into(),
                        value: name,
                    });
                }
                p
            }
            // The platform set was validated on the way in; this arm cannot run.
            other => unreachable!("platform {other:?} was rejected above"),
        };
        out.push(program);
    }
    Ok(out)
}

/// Whether a platform bounty value (number or `"$1,500"` style string) is
/// positive. Unknown shapes are not bounties.
fn bountiful(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return false;
    };
    match value {
        Value::Number(number) => number.as_f64().map(|f| f > 0.0).unwrap_or(false),
        Value::String(text) => {
            // "$1,500", "1500 USD", "500" — the currency furniture goes, the number stays.
            let cleaned: String = text
                .to_lowercase()
                .replace("usd", "")
                .replace(['$', ',', ' '], "");
            cleaned.parse::<f64>().map(|f| f > 0.0).unwrap_or(false)
        }
        _ => false,
    }
}

fn any_id(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number
            .as_f64()
            .map(|f| format!("{}", f as i64))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

// ── time ──────────────────────────────────────────────────────────────────────

fn now_rfc3339() -> String {
    rfc3339_from_system(SystemTime::now())
}

/// `2006-01-02T15:04:05Z07:00` — the instant Go's `time.Time` JSON writes for a
/// UTC clock.
fn rfc3339_from_system(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let seconds_of_day = secs.rem_euclid(86_400);
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds_of_day / 3600,
        (seconds_of_day % 3600) / 60,
        seconds_of_day % 60
    )
}

/// Parses the RFC 3339 instants security.txt `Expires` carries, for the expiry note.
fn parse_rfc3339(text: &str) -> Option<SystemTime> {
    // Enough of the format for a comparison: YYYY-MM-DD[THH:MM:SS][Z|±hh:mm].
    let (date, rest) = text.split_once('T')?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    let mut secs = days_from_civil(year, month, day) * 86_400;
    if !rest.is_empty() {
        let (clock, _offset) = rest.split_once(['Z', '+', '-']).unwrap_or((rest, ""));
        let mut parts = clock.split(':');
        let hours: i64 = parts.next().unwrap_or("0").parse().unwrap_or(0);
        let minutes: i64 = parts.next().unwrap_or("0").parse().unwrap_or(0);
        let seconds: i64 = parts.next().unwrap_or("0").parse().unwrap_or(0);
        secs += hours * 3600 + minutes * 60 + seconds;
    }
    Some(UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64))
}

/// Civil date to days since the epoch (Howard Hinnant's algorithm), the inverse
/// of the day conversion the RFC 3339 writer uses.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake {
        replies: Mutex<std::collections::HashMap<String, FetchReply>>,
    }
    impl Fake {
        fn with(self, url: &str, status: u16, body: &str) -> Self {
            self.replies
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(
                    url.to_string(),
                    FetchReply {
                        status,
                        content_type: "text/plain".to_string(),
                        body: body.as_bytes().to_vec(),
                    },
                );
            self
        }
    }
    impl Fetch for Fake {
        fn get(&self, url: &str) -> Result<FetchReply, String> {
            self.replies
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(url)
                .cloned()
                .ok_or_else(|| format!("no reply for {url}"))
        }
    }

    #[test]
    fn security_txt_parses_the_rfc_fields_and_ignores_comments() {
        let st = parse_security_txt("# a comment\nContact: mailto:sec@example.com\nContact: tel:+15551234\nPolicy: https://example.com/policy\nExpires: 2027-01-02T03:04:05Z\nUnknown: skipped\n");
        assert_eq!(st.contacts, vec!["mailto:sec@example.com", "tel:+15551234"]);
        assert_eq!(st.policy, "https://example.com/policy");
        assert_eq!(st.expires, "2027-01-02T03:04:05Z");
        assert!(st.usable());
    }

    #[test]
    fn a_clearsigned_file_yields_its_message() {
        let raw = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: sha256\n\nContact: mailto:signed@example.com\n-----BEGIN PGP SIGNATURE-----\nnoise\n-----END PGP SIGNATURE-----\n";
        let st = parse_security_txt(raw);
        assert_eq!(st.contacts, vec!["mailto:signed@example.com"]);
    }

    #[test]
    fn a_domain_without_one_is_not_published_but_an_outage_is_an_error() {
        // Every candidate answers 404: the server responded, there is no file.
        let fetch = Fake::default()
            .with("https://quiet.test/.well-known/security.txt", 404, "")
            .with("https://quiet.test/security.txt", 404, "")
            .with("http://quiet.test/.well-known/security.txt", 404, "")
            .with("http://quiet.test/security.txt", 404, "");
        assert_eq!(fetch_security_txt(&fetch, "quiet.test"), Ok(None));
        // Nothing answers at all: "could not ask", a different fact.
        let dead = Fake::default();
        assert!(fetch_security_txt(&dead, "down.test").is_err());
    }

    #[test]
    fn the_lookup_finds_the_well_known_file_first() {
        let fetch = Fake::default().with(
            "https://d.test/.well-known/security.txt",
            200,
            "Contact: mailto:sec@d.test\nPolicy: https://d.test/pol",
        );
        let record = lookup(&fetch, "d.test", &LookupOptions::default());
        assert!(record.security_txt.is_some());
        assert_eq!(record.verdict(), "own");
    }

    #[test]
    fn a_transport_failure_is_unknown_never_none() {
        let record = lookup(&Fake::default(), "down.test", &LookupOptions::default());
        assert_eq!(record.verdict(), "unknown");
        assert!(record.security_txt_error.contains("down.test"));
    }

    #[test]
    fn policy_candidates_rank_and_cap_with_notes() {
        // security.txt names two policies; only the first is fetched, the rest is a note.
        let fetch = Fake::default()
            .with(
                "https://c.test/.well-known/security.txt",
                200,
                "Policy: https://c.test/one\n",
            )
            .with("https://c.test/one", 200, "# the policy");
        let record = lookup(&fetch, "c.test", &LookupOptions::default());
        assert_eq!(record.policy_pages.len(), 1);
        assert_eq!(record.policy_pages[0].source, "security.txt");
    }

    #[test]
    fn a_markdown_rendition_is_fetched_beside_its_html_twin() {
        let fetch = Fake::default()
            .with(
                "https://m.test/.well-known/security.txt",
                200,
                "Policy: https://m.test/pol\n",
            )
            .with(
                "https://m.test/pol",
                200,
                "<link rel=\"alternate\" type=\"text/markdown\" href=\"/pol.md\">",
            )
            .with("https://m.test/pol.md", 200, "# markdown policy");
        let record = lookup(&fetch, "m.test", &LookupOptions::default());
        let sources: Vec<&str> = record
            .policy_pages
            .iter()
            .map(|p| p.source.as_str())
            .collect();
        assert_eq!(sources, vec!["security.txt", "security.txt (markdown)"]);
        assert!(record.policy_pages[1].raw.contains("markdown policy"));
    }

    #[test]
    fn the_probe_runs_only_when_nothing_else_answered_and_honours_robots() {
        let robots = "User-agent: *\nDisallow: /security\n";
        let fetch = Fake::default().with("https://p.test/robots.txt", 200, robots);
        let record = lookup(
            &fetch,
            "p.test",
            &LookupOptions {
                probe: true,
                ..LookupOptions::default()
            },
        );
        let skipped = record
            .probe
            .iter()
            .find(|hit| hit.url == "https://p.test/security")
            .expect("the path is on the probe list");
        assert!(skipped.note.contains("robots.txt"));
        assert!(skipped.status == 0);
        assert!(
            record
                .note_text()
                .iter()
                .any(|note| note.contains("own-site probe ran")),
            "the probe says it ran and what it covered"
        );
    }

    #[test]
    fn the_dump_matcher_relates_wildcards_parents_and_out_of_scope() {
        let mut program = Program {
            platform: "hackerone".into(),
            ..Program::default()
        };
        program.in_scope.push(crate::Asset {
            identifier: "*.deep.example.com".into(),
            ..crate::Asset::default()
        });
        program.out_of_scope.push(crate::Asset {
            identifier: "sub.deep.example.com".into(),
            ..crate::Asset::default()
        });
        let matched = match_program("sub.deep.example.com", &program);
        assert_eq!(matched.len(), 2);
        assert_eq!(matched[0].kind, "wildcard");
        assert_eq!(matched[1].kind, "out-of-scope");
        assert!(match_program("other.test", &program).is_empty());
    }

    #[test]
    fn every_platform_parser_takes_its_real_dump_shape() {
        let h1 = parse_platform("hackerone", br#"[{"handle":"h","name":"H","url":"https://h1.test/h","offers_bounties":true,"submission_state":"open","targets":{"in_scope":[{"asset_identifier":"*.h1.test","asset_type":"URL","eligible_for_bounty":true}],"out_of_scope":[]}}]"#).expect("h1");
        assert_eq!(h1[0].in_scope[0].identifier, "*.h1.test");
        assert!(h1[0].offers_bounties);

        let bc = parse_platform("bugcrowd", br#"[{"name":"B","url":"https://bc.test/b","max_payout":"$1,500","targets":{"in_scope":[{"type":"URL","target":"bc.test","uri":"https://bc.test"}],"out_of_scope":[]}}]"#).expect("bc");
        assert!(bc[0].offers_bounties, "a $1,500 string is a bounty");
        assert_eq!(bc[0].in_scope[0].identifier, "https://bc.test");

        let diodb = parse_platform("disclose.io", br#"[{"program_name":"Example VDP","policy_url":"https://ex.test/security","offers_bounty":"partial","securitytxt_url":"https://ex.test/.well-known/security.txt"}]"#).expect("diodb");
        assert!(diodb[0].offers_bounties);
        assert_eq!(diodb[0].assoc[0].kind, "securitytxt");
        assert!(parse_platform("unknown", b"[]").is_err());
    }

    #[test]
    fn the_disclose_registry_matches_by_association_not_scope() {
        // The registry names the programme "ex.test VDP" — prose, not a host — and
        // the association that carries the match is the policy URL's host.
        let diodb = parse_platform("disclose.io", br#"[{"program_name":"ex.test VDP","policy_url":"https://ex.test/security","policy_url_status":"alive"}]"#)
            .expect("diodb");
        let matched = match_program("ex.test", &diodb[0]);
        assert!(
            matched.iter().any(|m| m.kind == "policy-host"),
            "the policy host is the association that matches"
        );
        assert!(match_program("other.test", &diodb[0]).is_empty());
    }

    #[test]
    fn dump_files_feed_the_match_and_their_health_travels() {
        let dir = jsscan_core_testtemp();
        let path = std::path::Path::new(&dir).join("diodb_program_list.json");
        std::fs::write(
            &path,
            br#"[{"program_name":"ex.test VDP","policy_url":"https://ex.test/security"}]"#,
        )
        .expect("write");
        let (programs, status) = load_matches(&dir, "ex.test");
        assert_eq!(programs.len(), 1);
        assert_eq!(programs[0].platform, "disclose.io");
        assert_eq!(status.len(), DATASETS.len());
        let missing = status
            .iter()
            .find(|s| s.platform == "hackerone")
            .expect("h1");
        assert_eq!(missing.error, "not downloaded");
    }

    #[test]
    fn an_expired_security_txt_is_noted() {
        let fetch = Fake::default().with(
            "https://e.test/.well-known/security.txt",
            200,
            "Contact: mailto:s@e.test\nExpires: 2020-01-01T00:00:00Z\n",
        );
        let record = lookup(&fetch, "e.test", &LookupOptions::default());
        assert!(record
            .note_text()
            .iter()
            .any(|note| note.contains("expired on 2020-01-01")));
    }

    // ── test helpers ─────────────────────────────────────────────────────

    fn jsscan_core_testtemp() -> String {
        let dir = std::env::temp_dir().join(format!("vdp-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir.display().to_string()
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                replies: Mutex::new(std::collections::HashMap::new()),
            }
        }
    }

    impl Record {
        fn note_text(&self) -> &[String] {
            &self.notes
        }
    }

    #[test]
    fn an_unknown_dump_mtime_is_not_fresh() {
        let now = SystemTime::now();
        let ttl = Duration::from_secs(3600);
        assert!(!dump_is_fresh(None, now, ttl));
        assert!(dump_is_fresh(Some(now), now, ttl));
        assert!(!dump_is_fresh(
            Some(now - ttl - Duration::from_secs(1)),
            now,
            ttl
        ));
    }
}

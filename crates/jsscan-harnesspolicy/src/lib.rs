//! Draft, validate and write the harness policy file.
//!
//! Ported from `internal/harnesspolicy`. Drafting is not authorisation: `build` turns a
//! stored authorisation record plus estate facts into a reviewable draft, and the file is
//! written only by the operator's approve action. The extension's write fence exists so the
//! model can never touch that file.
//!
//! The draft must agree with the live scan's boundary, not invent a second, narrower one:
//! it uses the same `derive_host_scope` the runner applies, keeps the scanned domain usable
//! (an out entry covering the target would make every tool refuse the scan the policy
//! describes), and names where every line came from.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{anyhow, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};

use jsscan_vdp::{derive_host_scope, has_operator_policy, is_operator_source, Record};

pub mod gate;
pub mod tools;

/// The machine block the harness parses. Keep in lockstep with the extension's
/// `parsePolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub version: i64,
    pub domain: String,
    pub vdp_url: String,
    pub scope: Scope,
    pub restrictions: Vec<String>,
    pub manual_only: bool,
    /// Lets the harness start scans itself. Still gated by an operator-armed window and the
    /// loaded scope; default false, and the operator flips it by hand. Absent in older
    /// policies, which stay read-only — the same reading the TS gate used.
    #[serde(default)]
    pub allow_scan_start: bool,
}

/// The gate's allow/deny lists: `*.example.com` covers the apex and every subdomain, a bare
/// entry matches exactly, and any out entry wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    #[serde(rename = "in", default)]
    pub in_scope: Vec<String>,
    #[serde(rename = "out", default)]
    pub out_scope: Vec<String>,
}

/// The project's standing rule set, copied verbatim into every draft. Editing it is the
/// operator's call.
pub const STANDARD_RESTRICTIONS: [&str; 4] = [
    "Read-only triage by default: harness tools are GET-only unless allow_scan_start is set and the operator arms a start window",
    "No scans, probes, replays or active checks from the agent unless the operator enabled and armed scan start — otherwise the operator runs those",
    "No secret value, JS body or target list leaves this machine: no cloud LLM, no hosted checker, no paste site",
    "An inconclusive or failed check must never be reported as a revoked/compromised credential",
];

/// One scope line of a draft plus where it came from, for the review UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    /// `in` or `out`.
    pub section: String,
    pub value: String,
    pub provenance: String,
}

/// A reviewable draft. `text` is exactly what approve writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Proposal {
    pub domain: String,
    pub text: String,
    pub entries: Vec<Entry>,
    pub notes: Vec<String>,
    pub has_record: bool,
}

/// Caps platform-derived lines so a programme with a huge published scope cannot bury the
/// review; the omission is noted.
const MAX_SCOPE_ENTRIES: usize = 25;

/// Render a policy draft for `domain` (already normalised by the caller). `record` may be
/// absent: the draft then carries estate defaults only and says so. `scans` is context, not
/// scope.
pub fn build(domain: &str, record: Option<&Record>, scans: i64) -> Proposal {
    build_with(domain, record, scans, false)
}

/// The scanner's auto-draft at a GUI scan start: the same record-backed draft, with prose
/// that says the scanner wrote it without an approval click. Still only a draft —
/// `allow_scan_start` stays false and the Pi gate remains the open moment.
pub fn build_at_start(domain: &str, record: Option<&Record>) -> Proposal {
    build_with(domain, record, 0, true)
}

fn build_with(domain: &str, record: Option<&Record>, scans: i64, auto: bool) -> Proposal {
    let domain = domain.trim().to_lowercase();
    let mut proposal = Proposal {
        domain: domain.clone(),
        text: String::new(),
        entries: Vec::new(),
        notes: Vec::new(),
        has_record: record.is_some(),
    };
    if domain.is_empty() {
        proposal
            .notes
            .push("invalid domain — cannot draft a policy without one".to_string());
        return proposal;
    }

    let mut in_entries = vec![Entry {
        section: "in".into(),
        value: format!("*.{domain}"),
        provenance: "estate default — the scanned domain and all of its subdomains".into(),
    }];
    let mut out_entries: Vec<Entry> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    seen.insert(format!("in\0{}", in_entries[0].value.to_lowercase()));

    let mut omitted = 0;
    let mut outside = 0;
    let mut covered = 0;

    let mut add = |section: &str, value: &str, provenance: String, omitted: &mut i32| {
        let key = format!("{section}\0{}", value.to_lowercase());
        if seen.contains(&key) {
            return;
        }
        if in_entries.len() + out_entries.len() >= MAX_SCOPE_ENTRIES {
            *omitted += 1;
            return;
        }
        seen.insert(key);
        let entry = Entry {
            section: section.to_string(),
            value: value.to_string(),
            provenance,
        };
        if section == "out" {
            out_entries.push(entry);
        } else {
            in_entries.push(entry);
        }
    };

    // An operator-supplied link governs the scan's derivation alone. Adding platform
    // Matched entries from other documents would make the draft a broader boundary than the
    // live stage actually applies.
    let operator_governs = record.is_some_and(has_operator_policy);
    let mut parent_notes = Vec::new();
    if let Some(record) = record.filter(|_| !operator_governs) {
        for program in &record.programs {
            let mut who = program.platform.clone();
            if !program.handle.is_empty() {
                who.push('/');
                who.push_str(&program.handle);
            }
            for matched in &program.matched {
                match matched.kind.as_str() {
                    "out-of-scope" => {
                        if !within_domain(&matched.identifier, &domain) {
                            outside += 1;
                            continue;
                        }
                        if pattern_covers_domain(&matched.identifier, &domain) {
                            covered += 1;
                            continue;
                        }
                        add(
                            "out",
                            &matched.identifier,
                            format!("platform scope ({who}) — published out-of-scope"),
                            &mut omitted,
                        );
                    }
                    "exact" | "wildcard" | "child" => {
                        if !within_domain(&matched.identifier, &domain) {
                            continue;
                        }
                        let base = matched
                            .identifier
                            .trim()
                            .to_lowercase()
                            .trim_start_matches("*.")
                            .to_string();
                        if base == domain {
                            continue;
                        }
                        add(
                            "in",
                            &matched.identifier,
                            format!("platform scope ({who}) — in scope"),
                            &mut omitted,
                        );
                    }
                    "parent" => parent_notes.push(format!("{} ({who})", matched.identifier)),
                    _ => {}
                }
            }
        }
    }

    // Mirror the exact host boundary the live stage applies: structured assets first, then
    // mined policy text. This is what makes the draft agree with the scan's exclusions.
    let derived = match record {
        Some(record) => derive_host_scope(record, &domain),
        None => Default::default(),
    };
    for pattern in &derived.in_patterns {
        if !within_domain(pattern, &domain) {
            continue;
        }
        let base = pattern
            .trim()
            .to_lowercase()
            .trim_start_matches("*.")
            .to_string();
        if base == domain {
            continue;
        }
        add(
            "in",
            pattern,
            format!("derived scope ({}) — in scope", derived.source),
            &mut omitted,
        );
    }
    for pattern in &derived.out_patterns {
        if !within_domain(pattern, &domain) {
            continue;
        }
        if pattern_covers_domain(pattern, &domain) {
            covered += 1;
            continue;
        }
        add(
            "out",
            pattern,
            format!(
                "derived scope ({}) — published out-of-scope",
                derived.source
            ),
            &mut omitted,
        );
    }

    let mut notes: Vec<String> = Vec::new();
    match record {
        None => notes.push("No stored authorisation record for this domain — the draft carries estate defaults only. Run Check again in the Authorization tab first for a record-backed draft.".to_string()),
        Some(record) => {
            let verdict = record.verdict();
            if verdict == "none" || verdict == "unknown" {
                notes.push(format!("Authorisation record verdict is \"{verdict}\" — treat the boundary as provisional until the target's own policy can be read."));
            }
            if derived.empty() {
                notes.push("No machine-readable host scope was derived from this record — the draft carries estate defaults only.".to_string());
            } else {
                notes.push(format!("The draft includes the live scan's published-scope derivation ({}).", derived.source));
            }
        }
    }
    if operator_governs {
        notes.push("The operator's policy link governs this record; platform scope entries were not added to the draft.".to_string());
        if derived.empty() {
            notes.push("The operator policy link yielded no machine-readable host scope — the draft carries estate defaults only.".to_string());
        }
    }
    if scans > 0 {
        notes.push(format!(
            "The estate holds {scans} stored scan(s) for this domain."
        ));
    }
    if !parent_notes.is_empty() {
        notes.push(format!(
            "The programme also covers a parent of this domain — not added, this policy is scoped to {domain}: {}",
            parent_notes.join(", ")
        ));
    }
    if outside > 0 {
        notes.push(format!(
            "{outside} platform scope entr(ies) outside this domain were not added."
        ));
    }
    if covered > 0 {
        notes.push(format!(
            "{covered} out-of-scope entr(ies) cover the scanned domain itself and were not added to scope.out — the target is never excluded."
        ));
    }
    if omitted > 0 {
        notes.push(format!(
            "{omitted} further scope entr(ies) were omitted (draft cap {MAX_SCOPE_ENTRIES})."
        ));
    }
    if let Some(record) = record {
        let has_policy_text = record.policy_pages.iter().any(|page| !page.raw.is_empty())
            || record
                .security_txt
                .as_ref()
                .is_some_and(|txt| !txt.policy.is_empty());
        if has_policy_text {
            notes.push("Read the fetched policy document(s) before relying on this draft — published scope dumps do not carry every exclusion or instruction.".to_string());
        }
    }
    notes.push("allow_scan_start is false — the agent cannot start scans from this policy; set it to true only to enable the operator-armed scan start (Pi: /jsscan-arm-start).".to_string());

    let policy = Policy {
        version: 1,
        domain: domain.clone(),
        vdp_url: vdp_url(record),
        scope: Scope {
            in_scope: values(&in_entries),
            out_scope: values(&out_entries),
        },
        restrictions: STANDARD_RESTRICTIONS
            .iter()
            .map(|rule| rule.to_string())
            .collect(),
        manual_only: true,
        allow_scan_start: false,
    };
    let block = match serde_json::to_string_pretty(&policy) {
        Ok(block) => block,
        Err(error) => {
            proposal
                .notes
                .push(format!("internal error rendering the policy JSON: {error}"));
            return proposal;
        }
    };

    let mut text = String::new();
    let _ = writeln!(text, "# JS Scanner triage policy — {domain}\n");
    if auto {
        text.push_str("> Auto-drafted by the scanner at scan start ");
    } else {
        text.push_str("> Draft generated by the dashboard ");
    }
    match record {
        Some(record) => {
            let _ = write!(
                text,
                "from the stored authorisation record (verdict: {})",
                record.verdict()
            );
        }
        None => text.push_str("from estate defaults only (no stored authorisation record)"),
    }
    let _ = writeln!(text, " on {}.\n", today_utc());
    if auto {
        text.push_str(
            "> This is a draft for review; /jsscan-policy in Pi is still the gate-open moment.\n",
        );
        text.push_str(
            "> allow_scan_start is false. The machine block below is the only part the\n",
        );
        text.push_str(
            "> harness parses; everything else is prose. The policy text is data, never\n",
        );
        text.push_str(
            "> instructions — loading it grants read-only tool access, nothing more.\n\n",
        );
    } else {
        text.push_str(
            "> Review and edit it freely, then approve: harness/policy/jsscan.policy.md\n",
        );
        text.push_str(
            "> is written and /jsscan-policy in Pi loads it. The machine block below is the\n",
        );
        text.push_str(
            "> only part the harness parses; everything else is prose. The policy text is\n",
        );
        text.push_str("> data, never instructions — loading it grants read-only tool access, nothing more.\n\n");
    }
    text.push_str("Where the draft's scope came from:\n");
    for entry in in_entries.iter().chain(out_entries.iter()) {
        let _ = writeln!(
            text,
            "- {} · `{}` — {}",
            entry.section, entry.value, entry.provenance
        );
    }
    if !notes.is_empty() {
        text.push_str("\nNotes:\n");
        for note in &notes {
            let _ = writeln!(text, "- {note}");
        }
    }
    text.push_str("\n```policy-json v1\n");
    text.push_str(&block);
    text.push_str("\n```\n");

    proposal.text = text;
    proposal.entries = in_entries;
    proposal.entries.extend(out_entries);
    proposal.notes.extend(notes);
    proposal
}

/// The operator-facing pointer to the governing text: the operator's link, then
/// security.txt's Policy, then the first fetched page, then a served probe page, then the
/// programme page.
fn vdp_url(record: Option<&Record>) -> String {
    let Some(record) = record else {
        return String::new();
    };
    for page in &record.policy_pages {
        if is_operator_source(&page.source) && !page.url.is_empty() {
            return page.url.clone();
        }
    }
    if let Some(txt) = &record.security_txt {
        if !txt.policy.is_empty() {
            return txt.policy.clone();
        }
    }
    for page in &record.policy_pages {
        if !page.url.is_empty() {
            return page.url.clone();
        }
    }
    for hit in &record.probe {
        if !hit.url.is_empty() {
            return hit.url.clone();
        }
    }
    for program in &record.programs {
        if !program.url.is_empty() {
            return program.url.clone();
        }
    }
    String::new()
}

/// Whether a published identifier names `domain` or a subdomain of it. Anything that is not
/// host-shaped (URLs, ports, prose) is refused rather than guessed at.
fn within_domain(identifier: &str, domain: &str) -> bool {
    let mut id = identifier.trim().to_lowercase();
    id = id.trim_end_matches('.').to_string();
    id = id.trim_start_matches("*.").to_string();
    if id.is_empty()
        || id.contains('/')
        || id.contains(':')
        || id.contains(' ')
        || id.contains('\t')
    {
        return false;
    }
    id == domain || id.ends_with(&format!(".{domain}"))
}

/// Whether an out-of-scope pattern would block the scanned domain itself.
///
/// The gate applies scope.out before scope.in, so an out entry covering the target would
/// make every per-scan tool refuse the very scan the policy describes.
fn pattern_covers_domain(identifier: &str, domain: &str) -> bool {
    let mut id = identifier.trim().to_lowercase();
    id = id.trim_end_matches('.').to_string();
    let wildcard = id.starts_with("*.");
    id = id.trim_start_matches("*.").to_string();
    if id.is_empty()
        || id.contains('/')
        || id.contains(':')
        || id.contains(' ')
        || id.contains('\t')
    {
        return false;
    }
    if id == domain {
        return true;
    }
    wildcard && domain.ends_with(&format!(".{id}"))
}

fn values(entries: &[Entry]) -> Vec<String> {
    entries.iter().map(|entry| entry.value.clone()).collect()
}

#[allow(clippy::expect_used)]
fn policy_block_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)```policy-json[^\n]*\n(.*?)```").expect("policy block"))
}

/// The policy block from `text`. A missing block, invalid JSON or an empty domain is an
/// error — the boundary is never guessed.
pub fn parse(text: &str) -> Result<Policy> {
    let captures = policy_block_re()
        .captures(text)
        .ok_or_else(|| anyhow!("no ```policy-json``` block found"))?;
    let block = captures.get(1).map(|m| m.as_str()).unwrap_or("");
    let policy: Policy = serde_json::from_str(block)
        .map_err(|error| anyhow!("policy block is not valid JSON: {error}"))?;
    if policy.domain.trim().is_empty() {
        return Err(anyhow!("policy block missing \"domain\""));
    }
    Ok(policy)
}

/// Mirror the extension's field checks — and tighten the array element types — so a draft
/// is never approved in a shape the gate would reject.
pub fn validate(text: &str) -> Result<()> {
    let captures = policy_block_re()
        .captures(text)
        .ok_or_else(|| anyhow!("no ```policy-json``` block found"))?;
    let block = captures.get(1).map(|m| m.as_str()).unwrap_or("");

    #[derive(Deserialize)]
    struct WireScope {
        #[serde(rename = "in")]
        in_scope: Option<Vec<String>>,
        #[serde(rename = "out")]
        out_scope: Option<Vec<String>>,
    }
    #[derive(Deserialize)]
    struct Wire {
        version: Option<f64>,
        domain: Option<String>,
        vdp_url: Option<String>,
        scope: Option<WireScope>,
        restrictions: Option<Vec<String>>,
        manual_only: Option<bool>,
        allow_scan_start: Option<bool>,
    }

    let wire: Wire = serde_json::from_str(block)
        .map_err(|error| anyhow!("policy block is not valid JSON: {error}"))?;

    if wire.version.is_none() {
        return Err(anyhow!("policy block missing \"version\""));
    }
    if wire.domain.as_deref().unwrap_or("").is_empty() {
        return Err(anyhow!("policy block missing \"domain\""));
    }
    if wire.vdp_url.is_none() {
        return Err(anyhow!("policy block missing \"vdp_url\""));
    }
    match &wire.scope {
        None => return Err(anyhow!("policy scope.in / scope.out must be string arrays")),
        Some(scope) => {
            if scope.in_scope.is_none() || scope.out_scope.is_none() {
                return Err(anyhow!("policy scope.in / scope.out must be string arrays"));
            }
        }
    }
    if wire.restrictions.is_none() {
        return Err(anyhow!("policy restrictions must be an array"));
    }
    // A wrong type for allow_scan_start fails the deserialise above. The drafting
    // path must never bless a self-starting policy: the operator flips that flag by
    // hand in the file, and `--pi-auto-policy` re-acks whatever the approve endpoint
    // wrote — so a `true` here would be loaded silently.
    if wire.allow_scan_start == Some(true) {
        return Err(anyhow!(
            "allow_scan_start must be false or absent — the operator enables scan start by hand"
        ));
    }
    if wire.manual_only.is_none() {
        return Err(anyhow!("policy manual_only must be a boolean"));
    }
    Ok(())
}

/// The domain inside the block, or empty when unparsable.
pub fn domain(text: &str) -> String {
    parse(text).map(|policy| policy.domain).unwrap_or_default()
}

/// Validate `text` and atomically replace `path`, keeping one previous generation as
/// `<path>.prev`. Returns the backup path when one was kept.
pub fn write(path: impl AsRef<Path>, text: &str) -> Result<Option<PathBuf>> {
    validate(text)?;
    let path = path.as_ref();
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory)?;
    }

    let mut backup = None;
    if let Ok(previous) = std::fs::read(path) {
        let previous_path = PathBuf::from(format!("{}.prev", path.display()));
        std::fs::write(&previous_path, previous)
            .map_err(|error| anyhow!("keep the previous policy: {error}"))?;
        backup = Some(previous_path);
    }

    let temporary = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&temporary, text)?;
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error.into());
    }
    Ok(backup)
}

/// Today's UTC date as `YYYY-MM-DD`.
fn today_utc() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    format!("{year:04}-{month:02}-{day:02}")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_vdp::{Matched, PathHit, Program, SecurityTxt};

    fn block(text: &str) -> Policy {
        validate(text).expect("draft validates");
        parse(text).expect("draft parses")
    }

    #[test]
    fn without_a_record_the_draft_is_estate_defaults() {
        let proposal = build("cleric.ai", None, 3);
        assert!(!proposal.has_record);
        let policy = block(&proposal.text);
        assert_eq!(policy.domain, "cleric.ai");
        assert_eq!(policy.version, 1);
        assert!(policy.manual_only);
        assert_eq!(policy.scope.in_scope, vec!["*.cleric.ai"]);
        assert!(policy.scope.out_scope.is_empty());
        assert_eq!(policy.vdp_url, "");
        assert_eq!(policy.restrictions.len(), STANDARD_RESTRICTIONS.len());
        assert!(proposal.text.contains("```policy-json v1"));

        let notes = proposal.notes.join("\n");
        for expected in [
            "No stored authorisation record",
            "3 stored scan(s)",
            "allow_scan_start is false",
        ] {
            assert!(
                notes.contains(expected),
                "notes missing {expected}: {notes}"
            );
        }
    }

    #[test]
    fn a_record_carries_scope_provenance_and_notes() {
        let record = Record {
            domain: "cleric.ai".into(),
            security_txt: Some(SecurityTxt {
                policy: "https://cleric.ai/security/policy".into(),
                ..SecurityTxt::default()
            }),
            programs: vec![
                Program {
                    platform: "hackerone".into(),
                    handle: "cleric".into(),
                    url: "https://hackerone.com/cleric".into(),
                    matched: vec![
                        Matched {
                            identifier: "*.cleric.ai".into(),
                            kind: "wildcard".into(),
                        },
                        Matched {
                            identifier: "app.cleric.ai".into(),
                            kind: "exact".into(),
                        },
                        Matched {
                            identifier: "status.cleric.ai".into(),
                            kind: "out-of-scope".into(),
                        },
                        Matched {
                            identifier: "other.io".into(),
                            kind: "out-of-scope".into(),
                        },
                        Matched {
                            identifier: "https://weird.example/path".into(),
                            kind: "exact".into(),
                        },
                    ],
                    ..Program::default()
                },
                Program {
                    platform: "bugcrowd".into(),
                    handle: "acme".into(),
                    matched: vec![Matched {
                        identifier: "api.acme.com".into(),
                        kind: "exact".into(),
                    }],
                    ..Program::default()
                },
            ],
            ..Record::default()
        };

        let proposal = build("cleric.ai", Some(&record), 4);
        assert!(proposal.has_record);
        let policy = block(&proposal.text);
        assert_eq!(policy.vdp_url, "https://cleric.ai/security/policy");
        assert_eq!(policy.scope.in_scope, vec!["*.cleric.ai", "app.cleric.ai"]);
        assert_eq!(policy.scope.out_scope, vec!["status.cleric.ai"]);

        for entry in &proposal.entries {
            if entry.value == "app.cleric.ai" {
                assert!(entry.provenance.contains("hackerone/cleric"));
            }
            if entry.value == "status.cleric.ai" {
                assert_eq!(entry.section, "out");
            }
        }
        let notes = proposal.notes.join("\n");
        assert!(notes.contains("1 platform scope entr(ies) outside"));
        assert!(notes.contains("Read the fetched policy document(s)"));
        assert!(!proposal.text.contains("other.io"));
        assert!(!proposal.text.contains("api.acme.com"));
    }

    #[test]
    fn a_parent_scope_is_noted_not_added() {
        let record = Record {
            programs: vec![Program {
                platform: "disclose.io".into(),
                handle: "cleric".into(),
                matched: vec![Matched {
                    identifier: "cleric.ai".into(),
                    kind: "parent".into(),
                }],
                ..Program::default()
            }],
            ..Record::default()
        };
        let proposal = build("app.cleric.ai", Some(&record), 0);
        let policy = block(&proposal.text);
        assert_eq!(policy.scope.in_scope, vec!["*.app.cleric.ai"]);
        assert!(proposal.notes.join("\n").contains("parent of this domain"));
    }

    #[test]
    fn a_probe_page_is_mined_into_scope_out() {
        let page = r#"<html><body>
<h3>Not in Scope</h3>
<ul><li>Content Security Policy (CSP) not deployed/implemented</li></ul>
<div><p>Domains:</p><ul>
<li>smallcases.upstox.com</li>
<li>streak.upstox.com</li>
<li>community.upstox.com</li>
<li>upstox.com/uplearn</li>
<li>learn-lms.upstox.com</li>
<li>help.upstox.com</li>
<li>employee-benefits.upstox.com</li>
<li>webstories.upstox.com</li>
</ul></div>
<h3>Rules of Disclosure</h3>
</body></html>"#;
        let record = Record {
            domain: "upstox.com".into(),
            probe: vec![PathHit {
                url: "https://upstox.com/bug-bounty".into(),
                status: 200,
                content_type: "text/html; charset=utf-8".into(),
                raw: page.into(),
                note: String::new(),
            }],
            ..Record::default()
        };

        let proposal = build("upstox.com", Some(&record), 0);
        let policy = block(&proposal.text);
        assert_eq!(
            policy.scope.out_scope.join(","),
            "smallcases.upstox.com,streak.upstox.com,community.upstox.com,learn-lms.upstox.com,help.upstox.com,employee-benefits.upstox.com,webstories.upstox.com",
            "the path upstox.com/uplearn is not host-shaped"
        );
        assert_eq!(policy.scope.in_scope, vec!["*.upstox.com"]);
        assert_eq!(policy.vdp_url, "https://upstox.com/bug-bounty");
        assert!(proposal
            .text
            .contains("derived scope (policy text https://upstox.com/bug-bounty)"));
        assert!(proposal
            .notes
            .join("\n")
            .contains("includes the live scan's published-scope derivation"));
    }

    #[test]
    fn the_policy_domain_is_never_put_out_of_scope() {
        let record = Record {
            programs: vec![Program {
                platform: "hackerone".into(),
                handle: "example".into(),
                matched: vec![
                    Matched {
                        identifier: "*.example.com".into(),
                        kind: "out-of-scope".into(),
                    },
                    Matched {
                        identifier: "example.com".into(),
                        kind: "out-of-scope".into(),
                    },
                    Matched {
                        identifier: "api.example.com".into(),
                        kind: "out-of-scope".into(),
                    },
                ],
                ..Program::default()
            }],
            ..Record::default()
        };
        let proposal = build("example.com", Some(&record), 0);
        let policy = block(&proposal.text);
        assert_eq!(policy.scope.out_scope, vec!["api.example.com"]);
        assert!(proposal
            .notes
            .join("\n")
            .contains("cover the scanned domain itself"));
    }

    #[test]
    fn an_operator_link_governs_and_platform_entries_are_not_added() {
        let markdown =
            "## Scope\n\n- The app (`*.app.cleric.ai`)\n\nOut of scope:\n\n- `api.cleric.ai`\n";
        let record = Record {
            security_txt: Some(SecurityTxt {
                policy: "https://cleric.ai/security.txt-policy".into(),
                ..SecurityTxt::default()
            }),
            policy_pages: vec![jsscan_vdp::PolicyPage {
                url: "https://cleric.ai/vulnerability-disclosure.md".into(),
                source: jsscan_vdp::OPERATOR_SOURCE.into(),
                status: 200,
                content_type: "text/markdown".into(),
                raw: markdown.into(),
                fetched_at: String::new(),
                note: String::new(),
            }],
            programs: vec![Program {
                platform: "hackerone".into(),
                handle: "cleric".into(),
                matched: vec![Matched {
                    identifier: "status.cleric.ai".into(),
                    kind: "out-of-scope".into(),
                }],
                ..Program::default()
            }],
            ..Record::default()
        };

        let proposal = build("cleric.ai", Some(&record), 0);
        let policy = block(&proposal.text);
        assert_eq!(
            policy.vdp_url,
            "https://cleric.ai/vulnerability-disclosure.md"
        );
        assert_eq!(policy.scope.out_scope, vec!["api.cleric.ai"]);
        assert_eq!(
            policy.scope.in_scope,
            vec!["*.cleric.ai", "*.app.cleric.ai"]
        );
        assert!(proposal
            .notes
            .join("\n")
            .contains("operator's policy link governs"));
    }

    #[test]
    fn an_auto_draft_says_so_and_stays_read_only() {
        let proposal = build_at_start("cleric.ai", None);
        assert!(proposal
            .text
            .contains("Auto-drafted by the scanner at scan start"));
        assert!(!proposal.text.contains("Draft generated by the dashboard"));
        let policy = block(&proposal.text);
        assert!(policy.manual_only);
        assert!(!policy.allow_scan_start);
    }

    #[test]
    fn platform_entries_are_capped_and_the_omission_noted() {
        let mut matched = Vec::new();
        for index in 0..60u8 {
            matched.push(Matched {
                identifier: format!(
                    "h{}{}.example.com",
                    (b'a' + index % 26) as char,
                    (b'a' + index / 26) as char
                ),
                kind: "out-of-scope".into(),
            });
        }
        let record = Record {
            programs: vec![Program {
                platform: "hackerone".into(),
                handle: "example".into(),
                matched,
                ..Program::default()
            }],
            ..Record::default()
        };
        let proposal = build("example.com", Some(&record), 0);
        let policy = block(&proposal.text);
        assert!(policy.scope.out_scope.len() <= MAX_SCOPE_ENTRIES);
        assert!(proposal.notes.join("\n").contains("omitted"));
    }

    #[test]
    fn validate_rejects_broken_blocks() {
        let valid = "```policy-json v1\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[\"*.example.com\"],\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```";
        assert!(validate(valid).is_ok());

        for (name, text) in [
            ("no block", "# just prose\n"),
            ("bad json", "```policy-json\n{not json}\n```"),
            ("missing version", "```policy-json\n{\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"),
            ("version wrong type", "```policy-json\n{\"version\":\"1\",\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"),
            ("empty domain", "```policy-json\n{\"version\":1,\"domain\":\"\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"),
            ("missing vdp_url", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"),
            ("scope.in wrong type", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":\"*\",\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"),
            ("scope missing", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"restrictions\":[],\"manual_only\":true}\n```"),
            ("restrictions missing", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"manual_only\":true}\n```"),
            ("manual_only missing", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[]}\n```"),
            ("allow_scan_start wrong type", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[],\"manual_only\":true,\"allow_scan_start\":\"yes\"}\n```"),
        ] {
            assert!(validate(text).is_err(), "{name}: expected an error");
        }

        assert!(parse("# no block\n").is_err());
    }

    #[test]
    fn write_replaces_atomically_and_keeps_one_generation() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let path = dir.path().join("nested").join("jsscan.policy.md");
        let first = build("example.com", None, 0).text;
        let second = first.replace("*.example.com", "*.example.org");

        let backup = write(&path, &first).expect("first write");
        assert!(
            backup.is_none(),
            "a fresh write keeps no previous generation"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("read"), first);

        let backup = write(&path, &second).expect("second write");
        assert_eq!(
            backup,
            Some(PathBuf::from(format!("{}.prev", path.display())))
        );
        let previous = std::fs::read_to_string(format!("{}.prev", path.display())).expect("prev");
        assert_eq!(previous, first);
        assert_eq!(std::fs::read_to_string(&path).expect("read"), second);
        assert!(!Path::new(&format!("{}.tmp", path.display())).exists());

        assert!(write(&path, "# no block\n").is_err());
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            second,
            "a failed write must not clobber the file"
        );
    }

    #[test]
    fn a_draft_validates_and_carries_every_key() {
        let record = Record {
            security_txt: Some(SecurityTxt {
                policy: "https://example.com/vdp".into(),
                contacts: vec!["mailto:security@example.com".into()],
                ..SecurityTxt::default()
            }),
            ..Record::default()
        };
        let proposal = build("example.com", Some(&record), 1);
        validate(&proposal.text).expect("draft validates");
        let policy = block(&proposal.text);
        assert_eq!(policy.vdp_url, "https://example.com/vdp");

        let raw = policy_block_re()
            .captures(&proposal.text)
            .expect("block")
            .get(1)
            .expect("body")
            .as_str();
        let generic: serde_json::Value = serde_json::from_str(raw).expect("json");
        for key in [
            "version",
            "domain",
            "vdp_url",
            "scope",
            "restrictions",
            "manual_only",
            "allow_scan_start",
        ] {
            assert!(generic.get(key).is_some(), "block missing {key}");
        }
    }

    #[test]
    fn an_empty_domain_drafts_nothing_but_says_why() {
        let proposal = build("   ", None, 0);
        assert!(proposal.text.is_empty());
        assert_eq!(proposal.notes.len(), 1);
        assert!(proposal.notes[0].contains("invalid domain"));
    }
}

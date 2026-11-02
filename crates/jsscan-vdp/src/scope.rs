//! Machine-readable host scope derived from a stored authorisation record.
//!
//! Ported from `internal/vdp/scope.go`. The safety property is the reason this file is
//! careful: every pattern derived here can only ever *remove* hosts from a scan. An
//! over-broad in-scope pattern merely fails to exclude a host a stricter reading would
//! have excluded — it never sends a request the scan would not already have sent — while a
//! missed or over-broad out-of-scope pattern can only add exclusions. Nothing an
//! authorisation record says can widen traffic.
//!
//! Derivation, most authoritative first: the operator's own policy link; then structured
//! platform scope; then host tokens mined from scope-shaped lines of the stored policy
//! documents. Prose sentences never contribute.

use std::sync::OnceLock;

use regex::Regex;

use crate::{asset_host_tokens, normalize_host, PolicyPage, Record};

/// The tag marking a policy page the operator supplied directly.
pub const OPERATOR_SOURCE: &str = "operator";
pub use OPERATOR_SOURCE as OperatorSource;

/// The machine-readable host scope derived from one record.
///
/// Patterns are lowercase hostnames or `*.suffix` wildcards; `*.<base>` covers `<base>`
/// itself and every host below it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostScope {
    pub in_patterns: Vec<String>,
    pub out_patterns: Vec<String>,
    /// Non-production environment tokens the policy names as out of scope. A discovered
    /// host is excluded when one of its DNS labels carries a token, so "Not in Scope:
    /// UAT / DEV environment" removes `uat-api.example.com` without naming every host.
    pub out_env_labels: Vec<String>,
    /// Where the patterns came from, for the scan note.
    pub source: String,
}

impl HostScope {
    /// Whether nothing usable was derived. Callers must not read this as "everything out
    /// of scope".
    pub fn empty(&self) -> bool {
        self.in_patterns.is_empty()
            && self.out_patterns.is_empty()
            && self.out_env_labels.is_empty()
    }

    /// Split discovered hosts into those the scope keeps and those it excludes.
    ///
    /// The scan target itself is always kept — the operator named it; this narrows the
    /// estate below it, it does not refuse the target. Hosts outside the domain are left
    /// alone, and hosts outside every in-scope pattern are excluded only when the scope
    /// actually lists something in scope.
    pub fn classify_hosts(&self, domain: &str, hosts: &[String]) -> (Vec<String>, Vec<String>) {
        let domain = normalize_host(domain);
        let mut seen = std::collections::HashSet::new();
        let mut kept = Vec::new();
        let mut excluded = Vec::new();

        for raw in hosts {
            let host = normalize_host(raw);
            if host.is_empty() || !seen.insert(host.clone()) {
                continue;
            }
            if self.excludes(&host, &domain) {
                excluded.push(host);
            } else {
                kept.push(host);
            }
        }
        (kept, excluded)
    }

    fn excludes(&self, host: &str, domain: &str) -> bool {
        if host == domain || !host_under(domain, host) {
            return false;
        }
        if matches_any_pattern(&self.out_patterns, host)
            || matches_env_label(&self.out_env_labels, host)
        {
            return true;
        }
        !self.in_patterns.is_empty() && !matches_any_pattern(&self.in_patterns, host)
    }
}

/// Each list is capped; a record that publishes more is cut off, and the source note keeps
/// the truncation auditable.
const MAX_SCOPE_PATTERNS: usize = 64;

/// Map a record onto the host scope of a scan of `domain`.
pub fn derive_host_scope(record: &Record, domain: &str) -> HostScope {
    let domain = normalize_host(domain);
    if domain.is_empty() {
        return HostScope::default();
    }

    // The operator's link governs: when they pointed at a document, that document is the
    // source — not the auto-discovered material. An operator page yielding nothing derives
    // nothing; the fallback is the operator's own exclusions, never a quieter source.
    let operator: Vec<MineDoc> = operator_pages(record)
        .into_iter()
        .map(MineDoc::from_page)
        .collect();
    if !operator.is_empty() {
        return mine_pages(&operator, &domain);
    }
    let structured = structured_host_scope(record, &domain);
    if !structured.empty() {
        return structured;
    }
    mine_pages(&policy_text_docs(record), &domain)
}

/// Whether a page's source marks it operator-supplied.
pub fn is_operator_source(source: &str) -> bool {
    source.trim().eq_ignore_ascii_case(OPERATOR_SOURCE)
}

/// Whether the record carries an operator-supplied page, whatever its fetch status.
pub fn has_operator_policy(record: &Record) -> bool {
    !operator_pages(record).is_empty()
}

fn operator_pages(record: &Record) -> Vec<&PolicyPage> {
    record
        .policy_pages
        .iter()
        .filter(|page| is_operator_source(&page.source))
        .collect()
}

/// One document to mine: a stored policy page or a served probe page, reduced to the
/// fields the miner reads.
struct MineDoc {
    url: String,
    source: String,
    status: i64,
    content_type: String,
    raw: String,
}

impl MineDoc {
    fn from_page(page: &PolicyPage) -> Self {
        Self {
            url: page.url.clone(),
            source: page.source.clone(),
            status: page.status,
            content_type: page.content_type.clone(),
            raw: page.raw.clone(),
        }
    }
}

/// The documents worth mining, preferring markdown renditions over their HTML twins.
fn policy_text_docs(record: &Record) -> Vec<MineDoc> {
    let mut markdown = Vec::new();
    let mut plain = Vec::new();
    for page in &record.policy_pages {
        if is_operator_source(&page.source) || page.status != 200 || page.raw.trim().is_empty() {
            continue;
        }
        let doc = MineDoc::from_page(page);
        if is_markdown(&doc) {
            markdown.push(doc);
        } else {
            plain.push(doc);
        }
    }
    // The own-site probe runs only when no named policy document was read, so a served
    // probe page is the record's own disclosure document — mine it like one. Skipping it
    // sent live probes to hosts the policy had named out of scope.
    for hit in &record.probe {
        if hit.status != 200 || hit.raw.trim().is_empty() {
            continue;
        }
        plain.push(MineDoc {
            url: hit.url.clone(),
            source: "own-site probe".to_string(),
            status: hit.status,
            content_type: hit.content_type.clone(),
            raw: hit.raw.clone(),
        });
    }
    if markdown.is_empty() {
        plain
    } else {
        markdown
    }
}

fn content_is_markdown(content_type: &str, source: &str) -> bool {
    content_type.to_lowercase().contains("markdown") || source.to_lowercase().contains("(markdown)")
}

fn is_markdown(doc: &MineDoc) -> bool {
    if content_is_markdown(&doc.content_type, &doc.source) {
        return true;
    }
    let mut url = doc.url.to_lowercase();
    if let Some(index) = url.find(['?', '#']) {
        url.truncate(index);
    }
    url.ends_with(".md") || url.ends_with(".markdown")
}

/// Structured platform scope: an asset counts whenever it can cover a host of the estate.
fn structured_host_scope(record: &Record, domain: &str) -> HostScope {
    let mut input = Vec::new();
    let mut output = Vec::new();
    let mut seen_in = std::collections::HashSet::new();
    let mut seen_out = std::collections::HashSet::new();
    let mut names: Vec<String> = Vec::new();
    let mut seen_names = std::collections::HashSet::new();

    for program in &record.programs {
        let mut contributed = false;
        for (assets, destination, seen) in [
            (&program.in_scope, &mut input, &mut seen_in),
            (&program.out_of_scope, &mut output, &mut seen_out),
        ] {
            for asset in assets {
                for token in asset_host_tokens(&asset.identifier) {
                    if let Some(pattern) = scope_pattern_for(&token, domain) {
                        add_pattern_unique(destination, seen, &pattern);
                        contributed = true;
                    }
                }
            }
        }
        if !contributed {
            continue;
        }
        let mut name = program.platform.clone();
        if !program.handle.is_empty() {
            name.push('/');
            name.push_str(&program.handle);
        }
        if name.is_empty() {
            name = program.url.clone();
        }
        if name.is_empty() {
            name = "unnamed programme".to_string();
        }
        if names.len() < 4 && seen_names.insert(name.clone()) {
            names.push(name);
        }
    }

    if input.is_empty() && output.is_empty() {
        return HostScope::default();
    }
    HostScope {
        in_patterns: input,
        out_patterns: output,
        out_env_labels: Vec::new(),
        source: format!("platform scope ({})", names.join(", ")),
    }
}

fn scope_pattern_for(token: &str, domain: &str) -> Option<String> {
    let (base, wildcard) = normalize_pattern_token(token)?;
    if !pattern_can_cover_scan(&base, wildcard, domain) {
        return None;
    }
    Some(if wildcard { format!("*.{base}") } else { base })
}

fn pattern_can_cover_scan(base: &str, wildcard: bool, domain: &str) -> bool {
    host_under(domain, base) || (wildcard && host_under(base, domain))
}

fn matches_env_label(labels: &[String], host: &str) -> bool {
    if labels.is_empty() {
        return false;
    }
    let set: std::collections::HashSet<String> = labels
        .iter()
        .map(|label| label.trim().to_lowercase())
        .filter(|label| !label.is_empty())
        .collect();

    for label in host.split('.') {
        let label = label.to_lowercase();
        if set.contains(&label.replace('-', "")) {
            return true;
        }
        for token in label.split('-') {
            let token = token.trim_end_matches(|c: char| c.is_ascii_digit());
            if !token.is_empty() && set.contains(token) {
                return true;
            }
        }
    }
    false
}

/// The standard non-production set applied when an out-of-scope section names an
/// environment category. "UAT / DEV environment" means the estate's non-production hosts,
/// and excluding stage/QA/test/sandbox with them is traffic-monotonic.
const NON_PROD_ENV_LABELS: [&str; 13] = [
    "uat",
    "dev",
    "development",
    "stage",
    "staging",
    "qa",
    "test",
    "testing",
    "sandbox",
    "preprod",
    "beta",
    "int",
    "integration",
];

fn matches_any_pattern(patterns: &[String], host: &str) -> bool {
    patterns.iter().any(|pattern| pattern_covers(pattern, host))
}

/// `*.<base>` covers `<base>` itself and every host below it — the same reading the
/// harness policy gate uses; an exact pattern covers only itself.
fn pattern_covers(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(base) => host == base || host.ends_with(&format!(".{base}")),
        None => host == pattern,
    }
}

fn host_under(parent: &str, host: &str) -> bool {
    host == parent || host.ends_with(&format!(".{parent}"))
}

// ── mining ──────────────────────────────────────────────────────────────────────

const MAX_MINE_BYTES: usize = 1 << 20;

fn mine_pages(pages: &[MineDoc], domain: &str) -> HostScope {
    let mut miner = ScopeMiner::new(domain);
    let mut urls = Vec::new();

    for page in pages {
        if page.status != 200 || page.raw.trim().is_empty() {
            continue;
        }
        let mut text = page.raw.clone();
        if text.len() > MAX_MINE_BYTES {
            text.truncate(MAX_MINE_BYTES);
        }
        if !is_markdown(page) {
            text = html_to_text(&text);
        }
        miner.mine(&text);
        urls.push(page.url.clone());
    }

    if miner.input.is_empty() && miner.output.is_empty() && miner.env.is_empty() {
        return HostScope::default();
    }
    let mut source = format!("policy text {}", summarize_source_urls(&urls));
    if !miner.env.is_empty() {
        source.push_str(&format!(" (non-production env: {})", miner.env.join(", ")));
    }
    HostScope {
        in_patterns: miner.input,
        out_patterns: miner.output,
        out_env_labels: miner.env,
        source,
    }
}

fn summarize_source_urls(urls: &[String]) -> String {
    match urls.len() {
        0 => "unknown".to_string(),
        1 => urls[0].clone(),
        2 => format!("{}, {}", urls[0], urls[1]),
        count => format!("{} (+{} more)", urls[0], count - 1),
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Polarity {
    Neutral,
    In,
    Out,
}

struct ScopeMiner {
    domain: String,
    state: Polarity,
    input: Vec<String>,
    output: Vec<String>,
    env: Vec<String>,
    seen_in: std::collections::HashSet<String>,
    seen_out: std::collections::HashSet<String>,
    seen_env: std::collections::HashSet<String>,
}

impl ScopeMiner {
    fn new(domain: &str) -> Self {
        Self {
            domain: domain.to_string(),
            state: Polarity::Neutral,
            input: Vec::new(),
            output: Vec::new(),
            env: Vec::new(),
            seen_in: std::collections::HashSet::new(),
            seen_out: std::collections::HashSet::new(),
            seen_env: std::collections::HashSet::new(),
        }
    }

    /// A heading sets the polarity; a label line flips it; inline prose never flips it, so
    /// a policy can be read but not rewritten by stray words.
    fn mine(&mut self, text: &str) {
        let lines: Vec<&str> = text.split('\n').collect();
        let mut index = 0;
        while index < lines.len() {
            let raw = lines[index].trim_end_matches([' ', '\t', '\r']);
            if let Some(captures) = md_heading_re().captures(raw) {
                let heading = captures.get(2).map(|m| m.as_str()).unwrap_or("");
                self.heading(heading);
                index += 1;
                continue;
            }
            if index + 1 < lines.len()
                && !raw.trim().is_empty()
                && setext_re().is_match(lines[index + 1].trim_end_matches([' ', '\t', '\r']))
            {
                self.heading(raw.trim());
                index += 2;
                continue;
            }
            self.line(raw);
            index += 1;
        }
    }

    fn heading(&mut self, text: &str) {
        let clean = clean_inline(text);
        self.state = if out_phrase_re().is_match(&clean) {
            Polarity::Out
        } else if in_heading_re().is_match(&clean) {
            Polarity::In
        } else {
            Polarity::Neutral
        };
    }

    fn line(&mut self, raw: &str) {
        let clean = clean_inline(raw);
        if clean.is_empty() {
            return;
        }
        let head = strip_list_markers(&clean);
        let trimmed = head.trim_end_matches(['*', '_', '`', ' ']);
        let labelish = trimmed.ends_with(':') || scope_label_re().is_match(&head);
        let has_out = out_phrase_re().is_match(&head);
        let has_in = !has_out && in_phrase_re().is_match(&head);

        if labelish {
            if has_out {
                self.state = Polarity::Out;
            } else if has_in {
                self.state = Polarity::In;
            }
        }

        let mut polarity = self.state;
        let head_tokens = head_host_tokens(&head);
        if !head_tokens.is_empty() {
            if has_out {
                polarity = Polarity::Out;
            } else if has_in {
                polarity = Polarity::In;
            }
        }

        // "UAT / DEV environment" names an environment, not a host. Under an out-of-scope
        // heading it contributes the standard set; host-shaped lines go through the token
        // loop instead.
        if polarity == Polarity::Out && head_tokens.is_empty() && env_category_re().is_match(&head)
        {
            self.add_env_labels(&NON_PROD_ENV_LABELS);
        }

        for span in backtick_span_re().captures_iter(raw) {
            let Some(inner) = span.get(1) else { continue };
            for token in scope_token_re().find_iter(inner.as_str()) {
                self.add(token.as_str(), polarity);
            }
        }
        for token in head_tokens {
            self.add(&token, polarity);
        }
    }

    fn add(&mut self, raw: &str, polarity: Polarity) {
        if polarity == Polarity::Neutral {
            return;
        }
        let Some((base, wildcard)) = normalize_pattern_token(raw) else {
            return;
        };
        if !pattern_can_cover_scan(&base, wildcard, &self.domain) {
            return;
        }
        let pattern = if wildcard { format!("*.{base}") } else { base };
        if polarity == Polarity::In {
            add_pattern_unique(&mut self.input, &mut self.seen_in, &pattern);
        } else {
            add_pattern_unique(&mut self.output, &mut self.seen_out, &pattern);
        }
    }

    fn add_env_labels(&mut self, labels: &[&str]) {
        for label in labels {
            let label = label.trim().to_lowercase();
            if label.is_empty() || self.env.len() >= MAX_SCOPE_PATTERNS {
                continue;
            }
            if self.seen_env.insert(label.clone()) {
                self.env.push(label);
            }
        }
    }
}

/// Parse the start of a line as a host list: leading bullet and label removed, then host
/// tokens separated by spaces/commas until the first non-token field.
///
/// "status.example.com, api.example.com — retired" yields both; "The web app
/// (app.example.com)" yields nothing — prose is not a list.
fn head_host_tokens(head: &str) -> Vec<String> {
    let mut text = head.trim();
    if let Some(found) = scope_label_re().find(text) {
        if found.start() == 0 {
            text = text[found.end()..].trim();
        }
    }
    let mut out = Vec::new();
    for field in text.split([' ', '\t', ',', ';']) {
        let token = field.trim_matches(|c| {
            matches!(
                c,
                '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | '_' | '`' | '·'
            )
        });
        let token = token.trim_end_matches(['.', ',', ':', ';']);
        if normalize_pattern_token(token).is_none() {
            break;
        }
        out.push(token.to_string());
    }
    out
}

fn add_pattern_unique(
    destination: &mut Vec<String>,
    seen: &mut std::collections::HashSet<String>,
    pattern: &str,
) {
    let pattern = pattern.trim().to_lowercase();
    if pattern.is_empty() || destination.len() >= MAX_SCOPE_PATTERNS {
        return;
    }
    if seen.insert(pattern.clone()) {
        destination.push(pattern);
    }
}

/// Reduce a token to its base host and wildcard flag, rejecting anything that is not
/// host-shaped.
fn normalize_pattern_token(raw: &str) -> Option<(String, bool)> {
    let mut text = raw.trim().to_lowercase();
    text = text.trim_end_matches('.').to_string();
    let mut wildcard = false;
    if let Some(rest) = text.strip_prefix("*.") {
        wildcard = true;
        text = rest.to_string();
    }
    text = text.trim_end_matches('.').to_string();
    if !host_shape_re().is_match(&text) {
        return None;
    }
    if let Some((_, last)) = text.rsplit_once('.') {
        if crate::all_digits(last) {
            return None;
        }
    }
    Some((text, wildcard))
}

fn clean_inline(text: &str) -> String {
    ws_run_re().replace_all(text, " ").trim().to_string()
}

fn strip_list_markers(text: &str) -> String {
    let text = blockquote_re().replace_all(text.trim(), "");
    md_bullet_re().replace_all(&text, "").trim().to_string()
}

/// Reduce an HTML document to markdown-ish lines: scripts dropped, code spans kept as
/// backticks, headings as "## ", block boundaries as newlines, everything else as text.
fn html_to_text(text: &str) -> String {
    let text = html_drop_re().replace_all(text, " ");
    let text = html_code_re().replace_all(&text, "`$1`");
    let text = html_heading_re().replace_all(&text, "\n## $2\n");
    let text = html_block_re().replace_all(&text, "\n");
    let text = html_strip_re().replace_all(&text, " ");
    let text = html_escape::decode_html_entities(&text);
    text.split('\n')
        .map(clean_inline)
        .collect::<Vec<_>>()
        .join("\n")
}

// ── regexes ────────────────────────────────────────────────────────────────────

#[allow(clippy::expect_used)]
fn host_shape_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,23}[a-z0-9])?$",
        )
        .expect("host shape")
    })
}

#[allow(clippy::expect_used)]
fn scope_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,23}[a-z0-9])?")
            .expect("scope token")
    })
}

#[allow(clippy::expect_used)]
fn md_heading_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^ {0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$").expect("heading"))
}

#[allow(clippy::expect_used)]
fn setext_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^ {0,3}(?:=+|-{3,})[ \t]*$").expect("setext"))
}

#[allow(clippy::expect_used)]
fn md_bullet_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[ \t]*(?:[-*•+]|\d{1,3}[.)])[ \t]+").expect("bullet"))
}

#[allow(clippy::expect_used)]
fn blockquote_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[ \t]*>+[ \t]*").expect("blockquote"))
}

#[allow(clippy::expect_used)]
fn scope_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:in[- ]scope|out[- ]of[- ]scope|not in[- ]scope|excluded|ineligible|eligible)[ \t]*[:\-–—]*[ \t]*")
            .expect("label")
    })
}

#[allow(clippy::expect_used)]
fn out_phrase_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bout[- ]of[- ]scope\b|\bnot in[- ]scope\b|\bexclud(?:ed|ing)\b|\bdo not test\b|\bnot eligible\b|\bnon[- ]?(?:eligible|qualifying)\b")
            .expect("out phrase")
    })
}

#[allow(clippy::expect_used)]
fn in_phrase_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bin[- ]scope\b|\bwithin[- ]scope\b|\bpolicy covers\b|\bthe following (?:are|is) (?:in[- ]scope|covered)\b|\bscope covers\b")
            .expect("in phrase")
    })
}

#[allow(clippy::expect_used)]
fn in_heading_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:scope|assets?|targets?|coverage|eligible)\b").expect("in heading")
    })
}

#[allow(clippy::expect_used)]
fn backtick_span_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new("`([^`\n]{1,300})`").expect("backtick"))
}

#[allow(clippy::expect_used)]
fn env_category_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(uat|dev(?:elopment)?|staging|stage|qa|quality[\s-]+assurance|test(?:ing)?|sandbox|pre[\s-]?prod(?:uction)?|beta|integration|int)\b")
            .expect("env")
    })
}

#[allow(clippy::expect_used)]
fn ws_run_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new("[ \t\u{c}\u{b}\u{a0}]+").expect("whitespace"))
}

#[allow(clippy::expect_used)]
fn html_drop_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?is)<(?:script|style|noscript|svg)[^>]*>.*?</(?:script|style|noscript|svg)\s*>",
        )
        .expect("drop")
    })
}

#[allow(clippy::expect_used)]
fn html_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<(?:code|pre)[^>]*>(.*?)</(?:code|pre)\s*>").expect("code"))
}

#[allow(clippy::expect_used)]
fn html_heading_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<h([1-6])[^>]*>(.*?)</h[1-6]\s*>").expect("h"))
}

#[allow(clippy::expect_used)]
fn html_block_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)</?(?:p|li|div|tr|td|th|ul|ol|table|section|article|header|footer|blockquote|h[1-6])[^>]*>|<br\s*/?>|<hr\s*/?>")
            .expect("block")
    })
}

#[allow(clippy::expect_used)]
fn html_strip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<[^>]*>").expect("strip"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Asset, PathHit, Program};

    fn page(url: &str, source: &str, raw: &str) -> PolicyPage {
        PolicyPage {
            url: url.into(),
            source: source.into(),
            status: 200,
            content_type: String::new(),
            raw: raw.into(),
            fetched_at: String::new(),
            note: String::new(),
        }
    }

    fn hosts(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn the_scan_target_is_never_excluded() {
        let scope = HostScope {
            in_patterns: vec!["api.example.com".into()],
            ..HostScope::default()
        };
        let (kept, excluded) =
            scope.classify_hosts("example.com", &hosts(&["example.com", "app.example.com"]));
        assert_eq!(kept, hosts(&["example.com"]), "the named target stays");
        assert_eq!(excluded, hosts(&["app.example.com"]));
    }

    #[test]
    fn hosts_outside_the_domain_are_left_alone() {
        let scope = HostScope {
            in_patterns: vec!["api.example.com".into()],
            ..HostScope::default()
        };
        let (kept, excluded) = scope.classify_hosts(
            "example.com",
            &hosts(&["api.example.com", "elsewhere.test"]),
        );
        assert!(kept.contains(&"elsewhere.test".to_string()));
        assert!(excluded.is_empty());
    }

    #[test]
    fn an_out_of_scope_pattern_wins_over_an_in_scope_one() {
        let scope = HostScope {
            in_patterns: vec!["*.example.com".into()],
            out_patterns: vec!["legacy.example.com".into()],
            ..HostScope::default()
        };
        let (_, excluded) = scope.classify_hosts(
            "example.com",
            &hosts(&["legacy.example.com", "api.example.com"]),
        );
        assert_eq!(excluded, hosts(&["legacy.example.com"]));
    }

    #[test]
    fn environment_labels_match_whole_tokens_not_substrings() {
        let labels = vec!["uat".to_string(), "dev".to_string()];
        assert!(matches_env_label(&labels, "uat-api.example.com"));
        assert!(matches_env_label(&labels, "learn-uat.example.com"));
        assert!(matches_env_label(&labels, "uat1.example.com"));
        assert!(matches_env_label(&labels, "api-dev.example.com"));
        assert!(!matches_env_label(&labels, "testimonials.example.com"));
        assert!(!matches_env_label(&labels, "international.example.com"));
        assert!(
            !matches_env_label(&labels, "devops.example.com"),
            "devops is not dev"
        );
    }

    #[test]
    fn wildcard_patterns_cover_the_base_and_below() {
        assert!(pattern_covers("*.example.com", "example.com"));
        assert!(pattern_covers("*.example.com", "a.example.com"));
        assert!(!pattern_covers("*.example.com", "example.com.evil.test"));
        assert!(pattern_covers("a.example.com", "a.example.com"));
    }

    #[test]
    fn structured_platform_scope_uses_assets_that_can_cover_the_estate() {
        let record = Record {
            programs: vec![Program {
                platform: "hackerone".into(),
                handle: "cleric".into(),
                in_scope: vec![Asset {
                    identifier: "example.com, *.app.example.com".into(),
                    ..Asset::default()
                }],
                out_of_scope: vec![Asset {
                    identifier: "legacy.example.com".into(),
                    ..Asset::default()
                }],
                ..Program::default()
            }],
            ..Record::default()
        };

        let scope = derive_host_scope(&record, "example.com");
        assert_eq!(scope.in_patterns, vec!["example.com", "*.app.example.com"]);
        assert_eq!(scope.out_patterns, vec!["legacy.example.com"]);
        assert_eq!(scope.source, "platform scope (hackerone/cleric)");
    }

    #[test]
    fn prose_is_mined_only_under_a_scope_heading() {
        let policy = "# Policy\n\n## In Scope\n\n- `a.example.com`\n\nThe app lives at b.example.com.\n\n## Out of Scope\n\n- `legacy.example.com`\n";
        let record = Record {
            policy_pages: vec![page("https://example.com/policy", "security.txt", policy)],
            ..Record::default()
        };

        let scope = derive_host_scope(&record, "example.com");
        assert_eq!(
            scope.in_patterns,
            vec!["a.example.com"],
            "a prose mention outside a scope section is not scope"
        );
        assert_eq!(scope.out_patterns, vec!["legacy.example.com"]);
    }

    #[test]
    fn an_operator_link_governs_even_when_it_derives_nothing() {
        let record = Record {
            programs: vec![Program {
                platform: "hackerone".into(),
                in_scope: vec![Asset {
                    identifier: "example.com".into(),
                    ..Asset::default()
                }],
                ..Program::default()
            }],
            policy_pages: vec![page(
                "https://example.com/operator-policy",
                "operator",
                "nothing scope-shaped here",
            )],
            ..Record::default()
        };

        assert!(has_operator_policy(&record));
        let scope = derive_host_scope(&record, "example.com");
        assert!(
            scope.empty(),
            "the operator's document is the source; a failed read derives nothing"
        );
    }

    #[test]
    fn an_out_of_scope_environment_category_adds_the_standard_labels() {
        let policy = "## Not in Scope\n\nUAT / DEV environment\n";
        let record = Record {
            policy_pages: vec![page("https://example.com/p", "security.txt", policy)],
            ..Record::default()
        };
        let scope = derive_host_scope(&record, "example.com");
        assert!(scope.out_env_labels.contains(&"uat".to_string()));
        assert!(scope.out_env_labels.contains(&"staging".to_string()));

        let (_, excluded) = scope.classify_hosts(
            "example.com",
            &hosts(&["uat-api.example.com", "api.example.com"]),
        );
        assert_eq!(excluded, hosts(&["uat-api.example.com"]));
    }

    #[test]
    fn a_served_probe_page_is_mined_like_a_policy() {
        let record = Record {
            probe: vec![PathHit {
                url: "https://example.com/bug-bounty".into(),
                status: 200,
                content_type: "text/html".into(),
                raw: "<h2>Not in Scope</h2><ul><li><code>old.example.com</code></li></ul>".into(),
                note: String::new(),
            }],
            ..Record::default()
        };
        let scope = derive_host_scope(&record, "example.com");
        assert_eq!(scope.out_patterns, vec!["old.example.com"]);
    }
}

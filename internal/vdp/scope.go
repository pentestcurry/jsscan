package vdp

import (
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// This file derives machine-readable host scope from a stored authorisation
// record, so a scan can exclude the subdomains its programme does not cover
// before any request goes out (see internal/platform/runner_scope.go).
//
// Safety property: every pattern derived here can only ever remove hosts from
// a scan. An over-broad in-scope pattern merely fails to exclude a host a
// stricter reading would have excluded — it never sends a request the scan
// would not already have sent without this file — while a missed or over-broad
// out-of-scope pattern can only add exclusions. Nothing an authorisation
// record says can widen traffic, and the operator's own exclusions always
// remain in force.
//
// Derivation, most authoritative first:
//
//  0. The operator's own policy link (Options.PolicyURL, stored with Source
//     "operator"): when the operator pointed the scan at a document, that
//     document governs — it is the "or here is the link" branch of a start.
//  1. Platform scope dumps: every in/out-of-scope asset of a matched programme
//     that names the domain or a host below it. Child wildcards such as
//     *.app.example.com are included — matchProgram's relation kinds describe
//     how an entry relates to the queried domain, which is narrower than "can
//     cover a host of this estate".
//  2. When no platform asset relates, the stored policy documents: host tokens
//     are mined only from lines inside scope-like sections (a heading matching
//     scope/assets/targets/…), only when the token is a code span, the start
//     of a list item, or the head of a labelled line, and only when the token
//     sits at or below the scanned domain. Prose sentences never contribute.
//
// Every derivation names its source so the scan records it verbatim.

// HostScope is the machine-readable host scope derived from one authorisation
// record. Patterns are lowercase hostnames or *.suffix wildcards; "*.<base>"
// covers <base> itself and every host below it.
type HostScope struct {
	InPatterns  []string
	OutPatterns []string
	// OutEnvLabels are non-production environment tokens the policy names as
	// out of scope (uat, dev, staging, qa, …). A discovered host is excluded
	// when one of its DNS labels carries a token, so a policy sentence such as
	// "Not in Scope: UAT / DEV environment" removes uat-api.example.com and
	// learn-lms-uat.example.com without the policy having to name every host.
	OutEnvLabels []string
	// Source describes where the patterns came from ("platform scope
	// (hackerone/cleric)", "policy text https://…") for the scan note.
	Source string
}

// Empty reports whether nothing usable was derived.
func (s HostScope) Empty() bool {
	return len(s.InPatterns) == 0 && len(s.OutPatterns) == 0 && len(s.OutEnvLabels) == 0
}

// maxScopePatterns caps each derived list; a record that publishes more is cut
// off (the scan note still names the source, so the truncation is auditable).
const maxScopePatterns = 64

// DeriveHostScope maps an authorisation record onto the host scope of a scan
// of domain. An operator-supplied policy link governs when present; then
// structured platform assets; prose policies are mined when neither exists.
// The derivation never guesses at coverage beyond the rules above, and an
// empty result means "nothing machine-readable found" — callers must not read
// it as "everything out of scope".
func DeriveHostScope(rec *Record, domain string) HostScope {
	if rec == nil {
		return HostScope{}
	}
	domain = normalizeHost(domain)
	if domain == "" {
		return HostScope{}
	}
	// The operator's link governs: when they pointed at a document, that
	// document is the source — not the auto-discovered material. An operator
	// page yielding nothing derives nothing (the fallback is the operator's
	// own exclusions, never a quieter source's patterns).
	if pages := operatorPages(rec); len(pages) > 0 {
		return minePages(pages, domain)
	}
	if sc := structuredHostScope(rec, domain); !sc.Empty() {
		return sc
	}
	return proseHostScope(rec, domain)
}

// ClassifyHosts splits discovered hosts into the ones the scope keeps and the
// ones it excludes. domain (the scan target itself) is always kept — the
// operator named it; this feature narrows the estate below it, it does not
// refuse the target. Hosts that are not below the domain are left alone.
//
// Hosts outside every in-scope pattern are excluded only when the scope
// actually lists something in scope: an out-of-scope-only record narrows
// nothing beyond its explicit entries.
func (s HostScope) ClassifyHosts(domain string, hosts []string) (kept, excluded []string) {
	domain = normalizeHost(domain)
	seen := make(map[string]struct{}, len(hosts))
	for _, raw := range hosts {
		h := normalizeHost(raw)
		if h == "" {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		if s.excludes(h, domain) {
			excluded = append(excluded, h)
			continue
		}
		kept = append(kept, h)
	}
	return kept, excluded
}

func (s HostScope) excludes(host, domain string) bool {
	if host == domain || !hostUnder(domain, host) {
		return false
	}
	if matchesAnyPattern(s.OutPatterns, host) || matchesEnvLabel(s.OutEnvLabels, host) {
		return true
	}
	return len(s.InPatterns) > 0 && !matchesAnyPattern(s.InPatterns, host)
}

// matchesEnvLabel reports whether any DNS label of host carries a non-production
// environment token. Labels are compared as hyphen-delimited tokens with a
// trailing run of digits removed (uat1 → uat), and the whole label with its
// hyphens removed (pre-prod → preprod). Substring matching is deliberately not
// used: "testimonials", "international" and "contest" are production names.
func matchesEnvLabel(labels []string, host string) bool {
	if len(labels) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(labels))
	for _, l := range labels {
		if l = strings.ToLower(strings.TrimSpace(l)); l != "" {
			set[l] = struct{}{}
		}
	}
	for _, label := range strings.Split(host, ".") {
		label = strings.ToLower(label)
		if _, ok := set[strings.ReplaceAll(label, "-", "")]; ok {
			return true
		}
		for _, tok := range strings.Split(label, "-") {
			tok = strings.TrimRight(tok, "0123456789")
			if tok == "" {
				continue
			}
			if _, ok := set[tok]; ok {
				return true
			}
		}
	}
	return false
}

// nonProdEnvLabels is the standard non-production label set applied when an
// out-of-scope section names an environment category. A policy that says
// "UAT / DEV environment" means the estate's non-production hosts, not only
// two literal labels; excluding stage/QA/test/sandbox along with them is
// traffic-monotonic — it can only remove requests.
var nonProdEnvLabels = []string{
	"uat", "dev", "development", "stage", "staging", "qa",
	"test", "testing", "sandbox", "preprod", "beta", "int", "integration",
}

// matchesAnyPattern reports whether host (lowercase) matches any exact or
// wildcard pattern.
func matchesAnyPattern(patterns []string, host string) bool {
	for _, p := range patterns {
		if patternCovers(p, host) {
			return true
		}
	}
	return false
}

// patternCovers reports whether one pattern covers host. "*.<base>" covers
// <base> itself and every host below it (the same reading the harness policy
// gate uses); an exact pattern covers only itself.
func patternCovers(pattern, host string) bool {
	if strings.HasPrefix(pattern, "*.") {
		base := pattern[2:]
		return host == base || strings.HasSuffix(host, "."+base)
	}
	return host == pattern
}

// hostUnder reports whether host is parent itself or sits below it.
func hostUnder(parent, host string) bool {
	return host == parent || strings.HasSuffix(host, "."+parent)
}

// --- structured platform scope ---------------------------------------------

// structuredHostScope derives scope from the matched programmes' raw asset
// lists. Unlike matchProgram's relation kinds, an asset counts here whenever
// it can cover a host of the scanned estate: the domain itself, anything below
// it, or a wildcard above it that spans it.
func structuredHostScope(rec *Record, domain string) HostScope {
	var in, out []string
	seenIn := map[string]struct{}{}
	seenOut := map[string]struct{}{}
	var names []string
	seenName := map[string]struct{}{}
	for _, p := range rec.Programs {
		contributed := false
		collect := func(assets []Asset, dst *[]string, seen map[string]struct{}) {
			for _, a := range assets {
				for _, tok := range assetHostTokens(a.Identifier) {
					pat, ok := scopePatternFor(tok, domain)
					if !ok {
						continue
					}
					addPatternUnique(dst, seen, pat)
					contributed = true
				}
			}
		}
		collect(p.InScope, &in, seenIn)
		collect(p.OutOfScope, &out, seenOut)
		if !contributed {
			continue
		}
		name := p.Platform
		if p.Handle != "" {
			name += "/" + p.Handle
		}
		if name == "" {
			name = p.URL
		}
		if name == "" {
			name = "unnamed programme"
		}
		if _, ok := seenName[name]; !ok && len(names) < 4 {
			seenName[name] = struct{}{}
			names = append(names, name)
		}
	}
	if len(in) == 0 && len(out) == 0 {
		return HostScope{}
	}
	return HostScope{InPatterns: in, OutPatterns: out, Source: "platform scope (" + strings.Join(names, ", ") + ")"}
}

// scopePatternFor normalises one asset token and reports whether it can cover
// a host of the scanned estate. Exact entries must sit at or below the domain;
// wildcards may additionally sit above it (covering the whole subtree).
func scopePatternFor(tok, domain string) (string, bool) {
	base, wild, ok := normalizePatternToken(tok)
	if !ok {
		return "", false
	}
	if !patternCanCoverScan(base, wild, domain) {
		return "", false
	}
	if wild {
		return "*." + base, true
	}
	return base, true
}

func patternCanCoverScan(base string, wild bool, domain string) bool {
	if hostUnder(domain, base) {
		return true
	}
	return wild && hostUnder(base, domain)
}

// --- operator-supplied policy pages -----------------------------------------

// OperatorSource tags the policy page the operator supplied directly (the
// scan-start "here is the link" branch, Options.PolicyURL). Exported so the
// runner can replace prior operator pages when a new link is given.
const OperatorSource = "operator"

// IsOperatorSource reports whether a page's Source marks it operator-supplied.
func IsOperatorSource(source string) bool {
	return strings.EqualFold(strings.TrimSpace(source), OperatorSource)
}

// HasOperatorPolicy reports whether rec carries an operator-supplied page
// (whatever its fetch status). When it does, DeriveHostScope uses that
// document alone; policy drafts must not add scope from other documents.
func HasOperatorPolicy(rec *Record) bool {
	return rec != nil && len(operatorPages(rec)) > 0
}

// operatorPages returns the operator-supplied pages of a record, whatever
// their fetch status: a failed fetch must derive nothing, not quietly fall
// back to other documents the operator did not name.
func operatorPages(rec *Record) []*PolicyPage {
	var out []*PolicyPage
	for _, pp := range rec.PolicyPages {
		if pp != nil && IsOperatorSource(pp.Source) {
			out = append(out, pp)
		}
	}
	return out
}

// --- prose policy scope -----------------------------------------------------

// policyTextPages returns the policy documents worth mining, preferring the
// markdown renditions over their HTML twins (same document, cleaner lines).
// Operator pages are excluded here: DeriveHostScope consults them directly.
func policyTextPages(rec *Record) []*PolicyPage {
	var md, plain []*PolicyPage
	for _, pp := range rec.PolicyPages {
		if pp == nil || IsOperatorSource(pp.Source) || pp.Status != http.StatusOK || strings.TrimSpace(pp.Raw) == "" {
			continue
		}
		if pageIsMarkdown(pp) {
			md = append(md, pp)
		} else {
			plain = append(plain, pp)
		}
	}
	// The own-site probe runs only when no named policy document was read, so
	// a served probe page is the record's own disclosure document — mine it
	// like one. upstox.com's /bug-bounty page exists only here and lists the
	// domains its programme excludes under "Not in Scope → Domains:"; skipping
	// it sent live probes to hosts the policy had named out of scope.
	for _, h := range rec.Probe {
		if h.Status != http.StatusOK || strings.TrimSpace(h.Raw) == "" {
			continue
		}
		plain = append(plain, &PolicyPage{
			URL:         h.URL,
			Source:      "own-site probe",
			Status:      h.Status,
			ContentType: h.ContentType,
			Raw:         h.Raw,
		})
	}
	if len(md) > 0 {
		return md
	}
	return plain
}

// contentIsMarkdown reports whether a stored page is a markdown rendition.
func contentIsMarkdown(contentType, source string) bool {
	if strings.Contains(strings.ToLower(contentType), "markdown") {
		return true
	}
	return strings.Contains(strings.ToLower(source), "(markdown)")
}

// pageIsMarkdown extends contentIsMarkdown with the URL shape: a document the
// operator names by .md link is mined as text even when the server labels it
// text/plain, rather than being run through the HTML reducer.
func pageIsMarkdown(pp *PolicyPage) bool {
	if contentIsMarkdown(pp.ContentType, pp.Source) {
		return true
	}
	u := strings.ToLower(pp.URL)
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	return strings.HasSuffix(u, ".md") || strings.HasSuffix(u, ".markdown")
}

// proseHostScope mines scope-shaped lines out of the stored policy documents.
func proseHostScope(rec *Record, domain string) HostScope {
	return minePages(policyTextPages(rec), domain)
}

// minePages mines one set of policy documents for scope-shaped lines. Pages
// without a readable body (failed fetches) contribute nothing — that is what
// makes "an operator link that could not be read" derive an empty scope
// rather than a substitute one.
func minePages(pages []*PolicyPage, domain string) HostScope {
	m := newScopeMiner(domain)
	var urls []string
	for _, pp := range pages {
		if pp == nil || pp.Status != http.StatusOK || strings.TrimSpace(pp.Raw) == "" {
			continue
		}
		text := pp.Raw
		if len(text) > maxMineBytes {
			text = text[:maxMineBytes]
		}
		if !pageIsMarkdown(pp) {
			text = htmlToText(text)
		}
		m.mine(text)
		urls = append(urls, pp.URL)
	}
	if len(m.in) == 0 && len(m.out) == 0 && len(m.env) == 0 {
		return HostScope{}
	}
	source := "policy text " + summarizeSourceURLs(urls)
	if len(m.env) > 0 {
		source += " (non-production env: " + strings.Join(m.env, ", ") + ")"
	}
	return HostScope{InPatterns: m.in, OutPatterns: m.out, OutEnvLabels: m.env, Source: source}
}

// maxMineBytes bounds how much stored text one document contributes to the
// miner; real policy documents are far smaller.
const maxMineBytes = 1 << 20

func summarizeSourceURLs(urls []string) string {
	switch len(urls) {
	case 0:
		return "unknown"
	case 1:
		return urls[0]
	case 2:
		return urls[0] + ", " + urls[1]
	default:
		return urls[0] + " (+" + strconv.Itoa(len(urls)-1) + " more)"
	}
}

const (
	scopeNeutral = iota
	scopeIn
	scopeOut
)

type scopeMiner struct {
	domain  string
	state   int
	in      []string
	out     []string
	env     []string
	seenIn  map[string]struct{}
	seenOut map[string]struct{}
	seenEnv map[string]struct{}
}

func newScopeMiner(domain string) *scopeMiner {
	return &scopeMiner{
		domain:  domain,
		seenIn:  map[string]struct{}{},
		seenOut: map[string]struct{}{},
		seenEnv: map[string]struct{}{},
	}
}

// mine walks the text line by line. A heading sets the section polarity; a
// label line ("The following are out of scope:", "In scope:") flips it;
// inline prose never flips it, so a policy can be read but not rewritten by
// stray words.
func (m *scopeMiner) mine(text string) {
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		raw := strings.TrimRight(lines[i], " \t\r")
		if hd := mdHeadingRe.FindStringSubmatch(raw); hd != nil {
			m.heading(hd[2])
			continue
		}
		if i+1 < len(lines) && strings.TrimSpace(raw) != "" && setextRe.MatchString(strings.TrimRight(lines[i+1], " \t\r")) {
			m.heading(strings.TrimSpace(raw))
			i++
			continue
		}
		m.line(raw)
	}
}

func (m *scopeMiner) heading(text string) {
	clean := cleanInline(text)
	switch {
	case outPhraseRe.MatchString(clean):
		m.state = scopeOut
	case inHeadingRe.MatchString(clean):
		m.state = scopeIn
	default:
		m.state = scopeNeutral
	}
}

func (m *scopeMiner) line(raw string) {
	clean := cleanInline(raw)
	if clean == "" {
		return
	}
	head := stripListMarkers(clean)
	labelish := strings.HasSuffix(strings.TrimRight(head, "*_` "), ":") || scopeLabelRe.MatchString(head)
	hasOut := outPhraseRe.MatchString(head)
	hasIn := !hasOut && inPhraseRe.MatchString(head)
	if labelish {
		switch {
		case hasOut:
			m.state = scopeOut
		case hasIn:
			m.state = scopeIn
		}
	}
	pol := m.state
	headTokens := headHostTokens(head)
	if len(headTokens) > 0 {
		switch {
		case hasOut:
			pol = scopeOut
		case hasIn:
			pol = scopeIn
		}
	}
	// A category line such as "UAT / DEV environment" names an environment,
	// not a host. Under an out-of-scope heading it contributes the standard
	// non-production label set; host-shaped lines are handled by the token
	// loop below and are not turned into labels.
	if pol == scopeOut && len(headTokens) == 0 && envCategoryRe.MatchString(head) {
		m.addEnvLabels(nonProdEnvLabels)
	}
	for _, span := range backtickSpanRe.FindAllStringSubmatch(raw, -1) {
		for _, tok := range scopeTokenRe.FindAllString(span[1], -1) {
			m.add(tok, pol)
		}
	}
	for _, tok := range headTokens {
		m.add(tok, pol)
	}
}

func (m *scopeMiner) add(raw string, pol int) {
	if pol == scopeNeutral {
		return
	}
	base, wild, ok := normalizePatternToken(raw)
	if !ok {
		return
	}
	if !patternCanCoverScan(base, wild, m.domain) {
		return
	}
	pat := base
	if wild {
		pat = "*." + base
	}
	if pol == scopeIn {
		addPatternUnique(&m.in, m.seenIn, pat)
		return
	}
	addPatternUnique(&m.out, m.seenOut, pat)
}

// addEnvLabels appends environment tokens, lowercased and deduplicated. The
// cap is the same as for patterns, so a pathological policy cannot grow the
// scan's exclusion set without bound.
func (m *scopeMiner) addEnvLabels(labels []string) {
	for _, l := range labels {
		l = strings.ToLower(strings.TrimSpace(l))
		if l == "" || len(m.env) >= maxScopePatterns {
			continue
		}
		if _, ok := m.seenEnv[l]; ok {
			continue
		}
		m.seenEnv[l] = struct{}{}
		m.env = append(m.env, l)
	}
}

// headHostTokens parses the start of a line as a host list: leading bullet and
// label removed, then host tokens separated by spaces/commas until the first
// non-token field. "status.example.com, api.example.com — retired" yields
// both; "The web app (app.example.com)" yields nothing — prose is not a list.
func headHostTokens(head string) []string {
	s := strings.TrimSpace(head)
	if loc := scopeLabelRe.FindStringIndex(s); loc != nil && loc[0] == 0 {
		s = strings.TrimSpace(s[loc[1]:])
	}
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == ';'
	}) {
		tok := strings.Trim(f, "()[]<>\"'_`·")
		tok = strings.TrimRight(tok, ".,:;")
		if _, _, ok := normalizePatternToken(tok); !ok {
			break
		}
		out = append(out, tok)
	}
	return out
}

// addPatternUnique appends one pattern, lowercased and deduplicated.
func addPatternUnique(dst *[]string, seen map[string]struct{}, pat string) {
	pat = strings.ToLower(strings.TrimSpace(pat))
	if pat == "" || len(*dst) >= maxScopePatterns {
		return
	}
	if _, ok := seen[pat]; ok {
		return
	}
	seen[pat] = struct{}{}
	*dst = append(*dst, pat)
}

// normalizePatternToken reduces a token to its base host and wildcard flag,
// rejecting anything that is not host-shaped.
func normalizePatternToken(raw string) (base string, wildcard, ok bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if strings.HasPrefix(s, "*.") {
		wildcard = true
		s = s[2:]
	}
	s = strings.TrimSuffix(s, ".")
	if !hostShapeRe.MatchString(s) {
		return "", false, false
	}
	if i := strings.LastIndexByte(s, '.'); i >= 0 && allDigits(s[i+1:]) {
		return "", false, false
	}
	return s, wildcard, true
}

// --- line-shape helpers -----------------------------------------------------

func cleanInline(s string) string {
	return strings.TrimSpace(wsRunRe.ReplaceAllString(s, " "))
}

func stripListMarkers(s string) string {
	s = strings.TrimSpace(s)
	s = blockquoteRe.ReplaceAllString(s, "")
	s = mdBulletRe.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

// htmlToText reduces an HTML document to markdown-ish lines: scripts dropped,
// code spans kept as `backticks`, headings as "## ", block boundaries as
// newlines, everything else as plain text.
func htmlToText(s string) string {
	s = htmlDropRe.ReplaceAllString(s, " ")
	s = htmlCodeRe.ReplaceAllString(s, "`$1`")
	s = htmlHeadingRe.ReplaceAllString(s, "\n## $2\n")
	s = htmlBlockRe.ReplaceAllString(s, "\n")
	s = htmlStripRe.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = cleanInline(l)
	}
	return strings.Join(lines, "\n")
}

// --- regexes ---------------------------------------------------------------

var (
	// hostShapeRe matches a dotted lowercase hostname whose final label starts
	// with a letter — enough to reject version numbers, IPs and file names.
	hostShapeRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,23}[a-z0-9])?$`)
	// scopeTokenRe finds host-shaped tokens inside free text.
	scopeTokenRe = regexp.MustCompile(`(?i)(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,23}[a-z0-9])?`)

	mdHeadingRe  = regexp.MustCompile(`^ {0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$`)
	setextRe     = regexp.MustCompile(`^ {0,3}(?:=+|-{3,})[ \t]*$`)
	mdBulletRe   = regexp.MustCompile(`^[ \t]*(?:[-*•+]|\d{1,3}[.)])[ \t]+`)
	blockquoteRe = regexp.MustCompile(`^[ \t]*>+[ \t]*`)

	// scopeLabelRe matches a leading "In scope:" style label; scopeLabelEnd
	// handles the "not in scope" negative form via outPhraseRe ordering.
	scopeLabelRe = regexp.MustCompile(`(?i)^(?:in[- ]scope|out[- ]of[- ]scope|not in[- ]scope|excluded|ineligible|eligible)[ \t]*[:\-–—]*[ \t]*`)

	outPhraseRe = regexp.MustCompile(`(?i)\bout[- ]of[- ]scope\b|\bnot in[- ]scope\b|\bexclud(?:ed|ing)\b|\bdo not test\b|\bnot eligible\b|\bnon[- ]?(?:eligible|qualifying)\b`)
	inPhraseRe  = regexp.MustCompile(`(?i)\bin[- ]scope\b|\bwithin[- ]scope\b|\bpolicy covers\b|\bthe following (?:are|is) (?:in[- ]scope|covered)\b|\bscope covers\b`)
	inHeadingRe = regexp.MustCompile(`(?i)\b(?:scope|assets?|targets?|coverage|eligible)\b`)

	backtickSpanRe = regexp.MustCompile("`([^`\n]{1,300})`")

	// envCategoryRe matches a non-production environment category line. The
	// word boundaries matter: "testimonials", "international" and "contest"
	// are production names, not environments.
	envCategoryRe = regexp.MustCompile(`(?i)\b(uat|dev(?:elopment)?|staging|stage|qa|quality[\s-]+assurance|test(?:ing)?|sandbox|pre[\s-]?prod(?:uction)?|beta|integration|int)\b`)

	wsRunRe       = regexp.MustCompile(`[ \t\f\v\x{00A0}]+`)
	htmlDropRe    = regexp.MustCompile(`(?is)<(?:script|style|noscript|svg)[^>]*>.*?</(?:script|style|noscript|svg)\s*>`)
	htmlCodeRe    = regexp.MustCompile(`(?is)<(?:code|pre)[^>]*>(.*?)</(?:code|pre)\s*>`)
	htmlHeadingRe = regexp.MustCompile(`(?is)<h([1-6])[^>]*>(.*?)</h[1-6]\s*>`)
	htmlBlockRe   = regexp.MustCompile(`(?i)</?(?:p|li|div|tr|td|th|ul|ol|table|section|article|header|footer|blockquote|h[1-6])[^>]*>|<br\s*/?>|<hr\s*/?>`)
	htmlStripRe   = regexp.MustCompile(`(?s)<[^>]*>`)
)

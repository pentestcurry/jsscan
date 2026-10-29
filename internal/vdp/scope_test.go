package vdp

import (
	"strings"
	"testing"
)

// The real scope-shaped sections of cleric.ai's markdown policy (stored
// verbatim in the live record; "@@" stands for a backtick, which a Go raw
// string cannot carry). The narrative sections around it matter as much as
// the list: none of their prose may leak into the derived scope.
const clericPolicyMarkdown = `
# Vulnerability Disclosure Policy

> How to report a security vulnerability to security@cleric.ai, response targets, and safe harbor.

We do not run a bug bounty program and do not offer payment for reports.

## Scope

This policy covers:

- The Cleric web app (@@*.app.cleric.ai@@)
- The Cleric Slack app and MCP server
- The trial signup flow (cleric.ai/start)

The following are out of scope:

- Services run by third parties, even when they are served from a cleric.ai subdomain. Report those to the vendor.
- Another customer's workspace or data. Test only against a trial account you created yourself.
- Denial of service, load testing, or anything that degrades the service for others.
- Social engineering, phishing, or physical attacks against Cleric staff, offices or infrastructure.
- Reports without a demonstrated security impact, such as missing security headers, email configuration (SPF, DKIM, DMARC), TLS cipher choices, clickjacking on pages without sensitive actions, or output from automated scanners.

## How to report

Email [security@cleric.ai](mailto:security@cleric.ai). Please include:

- The affected URL, component or feature
- Step-by-step instructions to reproduce it

## Guidelines

When researching vulnerabilities, please:

- Access only the minimum data needed to demonstrate the issue.
- Avoid automated scanning that sends high volumes of traffic.
`

func unbacktick(s string) string { return strings.ReplaceAll(s, "@@", "`") }

func markdownRecord(domain, text string) *Record {
	return &Record{
		Domain: domain,
		PolicyPages: []*PolicyPage{{
			URL:         "https://" + domain + "/vulnerability-disclosure.md",
			Source:      "security.txt (markdown)",
			Status:      200,
			ContentType: "text/markdown; charset=utf-8",
			Raw:         unbacktick(text),
		}},
	}
}

func TestDeriveHostScopeStructuredAssets(t *testing.T) {
	rec := &Record{Domain: "cleric.ai", Programs: []Program{{
		Platform: "hackerone",
		Handle:   "cleric",
		URL:      "https://hackerone.com/cleric",
		InScope: []Asset{
			{Identifier: "*.cleric.ai"},
			{Identifier: "*.app.cleric.ai"}, // child wildcard: not in Matched, still scope
			{Identifier: "api.cleric.ai"},
			{Identifier: "somevendor.example"}, // unrelated: must not leak in
		},
		OutOfScope: []Asset{
			{Identifier: "legacy.cleric.ai"},
			{Identifier: "*.staging.cleric.ai"},
			{Identifier: "other.example.net"},
		},
		Matched: []Matched{{Identifier: "*.cleric.ai", Kind: "wildcard"}},
	}}}
	sc := DeriveHostScope(rec, "cleric.ai")
	if got, want := strings.Join(sc.InPatterns, ","), "*.cleric.ai,*.app.cleric.ai,api.cleric.ai"; got != want {
		t.Fatalf("in = %q, want %q", got, want)
	}
	if got, want := strings.Join(sc.OutPatterns, ","), "legacy.cleric.ai,*.staging.cleric.ai"; got != want {
		t.Fatalf("out = %q, want %q", got, want)
	}
	if sc.Source != "platform scope (hackerone/cleric)" {
		t.Fatalf("source = %q", sc.Source)
	}
}

// A scan of a subdomain covered by an ancestor wildcard keeps the whole
// subtree: *.cleric.ai covers app.cleric.ai and everything below it.
func TestDeriveHostScopeAncestorWildcard(t *testing.T) {
	rec := &Record{Domain: "app.cleric.ai", Programs: []Program{{
		Platform: "hackerone", Handle: "cleric",
		InScope: []Asset{{Identifier: "*.cleric.ai"}},
		Matched: []Matched{{Identifier: "*.cleric.ai", Kind: "wildcard"}},
	}}}
	sc := DeriveHostScope(rec, "app.cleric.ai")
	if len(sc.InPatterns) != 1 || sc.InPatterns[0] != "*.cleric.ai" {
		t.Fatalf("in = %v", sc.InPatterns)
	}
	kept, excluded := sc.ClassifyHosts("app.cleric.ai", []string{"app.cleric.ai", "x.app.cleric.ai"})
	if len(excluded) != 0 || len(kept) != 2 {
		t.Fatalf("kept=%v excluded=%v", kept, excluded)
	}
}

// Structured platform data wins even when prose policies carry other hosts.
func TestDeriveHostScopeStructuredBeatsProse(t *testing.T) {
	rec := markdownRecord("cleric.ai", clericPolicyMarkdown)
	rec.Programs = []Program{{
		Platform: "bugcrowd", Handle: "cleric",
		InScope: []Asset{{Identifier: "*.cleric.ai"}},
		Matched: []Matched{{Identifier: "*.cleric.ai", Kind: "wildcard"}},
	}}
	sc := DeriveHostScope(rec, "cleric.ai")
	if len(sc.InPatterns) != 1 || sc.InPatterns[0] != "*.cleric.ai" {
		t.Fatalf("in = %v (prose must not have been mined)", sc.InPatterns)
	}
	if !strings.Contains(sc.Source, "platform scope") {
		t.Fatalf("source = %q", sc.Source)
	}
}

// An operator-supplied policy link governs: with one present, neither platform
// assets nor the auto-discovered documents are consulted.
func TestDeriveHostScopeOperatorLinkGoverns(t *testing.T) {
	rec := markdownRecord("cleric.ai", clericPolicyMarkdown)
	rec.Programs = []Program{{
		Platform: "hackerone", Handle: "cleric",
		InScope: []Asset{{Identifier: "*.cleric.ai"}},
		Matched: []Matched{{Identifier: "*.cleric.ai", Kind: "wildcard"}},
	}}
	rec.PolicyPages = append(rec.PolicyPages, &PolicyPage{
		URL: "https://ops.example/policy.md", Source: OperatorSource, Status: 200,
		ContentType: "text/plain; charset=utf-8", Raw: unbacktick(clericPolicyMarkdown),
	})
	sc := DeriveHostScope(rec, "cleric.ai")
	if got, want := strings.Join(sc.InPatterns, ","), "*.app.cleric.ai"; got != want {
		t.Fatalf("in = %q, want %q", got, want)
	}
	if !strings.Contains(sc.Source, "policy text https://ops.example/policy.md") {
		t.Fatalf("source = %q, want the operator page (structured scope must be ignored)", sc.Source)
	}
}

// Only the operator's page is mined: a stored auto-discovered document with
// different patterns must not contribute alongside it.
func TestDeriveHostScopeOperatorLinkOnlySourceMined(t *testing.T) {
	rec := markdownRecord("example.com", "## Scope\n\n- `*.app.example.com`\n")
	rec.PolicyPages = append(rec.PolicyPages, &PolicyPage{
		URL: "https://example.com/operator-policy.md", Source: OperatorSource, Status: 200,
		ContentType: "text/plain; charset=utf-8", Raw: "## Scope\n\n- `api.example.com`\n",
	})
	sc := DeriveHostScope(rec, "example.com")
	if got, want := strings.Join(sc.InPatterns, ","), "api.example.com"; got != want {
		t.Fatalf("in = %q, want %q (only the operator page)", got, want)
	}
	if !strings.Contains(sc.Source, "operator-policy.md") {
		t.Fatalf("source = %q", sc.Source)
	}
}

// An operator link that could not be read derives nothing — not a quieter
// fallback to the documents the operator did not name.
func TestDeriveHostScopeOperatorLinkUnreadableNoFallback(t *testing.T) {
	rec := markdownRecord("cleric.ai", clericPolicyMarkdown)
	rec.PolicyPages = append(rec.PolicyPages, &PolicyPage{
		URL: "https://ops.example/policy.md", Source: OperatorSource, Status: 500,
		Note: "refused by the site (500)",
	})
	if sc := DeriveHostScope(rec, "cleric.ai"); !sc.Empty() {
		t.Fatalf("scope = %+v, want empty (no fallback)", sc)
	}
}

// pageIsMarkdown recognises a document by content type, stored source suffix
// and .md URL shape — a link the operator names is mined as text even when the
// server labels it text/plain.
func TestPageIsMarkdown(t *testing.T) {
	cases := []struct {
		name                string
		contentType, source string
		url                 string
		want                bool
	}{
		{"md url", "text/plain", OperatorSource, "https://x.example/policy.md", true},
		{"markdown url with query", "text/plain", OperatorSource, "https://x.example/policy.markdown?v=2", true},
		{"plain url", "text/plain", OperatorSource, "https://x.example/policy", false},
		{"markdown content type", "text/markdown", OperatorSource, "https://x.example/policy", true},
		{"stored twin suffix", "text/html", "security.txt (markdown)", "https://x.example/policy", true},
	}
	for _, tc := range cases {
		pp := &PolicyPage{ContentType: tc.contentType, Source: tc.source, URL: tc.url}
		if got := pageIsMarkdown(pp); got != tc.want {
			t.Errorf("%s: pageIsMarkdown = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The cleric.ai case: prose-only record, scope mined from the markdown twin.
// The only pattern is the backticked web app wildcard — the narrative ("even
// when they are served from a cleric.ai subdomain") must not contribute.
func TestDeriveHostScopeProseCleric(t *testing.T) {
	sc := DeriveHostScope(markdownRecord("cleric.ai", clericPolicyMarkdown), "cleric.ai")
	if got, want := strings.Join(sc.InPatterns, ","), "*.app.cleric.ai"; got != want {
		t.Fatalf("in = %q, want %q", got, want)
	}
	if len(sc.OutPatterns) != 0 {
		t.Fatalf("out = %v, want none (behavioural exclusions are not hosts)", sc.OutPatterns)
	}
	if !strings.Contains(sc.Source, "policy text https://cleric.ai/vulnerability-disclosure.md") {
		t.Fatalf("source = %q", sc.Source)
	}

	kept, excluded := sc.ClassifyHosts("cleric.ai", []string{
		"cleric.ai", "app.cleric.ai", "www.app.cleric.ai", "api.cleric.ai", "blog.cleric.ai", "start.cleric.ai",
	})
	if got, want := strings.Join(excluded, ","), "api.cleric.ai,blog.cleric.ai,start.cleric.ai"; got != want {
		t.Fatalf("excluded = %q, want %q", got, want)
	}
	if got, want := strings.Join(kept, ","), "cleric.ai,app.cleric.ai,www.app.cleric.ai"; got != want {
		t.Fatalf("kept = %q, want %q", got, want)
	}
}

// A label line flips polarity mid-section: "The following are out of scope:"
// turns the bullets below it into out entries.
func TestDeriveHostScopeLabelFlip(t *testing.T) {
	text := `
## Scope

In scope: api.example.com

The following are out of scope:

- legacy.example.com
- *.staging.example.com
`
	sc := DeriveHostScope(markdownRecord("example.com", text), "example.com")
	if got, want := strings.Join(sc.InPatterns, ","), "api.example.com"; got != want {
		t.Fatalf("in = %q, want %q", got, want)
	}
	if got, want := strings.Join(sc.OutPatterns, ","), "legacy.example.com,*.staging.example.com"; got != want {
		t.Fatalf("out = %q, want %q", got, want)
	}
}

// A backticked host outside any scope section is not a scope claim: the
// reporting/contact prose must not become a pattern.
func TestDeriveHostScopeIgnoresNeutralSections(t *testing.T) {
	text := `
## How to report

Email [security@example.com](mailto:security@example.com) or see @@reporting.example.com@@.

## Acknowledgements

Thanks to the researchers who reported issues on @@dashboard.example.com@@.
`
	sc := DeriveHostScope(markdownRecord("example.com", text), "example.com")
	if !sc.Empty() {
		t.Fatalf("scope = %+v, want empty", sc)
	}
}

// Plain prose ("This policy covers our website app.example.com …") is not a
// list and must not be mined even inside the scope section.
func TestDeriveHostScopeIgnoresProseSentences(t *testing.T) {
	text := `
## Scope

This policy covers our marketing website example.com and the app at app.example.com but nothing else.
`
	sc := DeriveHostScope(markdownRecord("example.com", text), "example.com")
	if !sc.Empty() {
		t.Fatalf("scope = %+v, want empty", sc)
	}
}

func TestDeriveHostScopeHTMLFallback(t *testing.T) {
	html := `<html><body><h2>Scope</h2><ul><li>The app (<code>*.app.example.com</code>)</li></ul>` +
		`<h2>Out of scope</h2><ul><li>legacy.example.com</li><li>Partner sites: *.vendor.example</li></ul></body></html>`
	rec := &Record{Domain: "example.com", PolicyPages: []*PolicyPage{{
		URL:         "https://example.com/disclosure",
		Source:      "security.txt",
		Status:      200,
		ContentType: "text/html; charset=utf-8",
		Raw:         html,
	}}}
	sc := DeriveHostScope(rec, "example.com")
	if got, want := strings.Join(sc.InPatterns, ","), "*.app.example.com"; got != want {
		t.Fatalf("in = %q, want %q", got, want)
	}
	if got, want := strings.Join(sc.OutPatterns, ","), "legacy.example.com"; got != want {
		t.Fatalf("out = %q, want %q", got, want)
	}
}

// The upstox.com case: the only own evidence was the own-site probe page
// (https://upstox.com/bug-bounty). Its accordion carries a "Not in Scope"
// heading and, inside it, a "Domains:" sub-list. A served probe page is the
// record's own policy document and must be mined like a named one — skipping
// it let the live stage probe hosts the policy had named out of scope.
func TestDeriveHostScopeMinesProbePageOutOfScopeDomains(t *testing.T) {
	const page = `<html><body>
<h3>Not in Scope</h3>
<ul><li>Content Security Policy (CSP) not deployed/implemented</li><li>DoS / DDoS attacks</li><li>UAT / DEV environment</li></ul>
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
</body></html>`
	rec := &Record{Domain: "upstox.com", Probe: []PathHit{{
		URL:         "https://upstox.com/bug-bounty",
		Status:      200,
		ContentType: "text/html; charset=utf-8",
		Raw:         page,
	}}}
	sc := DeriveHostScope(rec, "upstox.com")
	if got, want := strings.Join(sc.OutPatterns, ","),
		"smallcases.upstox.com,streak.upstox.com,community.upstox.com,learn-lms.upstox.com,help.upstox.com,employee-benefits.upstox.com,webstories.upstox.com"; got != want {
		t.Fatalf("out = %q, want %q (path entry upstox.com/uplearn is not a host pattern)", got, want)
	}
	if len(sc.InPatterns) != 0 {
		t.Fatalf("in = %v, want none", sc.InPatterns)
	}
	if !strings.Contains(sc.Source, "policy text https://upstox.com/bug-bounty") {
		t.Fatalf("source = %q", sc.Source)
	}
	if !strings.Contains(sc.Source, "non-production env") {
		t.Fatalf("source = %q, want the environment labels named", sc.Source)
	}
	for _, want := range []string{"uat", "dev", "stage", "qa", "test", "sandbox", "preprod", "beta", "int"} {
		if !containsString(sc.OutEnvLabels, want) {
			t.Fatalf("OutEnvLabels = %v, missing %q", sc.OutEnvLabels, want)
		}
	}

	kept, excluded := sc.ClassifyHosts("upstox.com", []string{
		"upstox.com", "api.upstox.com",
		"smallcases.upstox.com", "help.upstox.com", "webstories.upstox.com",
		"uat.upstox.com", "uat1.upstox.com", "learn-lms-uat.upstox.com",
		"qa-pro.upstox.com", "stage.quantiply.upstox.com", "admin-api-stage.quantiply.upstox.com",
		"test.upstox.com", "dev-in.upstox.com", "pre-prod.upstox.com",
		"international.upstox.com", "testimonials.upstox.com", "contest.upstox.com", "prod.upstox.com",
	})
	if got, want := strings.Join(excluded, ","),
		"smallcases.upstox.com,help.upstox.com,webstories.upstox.com,uat.upstox.com,uat1.upstox.com,learn-lms-uat.upstox.com,qa-pro.upstox.com,stage.quantiply.upstox.com,admin-api-stage.quantiply.upstox.com,test.upstox.com,dev-in.upstox.com,pre-prod.upstox.com"; got != want {
		t.Fatalf("excluded = %q, want %q", got, want)
	}
	if got, want := strings.Join(kept, ","),
		"upstox.com,api.upstox.com,international.upstox.com,testimonials.upstox.com,contest.upstox.com,prod.upstox.com"; got != want {
		t.Fatalf("kept = %q, want %q (the apex is never excluded; substring lookalikes stay)", got, want)
	}
}

func TestMatchesEnvLabelBoundaries(t *testing.T) {
	for _, host := range []string{
		"uat.example.com", "uat1.example.com", "learn-lms-uat.example.com",
		"qa-pro.example.com", "stage.quantiply.example.com", "pre-prod.example.com",
		"test-app1.example.com", "dev-in.example.com", "int.example.com", "sandbox.example.com",
	} {
		if !matchesEnvLabel(nonProdEnvLabels, host) {
			t.Errorf("matchesEnvLabel(%q) = false, want true", host)
		}
	}
	for _, host := range []string{
		"international.example.com", "testimonials.example.com",
		"contest.example.com", "prod.example.com", "devops.example.com", "example.com",
	} {
		if matchesEnvLabel(nonProdEnvLabels, host) {
			t.Errorf("matchesEnvLabel(%q) = true, want false (substring lookalike)", host)
		}
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestDeriveHostScopeEmptyRecord(t *testing.T) {
	if sc := DeriveHostScope(nil, "example.com"); !sc.Empty() {
		t.Fatalf("nil record: %+v", sc)
	}
	rec := &Record{Domain: "example.com"}
	if sc := DeriveHostScope(rec, "example.com"); !sc.Empty() {
		t.Fatalf("bare record: %+v", sc)
	}
}

func TestClassifyHosts(t *testing.T) {
	cases := []struct {
		name    string
		scope   HostScope
		domain  string
		hosts   []string
		kept    string
		exclude string
	}{
		{
			name:    "listed subtree kept, siblings excluded",
			scope:   HostScope{InPatterns: []string{"*.app.cleric.ai", "docs.cleric.ai"}},
			domain:  "cleric.ai",
			hosts:   []string{"cleric.ai", "app.cleric.ai", "x.app.cleric.ai", "docs.cleric.ai", "api.cleric.ai"},
			kept:    "cleric.ai,app.cleric.ai,x.app.cleric.ai,docs.cleric.ai",
			exclude: "api.cleric.ai",
		},
		{
			name:    "explicit out wins over wildcard in",
			scope:   HostScope{InPatterns: []string{"*.cleric.ai"}, OutPatterns: []string{"legacy.cleric.ai"}},
			domain:  "cleric.ai",
			hosts:   []string{"a.cleric.ai", "legacy.cleric.ai"},
			kept:    "a.cleric.ai",
			exclude: "legacy.cleric.ai",
		},
		{
			name:   "apex is never excluded",
			scope:  HostScope{OutPatterns: []string{"cleric.ai"}},
			domain: "cleric.ai",
			hosts:  []string{"cleric.ai", "a.cleric.ai"},
			kept:   "cleric.ai,a.cleric.ai",
		},
		{
			name:    "out-only scope narrows nothing else",
			scope:   HostScope{OutPatterns: []string{"old.cleric.ai"}},
			domain:  "cleric.ai",
			hosts:   []string{"old.cleric.ai", "api.cleric.ai"},
			kept:    "api.cleric.ai",
			exclude: "old.cleric.ai",
		},
		{
			name:   "empty scope keeps everything",
			scope:  HostScope{},
			domain: "cleric.ai",
			hosts:  []string{"cleric.ai", "api.cleric.ai"},
			kept:   "cleric.ai,api.cleric.ai",
		},
		{
			name:    "exact in pattern covers only itself",
			scope:   HostScope{InPatterns: []string{"api.cleric.ai"}},
			domain:  "cleric.ai",
			hosts:   []string{"cleric.ai", "api.cleric.ai", "www.cleric.ai"},
			kept:    "cleric.ai,api.cleric.ai",
			exclude: "www.cleric.ai",
		},
		{
			name:   "duplicates collapse",
			scope:  HostScope{InPatterns: []string{"*.cleric.ai"}},
			domain: "cleric.ai",
			hosts:  []string{"a.cleric.ai", "A.cleric.ai", "a.cleric.ai"},
			kept:   "a.cleric.ai",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kept, excluded := tc.scope.ClassifyHosts(tc.domain, tc.hosts)
			if got := strings.Join(kept, ","); got != tc.kept {
				t.Fatalf("kept = %q, want %q", got, tc.kept)
			}
			if got := strings.Join(excluded, ","); got != tc.exclude {
				t.Fatalf("excluded = %q, want %q", got, tc.exclude)
			}
		})
	}
}

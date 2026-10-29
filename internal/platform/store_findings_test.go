package platform

import (
	"strings"
	"testing"

	"jsscan/internal/secrets"
	"jsscan/internal/signals"
	"jsscan/internal/testtemp"
)

// TestCollapseFindingsKeepsOneRowPerHostFact pins the load-time collapse: rows that
// describe the same host-level fact across many URLs keep one row, annotated with the
// URL count, while per-URL kinds and delta rows pass through untouched.
func TestCollapseFindingsKeepsOneRowPerHostFact(t *testing.T) {
	in := []FindingRow{
		{Kind: "header", Host: "a.example.com", URL: "https://a.example.com/", Evidence: "Content-Security-Policy: (absent)", Detail: "No CSP."},
		{Kind: "header", Host: "a.example.com", URL: "https://a.example.com/login", Evidence: "Content-Security-Policy: (absent)", Detail: "No CSP."},
		{Kind: "header", Host: "a.example.com", URL: "https://a.example.com/app", Evidence: "Strict-Transport-Security: (absent)", Detail: "No HSTS."},
		{Kind: "dom_sink", Host: "b.example.com", URL: "https://b.example.com/1.js", Evidence: "el.innerHTML = x", Detail: "Sink."},
		{Kind: "dom_sink", Host: "b.example.com", URL: "https://b.example.com/2.js", Evidence: "el.innerHTML = x", Detail: "Sink."},
		{Kind: "delta", Host: "b.example.com", URL: "https://b.example.com/x", Evidence: "v1", Detail: "New."},
	}
	out := collapseFindings(in)
	if len(out) != 5 {
		t.Fatalf("collapsed rows = %d, want 5: %+v", len(out), out)
	}
	if !strings.Contains(out[0].Detail, "seen across 2 URLs") {
		t.Errorf("kept row lacks the URL-count annotation: %q", out[0].Detail)
	}
	if out[0].URL != "https://a.example.com/" {
		t.Errorf("kept row URL = %q, want the first occurrence", out[0].URL)
	}
	// Per-URL kinds keep every row even when kind, host and evidence match.
	if out[2].Kind != "dom_sink" || out[3].Kind != "dom_sink" {
		t.Fatalf("dom_sink rows were collapsed: %+v", out[2:])
	}
	if strings.Contains(out[2].Detail, "seen across") {
		t.Errorf("per-URL kind was annotated: %q", out[2].Detail)
	}
}

// TestRollupFindingsGroupsEstatePatterns pins the estate rollup: the same (kind,
// evidence) on >= 3 hosts becomes one entry with its blast radius, ordered by host
// count; smaller groups and delta rows generate no entries.
func TestRollupFindingsGroupsEstatePatterns(t *testing.T) {
	row := func(kind, host, url, ev string) FindingRow {
		return FindingRow{Kind: kind, Severity: "low", Score: 20, Host: host, URL: url, Evidence: ev, Detail: "d"}
	}
	in := []FindingRow{
		row("header", "a.example.com", "https://a.example.com/", "Content-Security-Policy: (absent)"),
		row("header", "a.example.com", "https://a.example.com/login", "Content-Security-Policy: (absent)"),
		row("header", "b.example.com", "https://b.example.com/", "Content-Security-Policy: (absent)"),
		row("header", "c.example.com", "https://c.example.com/", "Content-Security-Policy: (absent)"),
		// Four hosts: larger blast radius, must sort first.
		row("header", "d.example.com", "https://d.example.com/", "X-Content-Type-Options: (absent)"),
		row("header", "e.example.com", "https://e.example.com/", "X-Content-Type-Options: (absent)"),
		row("header", "f.example.com", "https://f.example.com/", "X-Content-Type-Options: (absent)"),
		row("header", "g.example.com", "https://g.example.com/", "X-Content-Type-Options: (absent)"),
		// Only two hosts: not a pattern.
		row("cookie", "a.example.com", "https://a.example.com/", "SESSIONID: no Secure"),
		row("cookie", "b.example.com", "https://b.example.com/", "SESSIONID: no Secure"),
		// Delta rows are a change feed even when the same value recurs.
		row("delta", "a.example.com", "https://a.example.com/x", "shared-value"),
		row("delta", "b.example.com", "https://b.example.com/y", "shared-value"),
		row("delta", "c.example.com", "https://c.example.com/z", "shared-value"),
	}
	out := rollupFindings(in)
	if len(out) != 2 {
		t.Fatalf("rollup entries = %d, want 2: %+v", len(out), out)
	}
	top := out[0]
	if top.Evidence != "X-Content-Type-Options: (absent)" || len(top.Hosts) != 4 {
		t.Fatalf("top entry = %+v, want the four-host XCTO pattern", top)
	}
	second := out[1]
	if len(second.Hosts) != 3 {
		t.Errorf("second entry hosts = %v, want 3", second.Hosts)
	}
	if second.URLs != 4 {
		t.Errorf("second entry urls = %d, want 4 distinct URLs", second.URLs)
	}
	if second.Evidence != "Content-Security-Policy: (absent)" {
		t.Errorf("second entry evidence = %q", second.Evidence)
	}
}

// TestDeltaSeverityMapping pins the mapping from a secret's stored severity onto the
// finding scale.
func TestDeltaSeverityMapping(t *testing.T) {
	cases := []struct{ in, want string }{
		{"critical", signals.SevHigh},
		{"HIGH", signals.SevHigh},
		{"medium", signals.SevMedium},
		{"low", signals.SevLow},
		{"", signals.SevInfo},
		{"informational", signals.SevInfo},
	}
	for _, c := range cases {
		if got := deltaSeverity(c.in); got != c.want {
			t.Errorf("deltaSeverity(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestDeltaFindingsInheritSecretSeverity pins the end-to-end behaviour: a "new secret"
// delta carries the secret's own severity instead of a flat medium, and a secret the
// previous completed scan already recorded is not reported at all.
func TestDeltaFindingsInheritSecretSeverity(t *testing.T) {
	st, err := OpenStore(testtemp.Dir(t) + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("prev", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetStatus("prev", StatusDone, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSecrets("prev", []SecretRow{
		{Type: "auth_token", Value: "old-token", SourceURL: "https://a.example.com/app.js", Severity: "high"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateScan("cur", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}

	r := NewRunner(st, nil)
	got := r.deltaFindings("cur", "example.com", nil, nil, []secrets.Secret{
		{Type: "auth_token", Value: "old-token", SourceURL: "https://a.example.com/app.js", Severity: "high"},
		{Type: "auth_token", Value: "new-token", SourceURL: "https://a.example.com/v2.js", Severity: "critical"},
		{Type: "high_entropy_string", Value: "entropy-noise", SourceURL: "https://a.example.com/v2.js", Severity: "low"},
		{Type: "credential_context_string", Value: "ctx-value", SourceURL: "https://a.example.com/v2.js", Severity: "medium"},
	})

	want := map[string]string{
		"new-token":     signals.SevHigh,
		"entropy-noise": signals.SevLow,
		"ctx-value":     signals.SevMedium,
	}
	if len(got) != len(want) {
		t.Fatalf("delta findings = %d, want %d: %+v", len(got), len(want), got)
	}
	for _, f := range got {
		if f.Kind != signals.KindDelta {
			t.Errorf("kind = %q, want %q", f.Kind, signals.KindDelta)
		}
		if f.Evidence == "old-token" {
			t.Errorf("a secret the previous scan recorded was reported as new")
		}
		if w, ok := want[f.Evidence]; ok && f.Severity != w {
			t.Errorf("severity(%s) = %q, want %q", f.Evidence, f.Severity, w)
		}
	}
}

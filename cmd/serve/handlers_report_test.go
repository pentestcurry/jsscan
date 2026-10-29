package main

import (
	"strings"
	"testing"

	"jsscan/internal/platform"
)

// TestSignalsReportRendersEstateRollupAndChanges pins the report's shape: the estate
// rollup up top, numbered sections for findings only, and the delta rows condensed
// into a closing Changes list instead of one numbered section each.
func TestSignalsReportRendersEstateRollupAndChanges(t *testing.T) {
	findings := []platform.FindingRow{
		{Kind: "header", Severity: "low", Score: 20, Host: "a.example.com", URL: "https://a.example.com/", Evidence: "Content-Security-Policy: (absent)", Detail: "No CSP header on the response."},
		{Kind: "header", Severity: "low", Score: 20, Host: "c.example.com", URL: "https://c.example.com/", Evidence: "Content-Security-Policy: (absent)", Detail: "No CSP header on the response."},
		{Kind: "delta", Severity: "low", Score: 20, Host: "b.example.com", URL: "https://b.example.com/app.js", Evidence: "new-value", Detail: "Secret value first seen in this scan; the previous completed scan did not record it."},
	}
	rollup := []platform.FindingRollup{
		{Kind: "header", Severity: "low", Score: 20, Evidence: "Content-Security-Policy: (absent)", Hosts: []string{"a.example.com", "c.example.com", "d.example.com"}, URLs: 12},
	}
	md := renderSignalsReport("example.com", "scan1", findings, rollup)

	for _, want := range []string{
		"## Estate-wide patterns (≥3 hosts)",
		"3 host(s), 12 URL(s)",
		"## Changes since the previous scan (1)",
		"evidence: `new-value`",
		"2 finding(s) · 1 change(s) since the previous scan",
		"GET https://a.example.com/",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "## 1. delta") || strings.Contains(md, "## 2. delta") {
		t.Errorf("delta row rendered as a numbered finding section:\n%s", md)
	}
	if !strings.Contains(md, "## 1. header") || !strings.Contains(md, "## 2. header") {
		t.Errorf("header findings lost their numbered sections:\n%s", md)
	}
}

// TestSignalsReportWithoutRollup pins that a scan with no estate patterns and no
// changes renders exactly as before: no empty sections.
func TestSignalsReportWithoutRollup(t *testing.T) {
	md := renderSignalsReport("example.com", "scan1", []platform.FindingRow{
		{Kind: "leak", Severity: "high", Score: 80, Host: "a.example.com", URL: "https://a.example.com/.git/HEAD", Evidence: "ref: refs/heads/main", Detail: "Exposed .git directory."},
	}, nil)
	if strings.Contains(md, "Estate-wide") || strings.Contains(md, "Changes since") {
		t.Errorf("empty sections rendered:\n%s", md)
	}
	if !strings.Contains(md, "1 finding(s)") {
		t.Errorf("count line missing:\n%s", md)
	}
}

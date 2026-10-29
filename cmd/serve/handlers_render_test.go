package main

import (
	"strings"
	"testing"

	"jsscan/internal/platform"
)

// The render pass fetches what the caller names, so it may only name hosts the scan
// already holds and holds in scope. A host outside that set is refused, not fetched.
func TestRenderTargetsRefusesOutOfScopeHosts(t *testing.T) {
	sc := &platform.Scan{
		Hosts: []platform.HostRow{
			{Host: "app.example.com", Status: "alive"},
			{Host: "admin.example.com", Status: "alive", OutOfScope: true},
			{Host: "dead.example.com", Status: "dead"},
			{Host: "other.example.net", Status: "alive"},
		},
	}
	got := renderTargets(sc, []string{"app.example.com", "admin.example.com", "dead.example.com", "evil.example.org"}, 10)
	if len(got) != 1 || got[0] != "app.example.com" {
		t.Errorf("targets = %v, want only the in-scope alive host", got)
	}

	// The other host the scan holds is reachable when named.
	got = renderTargets(sc, []string{"other.example.net"}, 10)
	if len(got) != 1 || got[0] != "other.example.net" {
		t.Errorf("targets = %v, want the named in-scope host", got)
	}
}

func TestRenderTargetsCapsThePass(t *testing.T) {
	sc := &platform.Scan{}
	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		sc.Hosts = append(sc.Hosts, platform.HostRow{Host: h, Status: "alive"})
	}
	if got := renderTargets(sc, nil, 2); len(got) != 2 {
		t.Errorf("targets = %v, want the cap to hold", got)
	}
}

// A host that produced no DOM because it failed is named in a warning. "No links" from
// a timeout must never read like "the page had nothing in it".
func TestRenderSummaryNamesTheFailedHosts(t *testing.T) {
	stored, warnings := renderSummary([]renderOutcome{
		{Host: "app.example.com", Links: 12},
		{Host: "slow.example.com", Error: "render timed out after 20s"},
		{Host: "down.example.com", Error: "render failed: HTTP 503"},
	})
	if stored != 12 {
		t.Errorf("stored = %d, want 12", stored)
	}
	if len(warnings) != 1 {
		t.Fatalf("warnings = %v, want one", warnings)
	}
	for _, want := range []string{"slow.example.com", "down.example.com", "2 of 3"} {
		if !strings.Contains(warnings[0], want) {
			t.Errorf("warning = %q, want it to mention %q", warnings[0], want)
		}
	}

	// A pass where everything worked says nothing.
	if _, w := renderSummary([]renderOutcome{{Host: "app.example.com", Links: 3}}); len(w) != 0 {
		t.Errorf("warnings = %v, want none", w)
	}
}

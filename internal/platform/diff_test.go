package platform

import (
	"testing"
)

func TestComputeDiff(t *testing.T) {
	old := &Scan{
		Hosts: []HostRow{
			{Host: "example.com", Status: "alive", TLSValid: boolPtr(true)},
			{Host: "old.example.com", Status: "dead"},
		},
		URLs: []URLRow{
			{Host: "example.com", URL: "https://example.com/", Kind: "page"},
			{Host: "example.com", URL: "https://example.com/old", Kind: "page"},
		},
		Secrets: []SecretRow{
			{Type: "api_key", Value: "old_secret", SourceURL: "https://example.com/script.js"},
		},
		NucleiResults: []NucleiResultRow{
			{TemplateID: "old-cve", Host: "example.com", MatchedAt: "https://example.com/old"},
		},
	}

	newS := &Scan{
		Hosts: []HostRow{
			{Host: "example.com", Status: "alive", TLSValid: boolPtr(true)},
			{Host: "new.example.com", Status: "alive", TLSValid: boolPtr(false)},
		},
		URLs: []URLRow{
			{Host: "example.com", URL: "https://example.com/", Kind: "page"},
			{Host: "example.com", URL: "https://example.com/new", Kind: "page"},
		},
		Secrets: []SecretRow{
			{Type: "api_key", Value: "new_secret", SourceURL: "https://example.com/script.js"},
		},
		NucleiResults: []NucleiResultRow{
			{TemplateID: "new-cve", Host: "example.com", MatchedAt: "https://example.com/new"},
		},
	}

	diff := ComputeDiff(old, newS)

	// Check hosts
	if len(diff.HostsAdded) != 1 || diff.HostsAdded[0].Host != "new.example.com" {
		t.Fatalf("expected 1 host added (new.example.com), got %d: %+v", len(diff.HostsAdded), diff.HostsAdded)
	}
	if len(diff.HostsRemoved) != 1 || diff.HostsRemoved[0].Host != "old.example.com" {
		t.Fatalf("expected 1 host removed (old.example.com), got %d: %+v", len(diff.HostsRemoved), diff.HostsRemoved)
	}
	if len(diff.HostsChanged) != 0 {
		t.Fatalf("expected no host changes, got %d: %+v", len(diff.HostsChanged), diff.HostsChanged)
	}

	// Check URLs
	if len(diff.URLsAdded) != 1 || diff.URLsAdded[0].URL != "https://example.com/new" {
		t.Fatalf("expected 1 URL added, got %d: %+v", len(diff.URLsAdded), diff.URLsAdded)
	}
	if len(diff.URLsRemoved) != 1 || diff.URLsRemoved[0].URL != "https://example.com/old" {
		t.Fatalf("expected 1 URL removed, got %d: %+v", len(diff.URLsRemoved), diff.URLsRemoved)
	}

	// Check secrets
	if len(diff.SecretsAdded) != 1 || diff.SecretsAdded[0].Value != "new_secret" {
		t.Fatalf("expected 1 secret added, got %d: %+v", len(diff.SecretsAdded), diff.SecretsAdded)
	}
	if len(diff.SecretsRemoved) != 1 || diff.SecretsRemoved[0].Value != "old_secret" {
		t.Fatalf("expected 1 secret removed, got %d: %+v", len(diff.SecretsRemoved), diff.SecretsRemoved)
	}

	// Check nuclei
	if len(diff.NucleiAdded) != 1 || diff.NucleiAdded[0].TemplateID != "new-cve" {
		t.Fatalf("expected 1 nuclei added, got %d: %+v", len(diff.NucleiAdded), diff.NucleiAdded)
	}
	if len(diff.NucleiRemoved) != 1 || diff.NucleiRemoved[0].TemplateID != "old-cve" {
		t.Fatalf("expected 1 nuclei removed, got %d: %+v", len(diff.NucleiRemoved), diff.NucleiRemoved)
	}

	// Test summary
	summary := diff.GetDiffSummary()
	expected := map[string]int{
		"hosts_added":     1,
		"hosts_removed":   1,
		"hosts_changed":   0,
		"urls_added":      1,
		"urls_removed":    1,
		"secrets_added":   1,
		"secrets_removed": 1,
		"nuclei_added":    1,
		"nuclei_removed":  1,
	}
	for k, v := range expected {
		if summary[k] != v {
			t.Fatalf("summary[%s] = %d, want %d", k, summary[k], v)
		}
	}
}

func TestComputeDiffHostStatusChange(t *testing.T) {
	old := &Scan{
		Hosts: []HostRow{
			{Host: "example.com", Status: "alive"},
		},
	}
	newS := &Scan{
		Hosts: []HostRow{
			{Host: "example.com", Status: "dead"},
		},
	}

	diff := ComputeDiff(old, newS)

	if len(diff.HostsChanged) != 1 || diff.HostsChanged[0].Host != "example.com" {
		t.Fatalf("expected 1 host changed, got %d: %+v", len(diff.HostsChanged), diff.HostsChanged)
	}
	if diff.HostsChanged[0].OldStatus != "alive" || diff.HostsChanged[0].NewStatus != "dead" {
		t.Fatalf("unexpected status change: %+v", diff.HostsChanged[0])
	}
}

func TestComputeDiffTLSChange(t *testing.T) {
	old := &Scan{
		Hosts: []HostRow{
			{Host: "example.com", Status: "alive", TLSValid: boolPtr(true)},
		},
	}
	newS := &Scan{
		Hosts: []HostRow{
			{Host: "example.com", Status: "alive", TLSValid: boolPtr(false)},
		},
	}

	diff := ComputeDiff(old, newS)

	if len(diff.HostsChanged) != 1 {
		t.Fatalf("expected 1 host changed due to TLS, got %d", len(diff.HostsChanged))
	}
	if diff.HostsChanged[0].OldTLS != "valid" || diff.HostsChanged[0].NewTLS != "invalid" {
		t.Fatalf("unexpected TLS change: %+v", diff.HostsChanged[0])
	}
}

func boolPtr(b bool) *bool {
	return &b
}

// The diff only ever sees body hashes, so similarity is equal-or-not: identical hashes
// are 1.0. The old character-by-character comparison of two hex strings measured the
// hash text and said nothing about the files behind it.
func TestDiffSimilarityOnEqualHashes(t *testing.T) {
	if got := calculateSimilarity("a1b2c3d4", "a1b2c3d4"); got != 1.0 {
		t.Fatalf("equal hashes similarity = %v, want 1.0", got)
	}
	if got := classifyJSChange("deadbeef", "deadbeef"); got != "unchanged" {
		t.Fatalf("equal hashes change = %q, want unchanged", got)
	}
}

func TestDiffSimilarityOnDifferentHashes(t *testing.T) {
	if got := calculateSimilarity("aaaa", "bbbb"); got != 0.0 {
		t.Fatalf("different hashes similarity = %v, want 0", got)
	}
	if got := calculateSimilarity("aaaa", ""); got != 0.0 {
		t.Fatalf("missing-hash similarity = %v, want 0", got)
	}
	if got := calculateSimilarity("", ""); got != 0.0 {
		t.Fatalf("both-empty similarity = %v, want 0 (unknown, not identical)", got)
	}
	if got := classifyJSChange("aaaa", "bbbb"); got != "changed" {
		t.Fatalf("different hashes change = %q, want changed", got)
	}
	if got := classifyJSChange("", "bbbb"); got != "unknown" {
		t.Fatalf("missing-hash change = %q, want unknown", got)
	}
}

package main

import "testing"

func TestArchivedBundlesIsAnAllowedDomainEvidenceSource(t *testing.T) {
	got, err := normalizeEvidenceSources([]string{"archived-bundles"})
	if err != nil {
		t.Fatalf("archived-bundles rejected: %v", err)
	}
	if !hasDomainEvidenceSource(got) {
		t.Errorf("archived-bundles is not counted as a domain source: %v", got)
	}
	if len(got) != 1 || got[0] != "archived-bundles" {
		t.Errorf("sources = %v", got)
	}
}

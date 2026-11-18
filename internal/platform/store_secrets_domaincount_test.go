package platform

import (
	"testing"

	"jsscan/internal/testtemp"
)

func openDomainCountTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(testtemp.Dir(t) + "/domaincount.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// The same high_entropy_string value stored by three different scans must
// report domain_count = 3 on every row — the count is cross-scan, and each
// insert recomputes it for all rows carrying the value.
func TestDomainCountTracksCrossScanRepeats(t *testing.T) {
	s := openDomainCountTestStore(t)

	const value = "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z"
	for _, id := range []string{"dc-scan-1", "dc-scan-2", "dc-scan-3"} {
		if _, err := s.CreateScan(id, Options{Domain: "example.com"}); err != nil {
			t.Fatalf("create scan %s: %v", id, err)
		}
		err := s.InsertSecrets(id, []SecretRow{{
			Type:     "high_entropy_string",
			Value:    value,
			Severity: "low",
		}})
		if err != nil {
			t.Fatalf("insert secrets for %s: %v", id, err)
		}
	}

	for _, id := range []string{"dc-scan-1", "dc-scan-2", "dc-scan-3"} {
		rows, err := s.GetScanSecrets(id)
		if err != nil {
			t.Fatalf("GetScanSecrets %s: %v", id, err)
		}
		if len(rows) != 1 {
			t.Fatalf("scan %s: want 1 secret row, got %d", id, len(rows))
		}
		if rows[0].DomainCount != 3 {
			t.Errorf("scan %s: domain_count = %d, want 3", id, rows[0].DomainCount)
		}
		if rows[0].Value != value {
			t.Errorf("scan %s: stored value changed: %q", id, rows[0].Value)
		}
	}
}

// Typed detectors never get a domain_count — the column is entropy-family
// ranking metadata only.
func TestDomainCountLeavesTypedDetectorsAtZero(t *testing.T) {
	s := openDomainCountTestStore(t)

	for _, id := range []string{"dc-typed-1", "dc-typed-2"} {
		if _, err := s.CreateScan(id, Options{Domain: "example.com"}); err != nil {
			t.Fatalf("create scan %s: %v", id, err)
		}
		err := s.InsertSecrets(id, []SecretRow{{
			Type:     "github_token",
			Value:    "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
			Severity: "critical",
		}})
		if err != nil {
			t.Fatalf("insert secrets for %s: %v", id, err)
		}
	}

	rows, err := s.GetScanSecrets("dc-typed-1")
	if err != nil {
		t.Fatalf("GetScanSecrets: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("want 1 row, got %d", len(rows))
	}
	if rows[0].DomainCount != 0 {
		t.Errorf("typed detector domain_count = %d, want 0", rows[0].DomainCount)
	}
}

// credential_in_url repeats across scans get the same cross-domain count —
// tracking params (?state=…, ?ref=…) are the same noise problem as unnamed
// entropy, so the column tracks both types.
func TestDomainCountTracksCredentialInURL(t *testing.T) {
	s := openDomainCountTestStore(t)

	const value = "https://app.example.com/cb?state=x7Kp2mQ9vR4tY8uI1oP3aS6dF0gH"
	for _, id := range []string{"ciu-scan-1", "ciu-scan-2", "ciu-scan-3"} {
		if _, err := s.CreateScan(id, Options{Domain: "example.com"}); err != nil {
			t.Fatalf("create scan %s: %v", id, err)
		}
		err := s.InsertSecrets(id, []SecretRow{{
			Type:     "credential_in_url",
			Value:    value,
			Severity: "medium",
		}})
		if err != nil {
			t.Fatalf("insert secrets for %s: %v", id, err)
		}
	}

	for _, id := range []string{"ciu-scan-1", "ciu-scan-2", "ciu-scan-3"} {
		rows, err := s.GetScanSecrets(id)
		if err != nil {
			t.Fatalf("GetScanSecrets %s: %v", id, err)
		}
		if len(rows) != 1 {
			t.Fatalf("scan %s: want 1 secret row, got %d", id, len(rows))
		}
		if rows[0].DomainCount != 3 {
			t.Errorf("scan %s: domain_count = %d, want 3", id, rows[0].DomainCount)
		}
	}
}

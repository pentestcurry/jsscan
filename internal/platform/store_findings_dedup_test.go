package platform

import (
	"testing"

	"jsscan/internal/testtemp"
)

func openFindingsDedupTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(testtemp.Dir(t) + "/findings.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestHeaderFindingsDeduplicatePerHost(t *testing.T) {
	s := openFindingsDedupTestStore(t)

	scanID := "dedup-test"
	if _, err := s.CreateScan(scanID, Options{Domain: "example.com"}); err != nil {
		t.Fatalf("create scan: %v", err)
	}

	row := FindingRow{
		Kind:     "header",
		Severity: "medium",
		Score:    40,
		Host:     "example.com",
		URL:      "", // host-level: URL is empty
		Param:    "X-Frame-Options",
		Evidence: "missing",
		Detail:   "not set",
	}

	// Insert twice — second must be silently ignored.
	if err := s.SaveFindings(scanID, []FindingRow{row}); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if err := s.SaveFindings(scanID, []FindingRow{row}); err != nil {
		t.Fatalf("second insert: %v", err)
	}

	rows, err := s.GetFindings(scanID)
	if err != nil {
		t.Fatalf("GetFindings: %v", err)
	}
	if len(rows) != 1 {
		t.Errorf("want 1 row, got %d", len(rows))
	}
}

// TestHeaderFindingsPerURLUnaffected pins the other half of the partial
// index: the same header fact observed at two different URLs is two rows —
// the URL is part of a per-URL finding's identity and must not collapse.
func TestHeaderFindingsPerURLUnaffected(t *testing.T) {
	s := openFindingsDedupTestStore(t)

	scanID := "dedup-test-urls"
	if _, err := s.CreateScan(scanID, Options{Domain: "example.com"}); err != nil {
		t.Fatalf("create scan: %v", err)
	}

	base := FindingRow{
		Kind: "header", Severity: "medium", Score: 40,
		Host: "example.com", Param: "X-Frame-Options",
		Evidence: "missing", Detail: "not set",
	}
	rowA := base
	rowA.URL = "https://example.com/a"
	rowB := base
	rowB.URL = "https://example.com/b"

	if err := s.SaveFindings(scanID, []FindingRow{rowA, rowB}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	// collapseFindings merges the display rows for collapse kinds, so count
	// the stored rows through the raw table instead.
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM scan_findings WHERE scan_id=?`, scanID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 2 {
		t.Errorf("want 2 stored rows, got %d", n)
	}
}

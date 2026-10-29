package platform

import (
	"path/filepath"
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

func TestEvidenceStoreRoundTrip(t *testing.T) {
	store, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rows := []EvidenceRow{
		{Source: "openapi", Host: "api.example.com", Kind: "spec", URL: "https://api.example.com/v2/api-docs", Title: "Example 1.0", Detail: `{"openapi":"3.1.0"}`, FetchedAt: now},
		{Source: "openapi", Host: "api.example.com", Kind: "path", URL: "https://api.example.com/v2/user", Path: "/v2/user", Method: "GET", Title: "user", Detail: `{"summary":"user"}`, FetchedAt: now},
		{Source: "wayback", Host: "api.example.com", Kind: "url", URL: "https://api.example.com/v2/order", Path: "/v2/order", StatusCode: 200, FetchedAt: now},
	}
	if err := store.SaveEvidence("s1", rows); err != nil {
		t.Fatal(err)
	}
	got, total, err := store.GetEvidence("s1", EvidenceFilter{IncludeDetail: true})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(got) != 3 {
		t.Fatalf("total=%d rows=%d, want 3/3", total, len(got))
	}
	var pathRow EvidenceRow
	for _, row := range got {
		if row.Kind == "path" {
			pathRow = row
		}
	}
	if pathRow.ID == 0 || pathRow.Detail == "" || pathRow.Method != "GET" {
		t.Fatalf("path row = %+v", pathRow)
	}
	if err := store.MarkEvidenceVerified("s1", pathRow.ID, true, 401, "HTTP 401"); err != nil {
		t.Fatal(err)
	}
	summary, err := store.GetEvidenceSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 3 || summary.Verified != 1 || summary.Pending != 2 || summary.Specs != 1 || summary.Paths != 1 || summary.Historical != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.UniqueSpecs != 1 || summary.UniquePaths != 1 || summary.UniqueOperations != 1 || summary.DuplicateOperations != 0 {
		t.Fatalf("unique summary = %+v", summary)
	}
	pending, total, err := store.GetEvidence("s1", EvidenceFilter{OnlyUnverified: true})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(pending) != 2 {
		t.Fatalf("pending total=%d rows=%d, want 2/2", total, len(pending))
	}
	lean, _, err := store.GetEvidence("s1", EvidenceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range lean {
		if row.Detail != "" {
			t.Fatalf("lean row carries detail: %+v", row)
		}
	}
	if err := store.ClearEvidence("s1"); err != nil {
		t.Fatal(err)
	}
	if _, total, err := store.GetEvidence("s1", EvidenceFilter{}); err != nil || total != 0 {
		t.Fatalf("after clear total=%d err=%v", total, err)
	}
}

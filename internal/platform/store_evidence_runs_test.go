package platform

import (
	"path/filepath"
	"testing"

	"jsscan/internal/testtemp"
)

// An empty evidence tab means two different things, and only one of them is a
// finding: "nothing has been collected yet" is a missing click, "collected and
// found nothing" is a result. The run history tells them apart.
func TestEvidenceSummaryRecordsTheCollectionRun(t *testing.T) {
	store, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}

	// Before any collection the summary must not claim one happened.
	summary, err := store.GetEvidenceSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	if summary.CollectedAt != "" || summary.CollectionRuns != 0 {
		t.Fatalf("summary = %+v, want no collection recorded", summary)
	}

	// A collection that found nothing still counts as a collection.
	if err := store.RecordEvidenceRun("s1", []string{"openapi", "wayback"}, 0, 12); err != nil {
		t.Fatal(err)
	}
	summary, err = store.GetEvidenceSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	if summary.CollectedAt == "" {
		t.Error("collected_at is empty after a collection ran")
	}
	if summary.CollectionRuns != 1 {
		t.Errorf("collection_runs = %d, want 1", summary.CollectionRuns)
	}
	if summary.LastRunRows != 0 {
		t.Errorf("last_run_rows = %d, want 0 (the run found nothing)", summary.LastRunRows)
	}

	// A second run is counted, and the newest one is the one reported.
	if err := store.RecordEvidenceRun("s1", []string{"openapi"}, 12, 9); err != nil {
		t.Fatal(err)
	}
	summary, err = store.GetEvidenceSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	if summary.CollectionRuns != 2 {
		t.Errorf("collection_runs = %d, want 2", summary.CollectionRuns)
	}
	if summary.LastRunRows != 12 {
		t.Errorf("last_run_rows = %d, want 12 (the newest run)", summary.LastRunRows)
	}
}

// The runs are per scan: one scan's collection is not another's evidence.
func TestEvidenceRunsArePerScan(t *testing.T) {
	store, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, id := range []string{"s1", "s2"} {
		if _, err := store.CreateScan(id, Options{Domain: id + ".example.com"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RecordEvidenceRun("s1", []string{"openapi"}, 5, 2); err != nil {
		t.Fatal(err)
	}
	runs, err := store.EvidenceRuns("s2")
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 0 {
		t.Errorf("runs = %+v, want none for a scan that never collected", runs)
	}
	runs, err = store.EvidenceRuns("s1")
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].RowsFound != 5 {
		t.Errorf("runs = %+v, want one run with 5 rows", runs)
	}
}

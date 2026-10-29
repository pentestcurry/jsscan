package platform

import (
	"context"
	"testing"

	"jsscan/internal/testtemp"
)

// SaveNuclei is the only writer of scan_nuclei and had no test at all, which is how an
// empty table survived a whole batch run unnoticed. It must round-trip rows, and it must
// persist the summary even for an empty result set so "the stage ran and found nothing"
// is distinguishable from "the stage never ran".
func TestSaveNucleiPersistsRowsAndSummary(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const id = "scan-nuclei"
	if _, err := st.CreateScan(id, Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}

	rows := []NucleiResultRow{{
		TemplateID: "CVE-2021-44228",
		Template:   "log4j-rce",
		Type:       "http",
		Host:       "example.com",
		MatchedAt:  "https://example.com/",
		Severity:   "critical",
	}}
	if err := st.SaveNuclei(id, NucleiSummary{
		Count:      len(rows),
		Severities: map[string]int{"critical": 1},
	}, rows); err != nil {
		t.Fatal(err)
	}

	got, err := st.loadNuclei(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].TemplateID != "CVE-2021-44228" {
		t.Fatalf("nuclei rows not persisted: %+v", got)
	}

	sc, err := st.GetScanSummary(id)
	if err != nil {
		t.Fatal(err)
	}
	if sc.Nuclei == nil || sc.Nuclei.Count != 1 {
		t.Fatalf("nuclei summary not persisted: %+v", sc.Nuclei)
	}

	// A pass that completed having found nothing rewrites the table to empty and records
	// a zero count — the marker that the stage ran.
	if err := st.SaveNuclei(id, NucleiSummary{Count: 0}, nil); err != nil {
		t.Fatal(err)
	}
	if got, err = st.loadNuclei(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("rows survived a re-save: %+v", got)
	}
	sc, err = st.GetScanSummary(id)
	if err != nil {
		t.Fatal(err)
	}
	if sc.Nuclei == nil || sc.Nuclei.Count != 0 {
		t.Errorf("zero-count summary not persisted: %+v", sc.Nuclei)
	}
}

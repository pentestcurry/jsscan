package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jsscan/internal/platform"
	"jsscan/internal/testtemp"
)

// The dossier is the per-type field report the labelling loop reads: totals,
// per-type rows/values/verified split, and — with --type — a verbatim sample.
func TestDossierReportsPerType(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := platform.OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("scan1", platform.Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	tv := true
	// scan_secrets is one row per (scan, type, value) since §3.55 — the second
	// xoxb-one insert is an occurrence on the same row, so the store holds 3
	// rows with 3 distinct values across 2 types.
	if err := st.InsertSecrets("scan1", []platform.SecretRow{
		{Type: "slack_token", Value: "xoxb-one", Severity: "critical", Context: "SLACK_TOKEN=xoxb-one"},
		{Type: "slack_token", Value: "xoxb-one", Severity: "critical", SourceURL: "https://example.com/b.js"},
		{Type: "slack_token", Value: "xoxb-two", Severity: "critical"},
		{Type: "high_entropy_string", Value: "aaaaaaaaaaaaaaaaaaaa", Severity: "low"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSecretVerdict("scan1", "slack_token", "xoxb-one", tv, ""); err != nil {
		t.Fatal(err)
	}

	lines := runDossier(st.DB(), "", 0)
	joined := strings.Join(lines, "\n")
	for _, want := range []string{
		"total rows=3 distinct values=3 types=2",
		"slack_token", "high_entropy_string",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("dossier missing %q in:\n%s", want, joined)
		}
	}
	// slack_token: 2 rows, 2 distinct values, 1 live verdict.
	if !strings.Contains(joined, "2       2      1") {
		t.Errorf("dossier slack_token counts not shaped rows/values/live:\n%s", joined)
	}

	// --type samples carry the verbatim value and its context window.
	sample := strings.Join(runDossier(st.DB(), "slack_token", 2), "\n")
	if !strings.Contains(sample, "xoxb-one") || !strings.Contains(sample, "SLACK_TOKEN=xoxb-one") {
		t.Errorf("sample dump lost the value/context:\n%s", sample)
	}
}

// record appends exactly one labelled row, refuses a duplicate value, and
// validates its inputs — the loop that used to be hand-editing the CSV.
func TestAppendBenchRow(t *testing.T) {
	path := filepath.Join(testtemp.Dir(t), "bench.csv")
	if err := os.WriteFile(path, []byte("label,category,context,secret\ntrue,catalogue_linear_key,plain,lin_api_existing\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ok, err := appendBenchRow(path, false, "field_slack_token_fp", "plain", "xoxb-not-a-token")
	if err != nil || !ok {
		t.Fatalf("append: ok=%v err=%v", ok, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "false,field_slack_token_fp,plain,xoxb-not-a-token\n"
	if !strings.HasSuffix(string(data), want) {
		t.Errorf("appended line = %q, want suffix %q", string(data), want)
	}

	// A duplicate value is refused — the corpus never needs the same value twice.
	if _, err := appendBenchRow(path, true, "other", "plain", "xoxb-not-a-token"); err == nil {
		t.Errorf("duplicate value accepted")
	}
	// Empty value/category are refused.
	if _, err := appendBenchRow(path, true, "cat", "plain", "  "); err == nil {
		t.Errorf("empty value accepted")
	}
	if _, err := appendBenchRow(path, true, "", "plain", "v"); err == nil {
		t.Errorf("empty category accepted")
	}
	// A value with a comma is quoted, so the corpus stays parseable.
	if _, err := appendBenchRow(path, true, "cat", "plain", "a,b"); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if !strings.Contains(string(data), `"a,b"`) {
		t.Errorf("comma value not quoted: %q", string(data))
	}
}

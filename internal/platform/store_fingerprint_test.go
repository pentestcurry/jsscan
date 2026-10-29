package platform

import (
	"path/filepath"
	"testing"

	"jsscan/internal/testtemp"
)

// The fingerprint is the cheap read a cache validates against: the row counts
// of a scan's data tables, so a reader can tell that a payload went stale
// without reading the payload.
func TestScanFingerprintCountsTheDataTables(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSecrets("s1", []SecretRow{
		{Type: "google_api_key", Value: "AIzaKey", Severity: "low", SourceURL: "https://a.example.com/1.js"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.insertURLsLocked("s1", []URLRow{
		{Host: "a.example.com", URL: "https://a.example.com/", Kind: "page"},
		{Host: "a.example.com", URL: "https://a.example.com/app.js", Kind: "js"},
	}); err != nil {
		t.Fatal(err)
	}

	fp, err := st.ScanFingerprint("s1")
	if err != nil {
		t.Fatal(err)
	}
	if fp.ScanID != "s1" || fp.Domain != "example.com" {
		t.Errorf("fingerprint = %+v, want the scan's id and domain", fp)
	}
	if fp.Secrets != 1 {
		t.Errorf("secrets = %d, want 1", fp.Secrets)
	}
	if fp.URLs != 2 {
		t.Errorf("urls = %d, want 2", fp.URLs)
	}

	// The counts move when the data moves — that is the whole point: a crawl
	// added to a finished scan leaves the status alone, but not the counts.
	if err := st.InsertSecrets("s1", []SecretRow{
		{Type: "password", Value: "hunter2", Severity: "high", SourceURL: "https://a.example.com/1.js"},
	}); err != nil {
		t.Fatal(err)
	}
	fp2, err := st.ScanFingerprint("s1")
	if err != nil {
		t.Fatal(err)
	}
	if fp2.Secrets != 2 {
		t.Errorf("secrets = %d after the second insert, want 2", fp2.Secrets)
	}

	// A verify pass rewrites the verdicts without changing how many secret
	// rows there are. The row count alone cannot see that; the verdict
	// checksum can.
	if err := st.SetSecretVerdict("s1", "google_api_key", "AIzaKey", true, "confirmed"); err != nil {
		t.Fatal(err)
	}
	fp3, err := st.ScanFingerprint("s1")
	if err != nil {
		t.Fatal(err)
	}
	if fp3.Secrets != fp2.Secrets {
		t.Errorf("secrets = %d, want %d — a verdict must not change the row count", fp3.Secrets, fp2.Secrets)
	}
	if fp3.VerdictWeight == fp2.VerdictWeight {
		t.Errorf("verdict_weight = %d, want it to move from %d when a verdict is written",
			fp3.VerdictWeight, fp2.VerdictWeight)
	}
}

// A scan that does not exist is a miss, not an empty fingerprint.
func TestScanFingerprintOnAMissingScan(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.ScanFingerprint("nope"); err == nil {
		t.Fatal("expected an error for a scan that does not exist")
	}
}

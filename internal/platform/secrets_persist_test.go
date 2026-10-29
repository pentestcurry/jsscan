package platform

import (
	"context"
	"testing"

	"jsscan/internal/testtemp"
)

// The crawl path built SecretRow without entropy or confidence, so those columns were
// always 0 and ”, and the dashboard had nothing to show or sort by.
func TestSecretEntropySurvivesStore(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const id = "scan-secrets"
	if _, err := st.CreateScan(id, Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	rows := []SecretRow{{
		Type:        "high_entropy_string",
		Value:       "aB3xK9mQ7pR2wT8zL4vN6sY1",
		SourceURL:   "https://example.com/app.js",
		Severity:    "low",
		Description: "High-entropy string (unverified)",
		Entropy:     4.585,
		Confidence:  "high",
	}}
	if err := st.InsertSecrets(id, rows); err != nil {
		t.Fatal(err)
	}
	got, err := st.loadSecrets(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d secret rows, want 1", len(got))
	}
	if got[0].Entropy != 4.585 || got[0].Confidence != "high" {
		t.Errorf("entropy/confidence lost in the store: %+v", got[0])
	}
}

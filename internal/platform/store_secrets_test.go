package platform

import (
	"context"
	"path/filepath"
	"testing"

	"jsscan/internal/testtemp"
)

// Values masked by the pre-unmask release are unusable and must be dropped so a crawl can
// replace them. Real values — including ones with asterisks inside them — must survive.
func TestPruneMaskedSecrets(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s8", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSecrets("s8", []SecretRow{
		{Type: "api_key", Value: "AIza*******************************dP8E", SourceURL: "https://a/app.js", Severity: "high"},
		{Type: "google_api_key", Value: "AIzaSyBCuw6jnw5EEPX-01lPcuAPXQxJzdzdP8E", SourceURL: "https://a/app.js", Severity: "high"},
		{Type: "aws_access_key_id", Value: "AKiA************AKhU", SourceURL: "https://b/app.js", Severity: "critical"},
		{Type: "password", Value: "p@ss*word*with*stars", SourceURL: "https://c/app.js", Severity: "medium"},
		// Masked, but its URL is not being re-fetched: deleting it would lose the finding.
		{Type: "api_key", Value: "ZZzz*******************************Qq11", SourceURL: "https://never-refetched/app.js", Severity: "high"},
	}); err != nil {
		t.Fatal(err)
	}

	pruned, err := st.PruneMaskedSecrets("s8", []string{"https://a/app.js", "https://b/app.js", "https://c/app.js"})
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 2 {
		t.Errorf("pruned = %d, want 2", pruned)
	}

	left, err := st.loadSecrets(context.Background(), "s8")
	if err != nil {
		t.Fatal(err)
	}
	// The two real values, plus the masked row whose URL was not re-fetched.
	if len(left) != 3 {
		t.Fatalf("kept %d secret(s), want 3: %+v", len(left), left)
	}
	kept := map[string]bool{}
	for _, s := range left {
		kept[s.Value] = true
	}
	if kept["AIza*******************************dP8E"] || kept["AKiA************AKhU"] {
		t.Errorf("masked value for a re-fetched URL survived: %+v", kept)
	}
	if !kept["ZZzz*******************************Qq11"] {
		t.Errorf("masked row for a URL that was not re-fetched was deleted")
	}
}

func TestLooksMasked(t *testing.T) {
	masked := []string{
		"AIza*******************************dP8E",
		"AKiA************AKhU",
		"********",
		"abcd****************wxyz",
	}
	for _, v := range masked {
		if !looksMasked(v) {
			t.Errorf("looksMasked(%q) = false, want true", v)
		}
	}

	real := []string{
		"",
		"short",
		"AIzaSyBCuw6jnw5EEPX-01lPcuAPXQxJzdzdP8E",
		"p@ss*word*with*stars",
		"AKIAIOSFODNN7EXAMPLE",
	}
	for _, v := range real {
		if looksMasked(v) {
			t.Errorf("looksMasked(%q) = true, want false", v)
		}
	}
}

package platform

import (
	"context"
	"path/filepath"
	"testing"

	"jsscan/internal/testtemp"
)

// A value found in six bundles is one finding seen six times. The stored
// table keeps one row per value — the values are never dropped — and the
// occurrence count records the rest, so the roll-up is what a reader needs
// instead of counting 22,000 rows by hand.
func TestSecretRollupCountsValuesNotRows(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	rows := []SecretRow{
		{Type: "google_api_key", Value: "AIzaKey", Severity: "low", SourceURL: "https://a.example.com/1.js"},
		{Type: "google_api_key", Value: "AIzaKey", Severity: "low", SourceURL: "https://a.example.com/2.js"},
		{Type: "google_api_key", Value: "AIzaKey", Severity: "low", SourceURL: "https://b.example.com/1.js"},
		{Type: "high_entropy_string", Value: "M46.04,12.89c-.53", Severity: "low", SourceURL: "https://a.example.com/1.js"},
		{Type: "high_entropy_string", Value: "TextField__text-field__input__9VzPM_", Severity: "low", SourceURL: "https://a.example.com/1.js"},
	}
	if err := st.InsertSecrets("s1", rows); err != nil {
		t.Fatal(err)
	}
	rollup, err := st.SecretRollup(context.Background(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	if rollup.Rows != 3 {
		t.Errorf("rows = %d, want 3 (one row per value: the key is one finding)", rollup.Rows)
	}
	if rollup.DistinctValues != 3 {
		t.Errorf("distinct_values = %d, want 3 (the key is one value seen three times)", rollup.DistinctValues)
	}
	if rollup.SignalValues != 1 {
		t.Errorf("signal_values = %d, want 1 (the typed provider key)", rollup.SignalValues)
	}
	if rollup.NoiseValues != 2 {
		t.Errorf("noise_values = %d, want 2 (the unnamed entropy strings)", rollup.NoiseValues)
	}
	if rollup.Places != 5 {
		t.Errorf("places = %d, want 5 (the places the values were seen: three for the key, one each for the two)", rollup.Places)
	}
	if rollup.ByType["google_api_key"] != 1 || rollup.ByType["high_entropy_string"] != 2 {
		t.Errorf("by_type = %v, want one key and two entropy values", rollup.ByType)
	}
}

// The occurrence count is what tells the reader that a finding was seen more
// than once: the row is one, the count is the places.
func TestSecretOccurrencesCountThePlaces(t *testing.T) {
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
		{Type: "google_api_key", Value: "AIzaKey", Severity: "low", SourceURL: "https://a.example.com/2.js"},
		{Type: "google_api_key", Value: "AIzaKey", Severity: "low", SourceURL: "https://b.example.com/1.js"},
		{Type: "api_key", Value: "other", Severity: "low", SourceURL: "https://a.example.com/1.js"},
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.loadSecrets(context.Background(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("stored rows = %d, want 2 (one per value)", len(rows))
	}
	byValue := map[string]SecretRow{}
	for _, r := range rows {
		byValue[r.Value] = r
	}
	if got := byValue["AIzaKey"].Occurrences; got != 3 {
		t.Errorf("occurrences = %d, want 3", got)
	}
	if got := byValue["other"].Occurrences; got != 1 {
		t.Errorf("occurrences = %d, want 1", got)
	}
	// The first occurrence keeps its context and its file.
	if got := byValue["AIzaKey"].SourceURL; got != "https://a.example.com/1.js" {
		t.Errorf("source_url = %q, want the first occurrence's file", got)
	}
}

// A value the policy demoted is not signal: it is public by design.
func TestSecretRollupExcludesDemotedValues(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSecrets("s1", []SecretRow{
		{Type: "stripe_publishable_key", Value: "pk_live_49Nz", Severity: "low", SourceURL: "https://a.example.com/1.js", Policy: "DEMOTED_PUBLIC"},
	}); err != nil {
		t.Fatal(err)
	}
	rollup, err := st.SecretRollup(context.Background(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	if rollup.SignalValues != 0 {
		t.Errorf("signal_values = %d, want 0: a public-by-design key is not signal", rollup.SignalValues)
	}
	if rollup.DistinctValues != 1 {
		t.Errorf("distinct_values = %d, want 1", rollup.DistinctValues)
	}
}

// A scan with no secrets reports zeroes, not an error.
func TestSecretRollupOnAnEmptyScan(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	rollup, err := st.SecretRollup(context.Background(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	if rollup.Rows != 0 || rollup.DistinctValues != 0 {
		t.Errorf("rollup = %+v, want zeroes", rollup)
	}
}

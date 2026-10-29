package platform

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

// The crawl's batched secret write is the ONLY path secrets take out of a
// crawl scan, so the batch statement's dialect has to match the table it
// writes. When the store moved scan_secrets to one row per (scan, type,
// value), this statement kept a four-column ON CONFLICT target that fitted no
// unique constraint — every insert failed at prepare time and the crawl's
// secrets vanished silently (the batch writer discarded flush errors, the
// runner discarded Add errors). Pinned so both facts cannot drift apart again:
// the round-trip itself, the value-keyed conflict semantics, and the triage
// columns surviving the batch path.
func TestBatchWriterPersistsSecrets(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const id = "scan-batchwriter"
	if _, err := st.CreateScan(id, Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bw := st.NewBatchWriter(id, 100, 30*time.Millisecond)
	firstValue := ""
	for i := 0; i < 150; i++ {
		val := fmt.Sprintf("value-%03d-%s", i, randString(12))
		if i == 0 {
			firstValue = val
		}
		if err := bw.AddSecret(SecretRow{
			Type:        "high_entropy_string",
			Value:       val,
			SourceURL:   fmt.Sprintf("https://example.com/app-%d.js", i),
			Severity:    "low",
			Description: "row %d",
			Entropy:     4.2,
			Confidence:  "high",
		}); err != nil {
			t.Fatalf("add secret %d: %v", i, err)
		}
	}
	if err := bw.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	got, err := st.loadSecrets(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 150 {
		t.Fatalf("got %d secret rows after the batch flush, want 150 — the batch insert failed", len(got))
	}

	// Re-sighting the same value from another file must count, not fail:
	// one row per value, occurrences accumulating.
	bw2 := st.NewBatchWriter(id, 100, time.Minute)
	if err := bw2.AddSecret(SecretRow{
		Type:      "high_entropy_string",
		Value:     firstValue,
		SourceURL: "https://example.com/app-again.js",
		Severity:  "low",
	}); err != nil {
		t.Fatalf("re-sight: %v", err)
	}
	if err := bw2.Close(); err != nil {
		t.Fatalf("close again: %v", err)
	}
	got, err = st.loadSecrets(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 150 {
		t.Fatalf("re-sight produced a new row (%d rows), want the value kept at one", len(got))
	}
	resighted := false
	for _, row := range got {
		if row.Value == firstValue {
			resighted = true
			if row.Occurrences != 2 {
				t.Errorf("occurrences = %d, want 2 after the second sighting", row.Occurrences)
			}
			break
		}
	}
	if !resighted {
		t.Fatal("re-sighted value not found among the rows")
	}

	// The batch path must also carry the triage columns, or enriched rows
	// come back with empty AST buckets.
	bw3 := st.NewBatchWriter(id, 100, time.Minute)
	const pinValue = "triage-pinned-value-abcdefgh"
	if err := bw3.AddSecret(SecretRow{
		Type:        "github_token",
		Value:       pinValue,
		SourceURL:   "https://example.com/config.js",
		ASTSinkType: "CONFIG_OBJ",
		SymbolPath:  "oauth.client_secret",
		ModuleID:    "app.4f2a",
		TokenMeta:   `{"kind":"ghp"}`,
		Policy:      "KNOWN",
	}); err != nil {
		t.Fatalf("triage add: %v", err)
	}
	if err := bw3.Close(); err != nil {
		t.Fatalf("triage close: %v", err)
	}
	got, err = st.loadSecrets(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range got {
		if row.Value != pinValue {
			continue
		}
		if row.ASTSinkType != "CONFIG_OBJ" || row.SymbolPath != "oauth.client_secret" || row.ModuleID != "app.4f2a" || row.TokenMeta != `{"kind":"ghp"}` || row.Policy != "KNOWN" {
			t.Fatalf("triage columns lost on the batch path: %+v", row)
		}
		return
	}
	t.Fatal("triage row not found")
}

func randString(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLM0123456789"
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[r.Intn(len(letters))]
	}
	return string(b)
}

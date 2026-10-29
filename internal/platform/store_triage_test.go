package platform

import (
	"context"
	"testing"

	"jsscan/internal/astsink"
	"jsscan/internal/policy"
	"jsscan/internal/testtemp"
)

func TestSecretDefaultsAndEnrichment(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	// Ingest without any triage data — defaults must fill in.
	if err := st.InsertSecrets("s1", []SecretRow{{
		Type: "api_key", Value: "totally_an_unseeded_api_key", SourceURL: "https://example.com/a.js",
		Context: `{apiKey:"totally_an_unseeded_api_key"}`, Severity: "high",
	}}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.loadSecrets(context.Background(), "s1")
	if err != nil || len(rows) != 1 {
		t.Fatalf("load: err=%v rows=%d", err, len(rows))
	}
	if rows[0].ASTSinkType != astsink.Bare || rows[0].Policy != policy.StatusUnclassified || rows[0].TokenMeta != "{}" {
		t.Fatalf("defaults: %+v", rows[0])
	}

	// Enrichment: policy demotes, sink classifies as object property.
	if err := st.EnrichSecrets("s1", []SecretEnrichment{{
		Type: "api_key", Value: "totally_an_unseeded_api_key", SourceURL: "https://example.com/a.js",
		Sink: astsink.ObjectProp, SymbolPath: "apiKey", Policy: policy.StatusDemoted,
		TokenMeta: `{"aws_account_id":"209870515381"}`,
	}}); err != nil {
		t.Fatal(err)
	}
	rows, err = st.loadSecrets(context.Background(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	got := rows[0]
	if got.Policy != policy.StatusDemoted || got.ASTSinkType != astsink.ObjectProp ||
		got.SymbolPath != "apiKey" || got.TokenMeta != `{"aws_account_id":"209870515381"}` {
		t.Fatalf("enriched: %+v", got)
	}
}

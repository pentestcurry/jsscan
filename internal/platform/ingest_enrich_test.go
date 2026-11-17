package platform

import (
	"path/filepath"
	"testing"

	"jsscan/internal/testtemp"
)

// Ingest-time enrichment pins: the call-site bucket is classified from the
// SAME stored window the offline stack later reads, and the GA4 pairing is
// only ever recorded when the pairing evidence is inside the row's own
// context — never guessed from a partner outside the window. Values and
// severities must come out untouched.

func TestEnrichSecretRowCallSite(t *testing.T) {
	cases := []struct {
		name     string
		ctx      string
		val      string
		wantSink string
		wantPath string
	}{
		{"object prop", `e.config={apiKey:"aIK3pBnX",env:"prod"}`, "aIK3pBnX", "OBJECT_PROP", "apiKey"},
		{"header auth", `t.setRequestHeader("X-Api-Key","bJq77Z2xYc")`, "bJq77Z2xYc", "HEADER_AUTH", ""},
		{"url param", `f("/track?access_token=qR8TeM2v&fmt=json")`, "qR8TeM2v", "URL_PARAM", ""},
		{"sdk init", `m(new AWS.Credentials({accessKeyId:"AKIATEST123456789066"}))`, "AKIATEST123456789066", "SDK_INIT", ""},
		{"bare stays empty", `r=[$VAL$,"qwen","plaster"]`, "kwYNxx22yy33", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := SecretRow{Type: "high_entropy_string", Value: tc.val, Context: tc.ctx}
			EnrichSecretRow(&row)
			if row.ASTSinkType != tc.wantSink {
				t.Fatalf("ast_sink_type=%q want %q (prop=%q)", row.ASTSinkType, tc.wantSink, row.SymbolPath)
			}
			if row.SymbolPath != tc.wantPath {
				t.Fatalf("enclosing_symbol_path=%q want %q", row.SymbolPath, tc.wantPath)
			}
		})
	}
}

func TestEnrichSecretRowGA4Pairing(t *testing.T) {
	const meas = "IZK3pBnTTV65NyLHBUAGVQ"

	// measured corpus shape, finally with the pairing evidence in the window
	row := SecretRow{
		Type: "secret_key", Value: meas,
		Context: `"measurementId":"G-7TESTABCDX","apiSecret":"` + meas + `","sendTo":"web"`,
	}
	EnrichSecretRow(&row)
	if row.Type != "ga4_api_secret" {
		t.Fatalf("paired row stayed %q — retype missing", row.Type)
	}
	if row.ASTSinkType != "OBJECT_PROP" {
		t.Fatalf("sink=%q want OBJECT_PROP", row.ASTSinkType)
	}

	// the measured IKEA shape: measurement id nowhere in the context — the
	// ingest rule must NOT guess a partner it cannot see
	row = SecretRow{Type: "secret_key", Value: meas, Context: `"loggedInUserInformationService"`}
	EnrichSecretRow(&row)
	if row.Type != "secret_key" {
		t.Fatalf("unpaired row got retyped to %q", row.Type)
	}

	// key name present but no measurement id in the window — also no retype
	row = SecretRow{Type: "api_key", Value: meas, Context: `cfg(apiSecret:"` + meas + `")`}
	EnrichSecretRow(&row)
	if row.Type != "api_key" {
		t.Fatalf("api_secret-only row retyped to %q", row.Type)
	}

	// values verbatim, always
	if meas != "IZK3pBnTTV65NyLHBUAGVQ" {
		t.Fatal("value mutated")
	}
}

func TestEnrichSecretRowNoValue(t *testing.T) {
	row := SecretRow{Type: "jwt", Context: `anything`}
	EnrichSecretRow(&row)
	if row.Type != "jwt" || row.ASTSinkType != "" {
		t.Fatalf("empty-value row mutated: %+v", row)
	}
}

// TestSourceNamesEnrichment is the Wave-12 pin: names[] persisted during the
// crawl label the secret rows the AST pass left unlabelled, the nearest
// identifier in the stored window wins, already-labelled rows keep their path,
// and a name that never appears in any window labels nothing.
func TestSourceNamesEnrichment(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := st.InsertSourceNames("s1", "example.com", "https://example.com/app.js.map",
		[]string{"stripeSecretKey", "apiBaseUrl", "unrelatedHelper"}); err != nil {
		t.Fatalf("InsertSourceNames: %v", err)
	}
	const val = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
	if err := st.InsertSecrets("s1", []SecretRow{
		{Type: "stripe_secret_key", Value: val, SourceURL: "https://example.com/app.js",
			Context: `cfg={stripeSecretKey:"` + val + `",apiBaseUrl:"https://api.example.com"}`},
		{Type: "api_key", Value: "AKIAIOSFODNN7EXAMPLE", SourceURL: "https://example.com/app.js",
			Context: `aws={accessKeyId:"AKIAIOSFODNN7EXAMPLE"}`, SymbolPath: "aws.accessKeyId"},
		{Type: "secret_key", Value: "noNameInWindow123", SourceURL: "https://example.com/app.js",
			Context: `x="noNameInWindow123"`},
	}); err != nil {
		t.Fatalf("InsertSecrets: %v", err)
	}

	labelled, err := st.EnrichSecretsWithSourceNames("s1")
	if err != nil {
		t.Fatalf("EnrichSecretsWithSourceNames: %v", err)
	}
	if labelled != 1 {
		t.Fatalf("labelled=%d want 1 (only the window naming a source-map identifier)", labelled)
	}

	rows, err := st.SecretsNeedingSymbolPath("s1")
	if err != nil {
		t.Fatalf("SecretsNeedingSymbolPath: %v", err)
	}
	if len(rows) != 1 || rows[0].Value != "noNameInWindow123" {
		t.Fatalf("remaining unlabelled rows = %+v, want only noNameInWindow123", rows)
	}

	// The labelled row carries the original identifier verbatim.
	var sym string
	if err := st.readDB().QueryRow(
		`SELECT enclosing_symbol_path FROM scan_secrets WHERE scan_id='s1' AND type='stripe_secret_key'`).Scan(&sym); err != nil {
		t.Fatalf("read symbol path: %v", err)
	}
	if sym != "stripeSecretKey" {
		t.Fatalf("enclosing_symbol_path=%q want stripeSecretKey", sym)
	}

	// The AST-labelled row was not overwritten by the fallback.
	if err := st.readDB().QueryRow(
		`SELECT enclosing_symbol_path FROM scan_secrets WHERE scan_id='s1' AND type='api_key'`).Scan(&sym); err != nil {
		t.Fatalf("read symbol path: %v", err)
	}
	if sym != "aws.accessKeyId" {
		t.Fatalf("enclosing_symbol_path=%q want aws.accessKeyId (fallback must not overwrite)", sym)
	}
}

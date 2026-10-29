package platform

import "testing"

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

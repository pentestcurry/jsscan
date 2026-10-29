package secrets

import "testing"

// Reported as critical by a live scan, and killed by the same test the user ran: the values are
// random base64 characters that happen to spell AKIA plus sixteen alphanumerics. The AWS pattern
// matched case-insensitively anywhere in a body, so encoded blobs became "live AWS keys". Real
// AWS access key IDs are uppercase.
func TestAWSKeyShapeInsideBase64BlobIsNotAKey(t *testing.T) {
	blob := "KwAAAAAAAACA4AUD0AADAgAAACAAAAAAAIABAAGAAaABgAGgAYgBqAF8AZwBgAGgAcQB5AHUAfQCFAI0AlQCdAKIAqgCyALoAYABoAGAAaABgAGgAwgDKAGAAaADGAM4A0wDbAOEA6QDxAPkAAQEJAQ8BFwF1AH0AHAE"
	body := []byte(`var m="` + blob + `";`)
	for _, s := range ExtractSecrets(body, "https://example.com/app.js") {
		if s.Type == "aws_access_key_id" || s.Type == "aws_secret_access_key" {
			t.Fatalf("base64 run reported as %s (%s): %+v", s.Type, s.Severity, s)
		}
	}
}

// A real key of the same shape must keep reporting.
func TestAWSKeyShapeStillReports(t *testing.T) {
	body := []byte(`var awsId="AKIAIOSFODNN7EXAMPLE";`)
	found := ExtractSecrets(body, "https://example.com/app.js")
	if !corpusHasType(found, "aws_access_key_id") {
		t.Fatalf("AWS key not reported: %+v", found)
	}
}

// A password-named field in a JS bundle usually holds UI copy: a ternary of labels matches the
// keyword-then-colon shape, and error message maps live under field names too.
func TestPasswordPatternRejectsMessageCopy(t *testing.T) {
	cases := []struct{ body, why string }{
		{`el.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");`, "ternary of UI copy"},
	}
	for _, tc := range cases {
		for _, s := range ExtractSecrets([]byte(tc.body), "https://example.com/app.js") {
			if s.Type == "password" || s.Type == "db_password" {
				t.Errorf("%s reported as %s (%s): %+v", tc.why, s.Type, s.Severity, s)
			}
		}
	}
}

// A genuine password assignment keeps reporting, so the validator does not empty the type.
func TestPasswordPatternStillReportsCredentials(t *testing.T) {
	found := ExtractSecrets([]byte(`var dbPass = "Hx8m3Rt9Yp2Ld6Nv4Hx8Bs1q"`), "https://example.com/app.js")
	if !corpusHasValue(found, "Hx8m3Rt9Yp2Ld6Nv4Hx8Bs1q") {
		t.Fatalf("password credential not reported: %+v", found)
	}
}

// One key, one finding: the bare api_key keyword and google_api_key both claim the same value,
// and the store used to hold both rows for it.
func TestProviderTypeWinsOverBareFallback(t *testing.T) {
	body := []byte(`google_api_key="AIzaSyBCuw6jnw5EEPX-01lPcuAPXQxJzdzdP8E";`)
	found := ExtractSecrets(body, "https://example.com/app.js")
	if len(found) != 1 {
		t.Fatalf("want a single finding for one key, got %d: %+v", len(found), found)
	}
	if found[0].Type != "google_api_key" {
		t.Errorf("kept %q, want the provider-specific type", found[0].Type)
	}
}

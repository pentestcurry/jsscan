package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The provider batch's identity endpoints: a live credential answers 200, a
// dead one does not, and the value never appears in the verdict.
func TestVerifyProviderIdentityEndpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer cf-good":
			w.WriteHeader(http.StatusOK)
			return
		case "Bearer dp-good":
			w.WriteHeader(http.StatusOK)
			return
		case "Bearer at-good":
			w.WriteHeader(http.StatusOK)
			return
		}
		// Mailgun authenticates with the key as a basic-auth password.
		if user, pass, ok := r.BasicAuth(); ok && user == "api" && pass == "mg-good" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	origContentful, origDoppler := contentfulOrgsURL, dopplerMeURL
	origAirtable, origMailgun := airtableWhoamiURL, mailgunDomainsURL
	contentfulOrgsURL, dopplerMeURL = srv.URL, srv.URL
	airtableWhoamiURL, mailgunDomainsURL = srv.URL, srv.URL
	defer func() {
		contentfulOrgsURL, dopplerMeURL = origContentful, origDoppler
		airtableWhoamiURL, mailgunDomainsURL = origAirtable, origMailgun
	}()

	out := Verify(context.Background(), []Candidate{
		{Type: "contentful_personal_access_token", Value: "cf-good"},
		{Type: "contentful_personal_access_token", Value: "cf-dead"},
		{Type: "doppler_token", Value: "dp-good"},
		{Type: "doppler_token", Value: "dp-dead"},
		{Type: "airtable_personal_access_token", Value: "at-good"},
		{Type: "airtable_personal_access_token", Value: "at-dead"},
		{Type: "mailgun_private_key", Value: "mg-good"},
		{Type: "mailgun_private_key", Value: "mg-dead"},
	})
	if len(out) != 8 {
		t.Fatalf("expected eight verdicts, got %+v", out)
	}
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	for value, want := range map[string]bool{
		"cf-good": true, "cf-dead": false,
		"dp-good": true, "dp-dead": false,
		"at-good": true, "at-dead": false,
		"mg-good": true, "mg-dead": false,
	} {
		v, ok := byVal[value]
		if !ok {
			t.Errorf("no verdict for %q", value)
			continue
		}
		if v.Verified != want {
			t.Errorf("%s verified = %v, want %v (%s)", value, v.Verified, want, v.Detail)
		}
		if v.Detail == "" {
			t.Errorf("%s: the verdict carries no reason", value)
		}
	}
}

// The provider batch's shapes: a key of the right shape is reported under its
// own type, and a near-miss is not that provider's key.
func TestProviderShapesAreExact(t *testing.T) {
	alnum := func(n int) string {
		const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		out := make([]byte, n)
		for i := range out {
			out[i] = chars[i%len(chars)]
		}
		return string(out)
	}
	hexs := func(n int) string {
		const chars = "0123456789abcdef"
		out := make([]byte, n)
		for i := range out {
			out[i] = chars[i%len(chars)]
		}
		return string(out)
	}

	cases := []struct {
		value string
		want  string
	}{
		{"CFPAT-" + alnum(43), "contentful_personal_access_token"},
		{"dp.ct." + alnum(40), "doppler_token"},
		{"pat" + alnum(14) + "." + hexs(64), "airtable_personal_access_token"},
		{"key-" + hexs(32), "mailgun_private_key"},
		{"account-" + "aB3xK9mQ7pR2wTzL5nCd", "gemini_api_key"},
	}
	for _, tc := range cases {
		found := ExtractSecrets([]byte(`var k = "`+tc.value+`";`), "https://example.com/app.js")
		typed := ""
		for _, s := range found {
			if s.Value == tc.value {
				typed = s.Type
			}
		}
		if typed != tc.want {
			t.Errorf("%q reported as %q, want %q", tc.value, typed, tc.want)
		}
	}

	// The near-misses: a value that is not the provider's shape is not that
	// provider's key.
	for _, near := range []string{
		"CFPAT-" + alnum(42),                // one short
		"dp.ct." + alnum(39),                // one short
		"pat" + alnum(14) + "." + hexs(63),  // one short
		"key-" + hexs(31),                   // one short
		"account-" + "12345678901234567890", // digits only: an account id
	} {
		found := ExtractSecrets([]byte(`var k = "`+near+`";`), "https://example.com/app.js")
		for _, s := range found {
			switch s.Type {
			case "contentful_personal_access_token", "doppler_token",
				"airtable_personal_access_token", "mailgun_private_key", "gemini_api_key":
				t.Errorf("near-miss %q reported as %q", near, s.Type)
			}
		}
	}
}

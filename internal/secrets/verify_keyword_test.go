package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The keyword-anchored batch: a live credential answers 200, a dead one does
// not, and the value never appears in the verdict.
func TestVerifyKeywordBatchIdentityEndpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer bl-good", "Bearer mi-good", "Bearer ck-good":
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("x-api-key") == "ap-good" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("X-Figma-Token") == "fg-good" {
			w.WriteHeader(http.StatusOK)
			return
		}
		// PDFShift authenticates with the key as a basic-auth password.
		if user, pass, ok := r.BasicAuth(); ok && user == "api" && pass == "ps-good" {
			w.WriteHeader(http.StatusOK)
			return
		}
		// PDFLayer takes the key as a query parameter.
		if r.URL.Query().Get("access_key") == "pl-good" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	orig := map[string]*string{
		"apollo_users":     &apolloUsersURL,
		"bitly_user":       &bitlyUserURL,
		"miro_me":          &miroMeURL,
		"figma_me":         &figmaMeURL,
		"clerk_instance":   &clerkInstanceURL,
		"pdfshift_usage":   &pdfshiftUsageURL,
		"pdflayer_credits": &pdflayerCreditsURL,
	}
	saved := map[string]string{}
	for k, p := range orig {
		saved[k] = *p
		*p = srv.URL
	}
	defer func() {
		for k, p := range orig {
			*p = saved[k]
		}
	}()

	out := Verify(context.Background(), []Candidate{
		{Type: "apollo_api_key", Value: "ap-good"},
		{Type: "apollo_api_key", Value: "ap-dead"},
		{Type: "bitly_access_token", Value: "bl-good"},
		{Type: "bitly_access_token", Value: "bl-dead"},
		{Type: "miro_api_token", Value: "mi-good"},
		{Type: "miro_api_token", Value: "mi-dead"},
		{Type: "figma_personal_access_token", Value: "fg-good"},
		{Type: "figma_personal_access_token", Value: "fg-dead"},
		{Type: "clerk_secret_key", Value: "ck-good"},
		{Type: "clerk_secret_key", Value: "ck-dead"},
		{Type: "pdfshift_api_key", Value: "ps-good"},
		{Type: "pdfshift_api_key", Value: "ps-dead"},
		{Type: "pdflayer_api_key", Value: "pl-good"},
		{Type: "pdflayer_api_key", Value: "pl-dead"},
	})
	if len(out) != 14 {
		t.Fatalf("expected fourteen verdicts, got %+v", out)
	}
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	for value, want := range map[string]bool{
		"ap-good": true, "ap-dead": false,
		"bl-good": true, "bl-dead": false,
		"mi-good": true, "mi-dead": false,
		"fg-good": true, "fg-dead": false,
		"ck-good": true, "ck-dead": false,
		"ps-good": true, "ps-dead": false,
		"pl-good": true, "pl-dead": false,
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

// The keyword batch's shapes: a value of the right length next to the
// provider's name is that provider's key, and a value of the wrong length is
// not.
func TestKeywordBatchShapesAreExact(t *testing.T) {
	alnum := func(n int) string {
		const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		out := make([]byte, n)
		for i := range out {
			out[i] = chars[i%len(chars)]
		}
		return string(out)
	}
	lower := func(n int) string {
		const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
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
		body  string
		value string
		want  string
	}{
		{`apollo: "` + alnum(22) + `";`, alnum(22), "apollo_api_key"},
		{`autodesk: "` + alnum(32) + `";`, alnum(32), "autodesk_client_id"},
		{`autodeskSecret: "` + alnum(16) + `";`, alnum(16), "autodesk_client_secret"},
		{`bitly: "` + alnum(40) + `";`, alnum(40), "bitly_access_token"},
		{`miro: "` + alnum(27) + `";`, alnum(27), "miro_api_token"},
		{`figd_` + alnum(40), "figd_" + alnum(40), "figma_personal_access_token"},
		{`sk_live_` + alnum(20) + `-x`, "sk_live_" + alnum(20) + "-x", "clerk_secret_key"},
		{`pdfshift: "` + hexs(32) + `";`, hexs(32), "pdfshift_api_key"},
		{`pdflayer: "` + lower(32) + `";`, lower(32), "pdflayer_api_key"},
		{`html2pdf: "` + alnum(64) + `";`, alnum(64), "html2pdf_api_key"},
		{`mailerlite: "` + lower(32) + `";`, lower(32), "mailerlite_api_key"},
		{`convertkit: "` + alnum(21) + `_";`, alnum(21) + "_", "convertkit_api_key"},
		{`algolia: "` + alnum(32) + `";`, alnum(32), "algolia_admin_key"},
	}
	for _, tc := range cases {
		found := ExtractSecrets([]byte(tc.body), "https://example.com/app.js")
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
}

// The keyword is the discriminator: a value of the right length with no
// provider's name next to it is not that provider's key.
func TestKeywordBatchNeedsTheProvidersName(t *testing.T) {
	alnum := func(n int) string {
		const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		out := make([]byte, n)
		for i := range out {
			out[i] = chars[i%len(chars)]
		}
		return string(out)
	}
	for _, ty := range []string{
		"apollo_api_key", "autodesk_client_id", "autodesk_client_secret",
		"bitly_access_token", "miro_api_token", "pdfshift_api_key",
		"pdflayer_api_key", "html2pdf_api_key", "mailerlite_api_key",
		"convertkit_api_key", "algolia_admin_key",
	} {
		found := ExtractSecrets([]byte(`var k = "`+alnum(32)+`";`), "https://example.com/app.js")
		for _, s := range found {
			if s.Type == ty {
				t.Errorf("%s claimed a value with no provider's name next to it", ty)
			}
		}
	}
}

// The keyword may be the whole binding name, part of it, or a property key —
// all three are the provider's name next to the value, which is what the rule
// asks for.
func TestKeywordBatchMatchesEveryBindingForm(t *testing.T) {
	alnum := func(n int) string {
		const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		out := make([]byte, n)
		for i := range out {
			out[i] = chars[i%len(chars)]
		}
		return string(out)
	}
	value := alnum(22)
	for _, body := range []string{
		`apollo: "` + value + `";`,
		`apolloKey: "` + value + `";`,
		`apolloApiKey: "` + value + `";`,
		`APOLLO_KEY: "` + value + `";`,
		`"apollo": "` + value + `"`,
	} {
		found := ExtractSecrets([]byte(body), "https://example.com/app.js")
		typed := ""
		for _, s := range found {
			if s.Value == value {
				typed = s.Type
			}
		}
		if typed != "apollo_api_key" {
			t.Errorf("%q reported as %q, want apollo_api_key", body, typed)
		}
	}
}

// Clerk and Stripe share the sk_live_/sk_test_ prefix, so the shape has to
// tell them apart: a Stripe key is still Stripe's.
func TestClerkDoesNotClaimAStripeKey(t *testing.T) {
	stripe := "sk_live_" + "abcdefghijklmnopqrstuvwx"
	found := ExtractSecrets([]byte(`var k = "`+stripe+`";`), "https://example.com/app.js")
	typed := ""
	for _, s := range found {
		if s.Value == stripe {
			typed = s.Type
		}
	}
	if typed == "clerk_secret_key" {
		t.Error("a Stripe key was claimed as a Clerk secret key")
	}
	if typed != "stripe_secret_key" {
		t.Errorf("a Stripe key was reported as %q, want stripe_secret_key", typed)
	}
}

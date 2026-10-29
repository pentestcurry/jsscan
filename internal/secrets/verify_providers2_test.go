package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The provider batch's second half: a live credential answers 200, a dead one
// does not, and the value never appears in the verdict.
func TestVerifyProviderIdentityEndpointsSecondHalf(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer sb-good":
			w.WriteHeader(http.StatusOK)
			return
		case "Bearer ni-good":
			w.WriteHeader(http.StatusOK)
			return
		case "Bearer ni-restricted":
			// Notion answers 403 for a live key whose integration may not read
			// this endpoint — still a working key.
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	origSupabase, origNotion := supabaseProjectsURL, notionUsersURL
	supabaseProjectsURL, notionUsersURL = srv.URL, srv.URL
	defer func() {
		supabaseProjectsURL, notionUsersURL = origSupabase, origNotion
	}()

	out := Verify(context.Background(), []Candidate{
		{Type: "supabase_project_key", Value: "sb-good"},
		{Type: "supabase_project_key", Value: "sb-dead"},
		{Type: "notion_integration_secret", Value: "ni-good"},
		{Type: "notion_integration_secret", Value: "ni-restricted"},
		{Type: "notion_integration_secret", Value: "ni-dead"},
	})
	if len(out) != 5 {
		t.Fatalf("expected five verdicts, got %+v", out)
	}
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	for value, want := range map[string]bool{
		"sb-good": true, "sb-dead": false,
		"ni-good": true, "ni-restricted": true, "ni-dead": false,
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

// The second half's shapes: a key of the right shape is reported under its
// own type, and a near-miss is not that provider's key.
func TestProviderShapesSecondHalfAreExact(t *testing.T) {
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
	// A JWT: a base64url header, a base64url payload and a signature.
	jwt := func() string {
		return "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MTIzNDU2Nzg5MH0." + alnum(40)
	}

	cases := []struct {
		body  string
		value string
		want  string
	}{
		{`var k = "sbp_` + hexs(40) + `";`, "sbp_" + hexs(40), "supabase_project_key"},
		{`var k = "secret_` + alnum(43) + `";`, "secret_" + alnum(43), "notion_integration_secret"},
		{`var k = "https://hooks.zapier.com/hooks/catch/` + alnum(12) + `/` + alnum(16) + `";`,
			"https://hooks.zapier.com/hooks/catch/" + alnum(12) + "/" + alnum(16), "zapier_catch_hook"},
		{`var mondayToken = "` + jwt() + `";`, jwt(), "monday_api_token"},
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

	// The near-misses: a value that is not the provider's shape is not that
	// provider's key.
	for _, near := range []struct {
		body  string
		value string
	}{
		{`var k = "sbp_short";`, "sbp_short"},
		{`var k = "secret_short";`, "secret_short"},
		{`var k = "https://hooks.zapier.com/hooks/catch/short";`,
			"https://hooks.zapier.com/hooks/catch/short"},
		{`var mondayToken = "notajwt";`, "notajwt"},
	} {
		found := ExtractSecrets([]byte(near.body), "https://example.com/app.js")
		for _, s := range found {
			switch s.Type {
			case "supabase_project_key", "notion_integration_secret",
				"zapier_catch_hook", "monday_api_token":
				t.Errorf("near-miss %q reported as %q", near.value, s.Type)
			}
		}
	}

	// The length rule is the discriminator, so a value one character short of
	// the provider's shape is not that provider's key either. These are
	// checked against the validators directly: at this length the entropy
	// family would claim the value, and that is a different finding.
	for _, tc := range []struct {
		name      string
		value     string
		validator func(string) bool
	}{
		{"supabase one short", "sbp_" + hexs(39), validSupabaseProjectKey},
		{"notion one short", "secret_" + alnum(42), validNotionIntegrationSecret},
		{"zapier one segment short", "https://hooks.zapier.com/hooks/catch/" + alnum(12), validZapierCatchHook},
	} {
		if tc.validator(tc.value) {
			t.Errorf("%s: %q was accepted", tc.name, tc.value)
		}
	}
}

// A Monday token is only Monday's when the source says so: the same JWT
// without the keyword is a plain JWT, and the keyword with a value that is
// not a JWT claims nothing.
func TestMondayTokenNeedsBothTheKeywordAndTheShape(t *testing.T) {
	const body = `var mondayToken = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MTIzNDU2Nzg5MH0.abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRST";`
	found := ExtractSecrets([]byte(body), "https://example.com/app.js")
	typed := ""
	for _, s := range found {
		if s.Type == "monday_api_token" {
			typed = s.Type
		}
	}
	if typed == "" {
		t.Error("a Monday-named JWT was not reported as a monday_api_token")
	}

	// Without the keyword the same value is a JWT and nothing more.
	plain := ExtractSecrets([]byte(`var k = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MTIzNDU2Nzg5MH0.abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRST";`),
		"https://example.com/app.js")
	for _, s := range plain {
		if s.Type == "monday_api_token" {
			t.Error("a JWT with no Monday keyword was reported as a monday_api_token")
		}
	}
}

// The Zapier hook ships with no verifier, and says why in code: the URL is
// the credential and firing it posts into a third party's automation.
func TestZapierHookHasNoVerifier(t *testing.T) {
	if VerifiableTypes()["zapier_catch_hook"] {
		t.Error("the Zapier catch-hook is listed as verifiable — a GET fires the hook")
	}
	reason, ok := noVerifier["zapier_catch_hook"]
	if !ok {
		t.Fatal("the Zapier catch-hook states no verifier status")
	}
	if reason == "" {
		t.Error("the Zapier catch-hook's verifier status carries no reason")
	}
}

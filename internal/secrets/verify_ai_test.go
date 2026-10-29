package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The AI batch's identity endpoints: a live key answers 200, a dead one does
// not, and the value never appears in the verdict.
func TestVerifyAIProviderIdentityEndpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer or-good":
			w.WriteHeader(http.StatusOK)
			return
		case "Bearer gq-good":
			w.WriteHeader(http.StatusOK)
			return
		case "Bearer xa-good":
			w.WriteHeader(http.StatusOK)
			return
		case "Bearer rp-good":
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	origOpenRouter, origGroq := openRouterKeyURL, groqModelsURL
	origXAI, origReplicate := xaiKeyURL, replicatePredictURL
	openRouterKeyURL, groqModelsURL = srv.URL, srv.URL
	xaiKeyURL, replicatePredictURL = srv.URL, srv.URL
	defer func() {
		openRouterKeyURL, groqModelsURL = origOpenRouter, origGroq
		xaiKeyURL, replicatePredictURL = origXAI, origReplicate
	}()

	out := Verify(context.Background(), []Candidate{
		{Type: "openrouter_api_key", Value: "or-good"},
		{Type: "openrouter_api_key", Value: "or-dead"},
		{Type: "groq_api_key", Value: "gq-good"},
		{Type: "groq_api_key", Value: "gq-dead"},
		{Type: "xai_api_key", Value: "xa-good"},
		{Type: "xai_api_key", Value: "xa-dead"},
		{Type: "replicate_api_token", Value: "rp-good"},
		{Type: "replicate_api_token", Value: "rp-dead"},
	})
	if len(out) != 8 {
		t.Fatalf("expected eight verdicts, got %+v", out)
	}
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	for value, want := range map[string]bool{
		"or-good": true, "or-dead": false,
		"gq-good": true, "gq-dead": false,
		"xa-good": true, "xa-dead": false,
		"rp-good": true, "rp-dead": false,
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

// The AI batch's shapes: a key of the right shape is reported under its own
// type, and a near-miss is not reported at all.
func TestAIProviderShapesAreExact(t *testing.T) {
	// The shapes are the provider's own lengths, so the values are built
	// rather than typed: a hand-typed value is one character short by
	// accident, and then the test measures nothing.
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
		{"sk-or-v1-" + hexs(64), "openrouter_api_key"},
		{"gsk_" + alnum(52), "groq_api_key"},
		{"xai-" + alnum(80), "xai_api_key"},
		{"r8_" + alnum(37), "replicate_api_token"},
		{"pplx-" + alnum(48), "perplexity_api_key"},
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
		"sk-or-v1-" + hexs(63), // one short
		"gsk_" + alnum(51),     // one short
		"xai-" + alnum(81),     // one long
		"r8_" + alnum(36),      // one short
	} {
		found := ExtractSecrets([]byte(`var k = "`+near+`";`), "https://example.com/app.js")
		for _, s := range found {
			switch s.Type {
			case "openrouter_api_key", "groq_api_key", "xai_api_key", "replicate_api_token":
				t.Errorf("near-miss %q reported as %q", near, s.Type)
			}
		}
	}
}

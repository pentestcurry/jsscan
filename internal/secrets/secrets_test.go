package secrets

import (
	"testing"
)

func TestExtractSecrets(t *testing.T) {
	// Stripe live key requires 24+ chars after sk_live_ - but api_key pattern matches first
	// Use a key that doesn't match api_key pattern
	body := []byte(`const secret = "sk_live_abcdefghijklmnopqrstuvwxyz";`)
	secrets := ExtractSecrets(body, "https://example.com/test.js")
	if len(secrets) == 0 {
		t.Fatal("expected at least one secret")
	}
	// Should match stripe_secret_key (or secret_key if that matches)
	t.Logf("Found secrets: %+v", secrets)
}

func TestFalsePositiveScopedToValue(t *testing.T) {
	// A UUID elsewhere on the line must not suppress a real secret on the same line.
	line := []byte(`const id="550e8400-e29b-41d4-a716-446655440000";const k="sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUAA";`)
	found := ExtractSecrets(line, "https://example.com/app.js")
	for _, s := range found {
		if s.Type == "anthropic_api_key" {
			return
		}
	}
	t.Fatalf("anthropic key suppressed by unrelated UUID on same line: %+v", found)
}

func TestNewDetectorPatterns(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"openai", `x="sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd";`, "openai_api_key"},
		{"anthropic", `x="sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUAA";`, "anthropic_api_key"},
		{"shopify", `t="shpat_0123456789abcdef0123456789abcdef";`, "shopify_access_token"},
		{"npm", `n="npm_0123456789abcdefghijklmnopqrstuvwxyz";`, "npm_token"},
		{"stripe_webhook", `s="whsec_0123456789abcdef0123456789abcdef";`, "stripe_webhook_secret"},
		{"google", `g="AIzaSyA0123456789abcdefghijklmnopqrstuvw";`, "google_api_key"},
	}
	for _, c := range cases {
		found := ExtractSecrets([]byte(c.body), "https://example.com/app.js")
		ok := false
		for _, s := range found {
			if s.Type == c.want {
				ok = true
			}
		}
		if !ok {
			t.Errorf("%s: missing %s in %+v", c.name, c.want, found)
		}
	}
}

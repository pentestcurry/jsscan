package secrets

// Broad-shape smoke coverage for the Tier-1 detectors: every pattern fires on a
// minimal shape and the guard cases stay quiet. The adversarial near-miss pins
// live in secrets_precision_test.go; the curated corpus rows are in
// testdata/bench_self.csv.

import (
	"encoding/base64"
	"strings"
	"testing"
)

func firstOfType(secs []Secret, want string) (Secret, bool) {
	for _, s := range secs {
		if s.Type == want {
			return s, true
		}
	}
	return Secret{}, false
}

func TestTier1DetectorsSmoke(t *testing.T) {
	jwtHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwtSvc := base64.RawURLEncoding.EncodeToString([]byte(`{"role":"service_role","iss":"supabase"}`))
	jwtAnon := base64.RawURLEncoding.EncodeToString([]byte(`{"role":"anon","iss":"supabase"}`))
	jwtSig := "sig" + strings.Repeat("A", 15)

	cases := []struct {
		name string
		body string
		want string
	}{
		{"gocspx", `clientSecret: "GOCSPX-` + strings.Repeat("aB3", 10) + `"`, "google_oauth_client_secret"},
		{"xapp", `token = "xapp-1-A0123456789ABC-1234567890123-` + strings.Repeat("a", 64) + `"`, "slack_app_token"},
		{"telegram", `bot = "1234567890:AA` + strings.Repeat("B", 33) + `"`, "telegram_bot_token"},
		{"discord", `hook: "https://discord.com/api/webhooks/123456789012345678/` + strings.Repeat("aB1_-", 14) + `"`, "discord_webhook_url"},
		{"mapbox", `mapToken = "sk.eyJ` + strings.Repeat("A", 60) + `.` + strings.Repeat("B", 20) + `"`, "mapbox_secret_token"},
		{"hf", `token: "hf_` + strings.Repeat("a", 34) + `"`, "huggingface_token"},
		{"razorpay", `key_secret: "AbCdEf0123456789AbCdEf01"`, "razorpay_key_secret"},
		{"sentry", `authToken: "sntrys_` + strings.Repeat("aB3", 20) + `"`, "sentry_auth_token"},
		{"brevo", `key = "xkeysib-` + strings.Repeat("ab12", 16) + `-AbCd1234EfGh5678"`, "brevo_api_key"},
		{"resend", `key = "re_` + strings.Repeat("aB3", 10) + `"`, "resend_token"},
		{"supabase", `token: "` + jwtHdr + `.` + jwtSvc + `.` + jwtSig + `"`, "supabase_service_role_jwt"},
	}
	for _, tc := range cases {
		secs := ExtractSecrets([]byte(tc.body+"\n"), "https://smoke.test/app.js")
		s, ok := firstOfType(secs, tc.want)
		if !ok {
			t.Errorf("%s: missing %s (got %v)", tc.name, tc.want, typesOf(secs))
			continue
		}
		t.Logf("%s -> %s sev=%s val=%s", tc.name, s.Type, s.Severity, clip(s.Value))
	}

	negatives := []struct {
		name string
		body string
		bad  string
	}{
		{"xapp slug", `see "xapp-integration-guide"`, "slack_app_token"},
		{"discord placeholder", `"https://discord.com/api/webhooks/123/abc"`, "discord_webhook_url"},
		{"razorpay identifier", `key_secret: "adminDashboardRefreshXY"`, "razorpay_key_secret"},
		{"hf short", `token: "hf_shortvalue"`, "huggingface_token"},
		{"mapbox tiny", `x = "sk.eyJsometinyshort.sig"`, "mapbox_secret_token"},
		{"gocspx lowercase", `clientSecret: "gocspx-` + strings.Repeat("a", 28) + `"`, "google_oauth_client_secret"},
		{"supabase anon", `token: "` + jwtHdr + `.` + jwtAnon + `.` + jwtSig + `"`, "supabase_service_role_jwt"},
	}
	for _, tc := range negatives {
		secs := ExtractSecrets([]byte(tc.body+"\n"), "https://smoke.test/app.js")
		if _, ok := firstOfType(secs, tc.bad); ok {
			t.Errorf("%s: unexpected %s in %v", tc.name, tc.bad, typesOf(secs))
		}
	}
}

func typesOf(secs []Secret) []string {
	out := make([]string, 0, len(secs))
	for _, s := range secs {
		out = append(out, s.Type)
	}
	return out
}

func clip(s string) string {
	if len(s) > 24 {
		return s[:24] + "…"
	}
	return s
}

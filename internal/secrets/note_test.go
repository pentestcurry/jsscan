package secrets

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Test JWTs: payload claims decide, signature is irrelevant to the gate.
func testJWT(payload string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	p := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return h + "." + p + ".c2lnbmF0dXJl"
}

var (
	anonSupabaseJWT = testJWT(`{"role":"anon","iss":"https://abcdefghijkl.supabase.co/auth/v1"}`)
	serviceRoleJWT  = testJWT(`{"role":"service_role","iss":"https://abcdefghijkl.supabase.co/auth/v1"}`)
	otherAnonJWT    = testJWT(`{"role":"anon","iss":"https://login.example.com"}`)
)

func TestNoteForPublishablePrefixes(t *testing.T) {
	cases := []struct {
		name   string
		typ    string
		value  string
		want   bool
		substr string
	}{
		{"stripe test publishable", "stripe_publishable_key", "pk_test_51H8abc", true, "publishable/test"},
		{"stripe live publishable", "stripe_publishable_key", "pk_live_51H8abc", true, "publishable"},
		{"google api key", "google_api_key", "AIzaSyD-abcdef", true, "Google API key"},
		// A secret key is the real credential and must not be talked down.
		{"stripe secret key", "stripe_secret_key", "sk_live_51H8abc", false, ""},
		{"github token", "github_token", "ghp_abcdef", false, ""},
		{"aws pair", "aws_access_key_id", "AKIAIOSFODNN7EXAMPLE", false, ""},
	}
	for _, tc := range cases {
		got := NoteFor(tc.typ, tc.value)
		if (got != "") != tc.want {
			t.Errorf("%s: NoteFor(%q, %q) = %q, want a note: %v", tc.name, tc.typ, tc.value, got, tc.want)
			continue
		}
		if tc.substr != "" && !strings.Contains(got, tc.substr) {
			t.Errorf("%s: note %q does not mention %q", tc.name, got, tc.substr)
		}
	}
}

// TestIsPublicByDesign pins the gate the sink applies. Only keys that cannot
// authenticate are suppressed; a Google/Firebase key can authenticate when its
// API restrictions are open, so it keeps the advisory note instead.
func TestIsPublicByDesign(t *testing.T) {
	cases := []struct {
		typ, value string
		want       bool
	}{
		{"stripe_publishable_key", "pk_live_abc123", true},
		{"stripe_publishable_key_test", "pk_test_abc123", true},
		{"high_entropy_string", "pk.eyJ1IjoibWFwYm94In0.signature1234567890", true},
		{"ga4_api_secret", "anything", true},
		{"google_api_key", "AIzaSyD-abcdefghijklmnopqrstuvwxyz12345", false},
		{"firebase_api_key", "AIzaSyD-abcdefghijklmnopqrstuvwxyz12345", false},
		{"high_entropy_string", "sk_live_51H8notPublishable", false},
		{"sendgrid_api_key", "SG.oV3nRqKzXbLmPw9yJs8k.4dT9fG2hZ7cVbXmNqWs8", false},
		// Public-by-design additions: PostHog project keys, Clerk publishable
		// keys, Sentry DSNs and Supabase anon JWTs are all issued to browsers.
		{"high_entropy_string", "phc_7f8a9b2c4d6e8f0a1b3c5d7e9f0a2b4c", true},
		{"posthog_project_key", "phc_7f8a9b2c4d6e8f0a1b3c5d7e9f0a2b4c", true},
		{"clerk_publishable_key", "pk_live_Y2xlcmsuZXhhbXBsZS5jb20k", true},
		{"sentry_dsn", "https://0123456789abcdef0123456789abcdef@o123.ingest.sentry.io/456", true},
		{"jwt", anonSupabaseJWT, true},
		// The service_role JWT is the same shape with the RLS-bypassing claim —
		// it must never be suppressed.
		{"jwt", serviceRoleJWT, false},
		{"jwt", otherAnonJWT, false},
	}
	for _, tc := range cases {
		if _, got := IsPublicByDesign(tc.typ, tc.value); got != tc.want {
			t.Errorf("IsPublicByDesign(%q, %q) = %v, want %v", tc.typ, tc.value, got, tc.want)
		}
	}
}

// TestLooksLikeIdentifier pins the id-not-secret allowlist: names built from the
// credential keyword vocabulary (or camelCase/kebab forms) must not be reported
// as unnamed high-entropy strings, while a real key alphabet must survive.
func TestLooksLikeIdentifier(t *testing.T) {
	names := []string{"access_token", "client_secret", "api_key", "refresh_token",
		"cryptoOptsSignJwt", "theme_primary_dark", "password_reset_token"}
	for _, v := range names {
		if !looksLikeIdentifier(v) {
			t.Errorf("%q should be treated as an identifier", v)
		}
	}
	keys := []string{"aB3xK9aB3xK9aB3xK9", "sk_live_abc123456789", "abc_def123",
		"8f14e45fceea167a5a36dedd4bea2543"}
	for _, v := range keys {
		if looksLikeIdentifier(v) {
			t.Errorf("%q must not be treated as an identifier", v)
		}
	}
}

// TestContextDetectorFindsLongCredential pins the lifted 40-character window: a
// 45-character value after a client_secret keyword is found, while a long
// single-case word (no credential alphabet) is not.
func TestContextDetectorFindsLongCredential(t *testing.T) {
	// signing_key has no dedicated provider pattern, so the context detector is
	// the one that has to claim it (client_secret has its own rule). It is also
	// a JWT-signing marker, so the finding is retyped to jwt_signing_secret.
	long := `var signing_key = "Abc123Def456Ghi789Jkl012Mno345Pqr678Stu901Vwx234";`
	if !corpusHasType(ExtractSecrets([]byte(long), "https://example.com/app.js"), "jwt_signing_secret") {
		t.Error("a 45-character credential after signing_key was not reported")
	}
	prose := `var signing_key = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrst";`
	for _, s := range ExtractSecrets([]byte(prose), "https://example.com/app.js") {
		if s.Type == "credential_context_string" {
			t.Errorf("a long single-case word was reported as a credential: %q", s.Value)
		}
	}
}

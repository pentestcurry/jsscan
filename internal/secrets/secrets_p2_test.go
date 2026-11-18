package secrets

import (
	"strings"
	"testing"
)

// The P2 detector batch: firebase_service_account (multi-field window),
// database_connection_string (credential-bearing URLs only) and the
// jwt_signing_secret retype.

const p2JWTSecret = "aB3xK9mQ7pR2wT8zL4vN6cF1hD5gE0jI"

func p2ServiceAccountBlob(keyID, email string) string {
	return `{"type":"service_account","project_id":"demo-project","private_key_id":"` + keyID +
		`","client_email":"` + email + `","private_key":"-----BEGIN RSA PRIVATE KEY-----"}`
}

func TestFirebaseServiceAccountDetected(t *testing.T) {
	blob := p2ServiceAccountBlob("0123456789abcdef0123456789abcdef01234567",
		"deploy@prod-1.iam.gserviceaccount.com")
	secs := ExtractSecrets([]byte(`cfg = `+blob+`;`), "https://example.com/app.js")
	found, ok := firstOfType(secs, "firebase_service_account")
	if !ok {
		t.Fatalf("service-account blob not detected (got %v)", typesOf(secs))
	}
	if found.Severity != "critical" {
		t.Errorf("severity = %q, want critical", found.Severity)
	}
	if !strings.Contains(found.Description, "revoke at console.firebase.google.com/project/demo-project/settings/serviceaccounts") {
		t.Errorf("note missing revoke URL: %q", found.Description)
	}
	if found.Value != "deploy@prod-1.iam.gserviceaccount.com" {
		t.Errorf("value = %q, want the client_email", found.Value)
	}
}

func TestFirebaseServiceAccountMissingFields(t *testing.T) {
	cases := map[string]string{
		"no private_key_id": `{"type":"service_account","project_id":"demo-project","client_email":"deploy@prod-1.iam.gserviceaccount.com","private_key":"-----BEGIN RSA PRIVATE KEY-----"}`,
		"no client_email":   `{"type":"service_account","project_id":"demo-project","private_key_id":"0123456789abcdef0123456789abcdef01234567","private_key":"-----BEGIN RSA PRIVATE KEY-----"}`,
	}
	for name, blob := range cases {
		secs := ExtractSecrets([]byte(`cfg = `+blob+`;`), "https://example.com/app.js")
		if corpusHasType(secs, "firebase_service_account") {
			t.Errorf("%s: detected as firebase_service_account", name)
		}
	}
}

func TestFirebaseServiceAccountWindow(t *testing.T) {
	// Fields more than 2048 characters apart must not co-occur in one window.
	pad := strings.Repeat("x", 2100)
	blob := `{"type":"service_account",` + pad +
		`"private_key_id":"0123456789abcdef0123456789abcdef01234567",` + pad +
		`"client_email":"deploy@prod-1.iam.gserviceaccount.com","private_key":"-----BEGIN RSA PRIVATE KEY-----"}`
	secs := ExtractSecrets([]byte(`cfg = `+blob+`;`), "https://example.com/app.js")
	if corpusHasType(secs, "firebase_service_account") {
		t.Error("fields spread beyond the 2048-char window were detected")
	}
}

func TestDatabaseConnectionString(t *testing.T) {
	positive := []string{
		`conn = "postgres://user:pass@host.example.com/db";`,
		`conn = "mongodb+srv://user:pass@cluster.mongodb.net/db";`,
		`conn = "redis://:password@cache.example.com:6379";`,
		`conn = "mysql://admin:s3cret@db.example.com/app";`,
	}
	for _, body := range positive {
		secs := ExtractSecrets([]byte(body), "https://example.com/app.js")
		found, ok := firstOfType(secs, "database_connection_string")
		if !ok {
			t.Errorf("%s: not detected (got %v)", body, typesOf(secs))
			continue
		}
		if found.Severity != "high" {
			t.Errorf("%s: severity = %q, want high", body, found.Severity)
		}
	}
}

func TestDatabaseConnectionStringRejects(t *testing.T) {
	// No credentials in the authority — not a database_connection_string. A
	// postgres:// URL without credentials may still be a database_url finding;
	// that detector has its own contract.
	for _, body := range []string{
		`conn = "redis://localhost:6379";`,
		`conn = "amqp://localhost:5672";`,
	} {
		secs := ExtractSecrets([]byte(body), "https://example.com/app.js")
		if corpusHasType(secs, "database_connection_string") {
			t.Errorf("%s: detected as database_connection_string", body)
		}
	}
	secs := ExtractSecrets([]byte(`conn = "postgres://localhost/myapp";`), "https://example.com/app.js")
	if corpusHasType(secs, "database_connection_string") {
		t.Error("postgres://localhost/myapp detected as database_connection_string")
	}
}

func TestDatabaseConnectionStringTypedPrecedence(t *testing.T) {
	// The password segment is itself a typed credential: the specific detector
	// owns it and the URL is not reported as database_connection_string.
	body := `conn = "postgres://user:ghp_abcdefghijklmnopqrstuvwxyz0123456789@db.example.com/app";`
	secs := ExtractSecrets([]byte(body), "https://example.com/app.js")
	if corpusHasType(secs, "database_connection_string") {
		t.Error("URL with a typed password was reported as database_connection_string")
	}
	if !corpusHasType(secs, "github_token") {
		t.Errorf("typed password not detected (got %v)", typesOf(secs))
	}
}

func TestJWTSigningSecretRetype(t *testing.T) {
	cases := []string{
		`const jwtSecret = "` + p2JWTSecret + `";`,
		`jwt.sign(payload, "` + p2JWTSecret + `")`,
		`const HS256 = "` + p2JWTSecret + `";`,
	}
	for _, body := range cases {
		secs := ExtractSecrets([]byte(body), "https://example.com/app.js")
		found, ok := firstOfType(secs, "jwt_signing_secret")
		if !ok {
			t.Errorf("%s: not retyped (got %v)", body, typesOf(secs))
			continue
		}
		if found.Severity != "critical" {
			t.Errorf("%s: severity = %q, want critical", body, found.Severity)
		}
		if !strings.Contains(found.Description, "minting arbitrary valid tokens") {
			t.Errorf("%s: note = %q", body, found.Description)
		}
	}
}

func TestJWTSigningSecretStaysGeneric(t *testing.T) {
	secs := ExtractSecrets([]byte(`const foo = "`+p2JWTSecret+`";`), "https://example.com/app.js")
	if corpusHasType(secs, "jwt_signing_secret") {
		t.Error("unrelated context was retyped as jwt_signing_secret")
	}
	found, ok := firstOfType(secs, "high_entropy_string")
	if !ok {
		t.Fatalf("value not reported as high_entropy_string (got %v)", typesOf(secs))
	}
	if found.Value != p2JWTSecret {
		t.Errorf("value = %q, want verbatim", found.Value)
	}
}

func TestJWTSigningSecretSupabaseNoRegression(t *testing.T) {
	// A Supabase service_role JWT is the jwt type's own claim — the signing-key
	// retype must not touch it.
	hdr := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
	payload := "eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoiaHR0cHM6Ly9hYmNkZWZnaGlqLnN1cGFiYXNlLmNvL2F1dGgvdjEifQ"
	svc := hdr + "." + payload + ".Qw3rTy9Pz2Lm5Nv8Bx4Kd"
	secs := ExtractSecrets([]byte(`token: "`+svc+`"`), "https://example.com/app.js")
	if !corpusHasType(secs, "supabase_service_role_jwt") {
		t.Fatalf("service_role JWT not retagged (got %v)", typesOf(secs))
	}
	if corpusHasType(secs, "jwt_signing_secret") {
		t.Error("service_role JWT was retyped as jwt_signing_secret")
	}
}

func TestDangerouslyAllowBrowserEscalation(t *testing.T) {
	key := `sk-proj-Ab3xK9mQ7pR2wT8zL4vN6cF1hD5gE0jI9kLmNoPqrS`
	body := `const openai = new OpenAI({ apiKey: "` + key + `", dangerouslyAllowBrowser: true });`
	secs := ExtractSecrets([]byte(body), "https://example.com/app.js")
	found, ok := firstOfType(secs, "openai_api_key")
	if !ok {
		t.Fatalf("openai key not detected (got %v)", typesOf(secs))
	}
	if !strings.Contains(found.Description, "dangerouslyAllowBrowser") {
		t.Errorf("note missing browser-context marker: %q", found.Description)
	}
	if found.Severity != "critical" {
		t.Errorf("severity = %q, want critical (escalated from high)", found.Severity)
	}

	plain := ExtractSecrets([]byte(`const k = "`+key+`";`), "https://example.com/app.js")
	for _, s := range plain {
		if strings.Contains(s.Description, "dangerouslyAllowBrowser") {
			t.Error("browser-context note fired without the marker")
		}
	}

	// The generic entropy family is exempt — only typed detectors escalate.
	he := `aB3xK9mQ7pR2wT8zL4vN6cF1hD5gE0jI9kLmNoPqrSxyz`
	secs2 := ExtractSecrets([]byte(`cfg = { dangerouslyAllowBrowser: true, blob: "`+he+`" };`), "https://example.com/app.js")
	for _, s := range secs2 {
		if s.Type == "high_entropy_string" && strings.Contains(s.Description, "dangerouslyAllowBrowser") {
			t.Error("high_entropy_string escalated by the browser rule")
		}
	}
}

func TestCredentialContextSubClassifiers(t *testing.T) {
	// A — placeholder value demotes to info.
	secs := ExtractSecrets([]byte(`const cfg = { password: "change-me-12345" };`), "https://example.com/app.js")
	for _, s := range secs {
		if s.Type == "credential_context_string" {
			if s.Severity != "info" || !strings.Contains(s.Description, "placeholder") {
				t.Errorf("placeholder not demoted: sev=%q desc=%q", s.Severity, s.Description)
			}
		}
	}

	// B — webpack/build-tool context demotes to info.
	secs = ExtractSecrets([]byte(`__webpack_require__.r(exports); token: "aB3xK9mQ7pR2wT8zL4vN6cF1hD5";`), "https://example.com/app.js")
	found := false
	for _, s := range secs {
		if s.Type == "credential_context_string" {
			found = true
			if s.Severity != "info" || !strings.Contains(s.Description, "webpack") {
				t.Errorf("webpack context not demoted: sev=%q desc=%q", s.Severity, s.Description)
			}
		}
	}
	if !found {
		t.Log("credential_context_string did not fire on webpack fixture (claimed by another detector?)")
	}

	// C — structured value (IP) demotes to info.
	secs = ExtractSecrets([]byte(`host config token: "192.168.10.20";`), "https://example.com/app.js")
	for _, s := range secs {
		if s.Type == "credential_context_string" {
			if s.Severity != "info" || !strings.Contains(s.Description, "structured") {
				t.Errorf("structured value not demoted: sev=%q desc=%q", s.Severity, s.Description)
			}
		}
	}

	// Genuine high-entropy assignment stays medium, unmarked.
	secs = ExtractSecrets([]byte(`token: "aB3xK9mQ7pR2wT8zL4vN6cF1hD5gE0jI";`), "https://example.com/app.js")
	for _, s := range secs {
		if s.Type == "credential_context_string" {
			if s.Severity != "medium" {
				t.Errorf("genuine credential_context_string severity = %q, want medium", s.Severity)
			}
			if strings.Contains(s.Description, "placeholder") || strings.Contains(s.Description, "webpack") || strings.Contains(s.Description, "structured") {
				t.Errorf("genuine value got a demotion note: %q", s.Description)
			}
		}
	}
}

func TestAccessTokenDomainTagging(t *testing.T) {
	// Known provider nearby → retype to <provider>_bearer_token.
	body := `fetch("https://api.stripe.com/v1/charges", { headers: { Authorization: "Bearer tok_live_9f8e7d6c5b4a3210fedc" } });`
	secs := ExtractSecrets([]byte(body), "https://app.example.com/bundle.js")
	found := false
	for _, s := range secs {
		if s.Value == "tok_live_9f8e7d6c5b4a3210fedc" {
			found = true
			if s.Type != "stripe_bearer_token" {
				t.Errorf("type = %q, want stripe_bearer_token", s.Type)
			}
			if !strings.Contains(s.Description, "sent to api.stripe.com") {
				t.Errorf("note missing provider host: %q", s.Description)
			}
		}
	}
	if !found {
		t.Fatalf("bearer token not detected (got %v)", typesOf(secs))
	}

	// No URL context → unchanged.
	secs = ExtractSecrets([]byte(`const h = { Authorization: "Bearer abcdef1234567890abcdef" };`), "https://example.com/app.js")
	for _, s := range secs {
		if s.Value == "abcdef1234567890abcdef" && (strings.Contains(s.Description, "used with") || strings.Contains(s.Description, "sent to")) {
			t.Errorf("note added without URL context: %q", s.Description)
		}
	}

	// Unknown host nearby → note only, no retype.
	body = `call("https://internal.example.org/hook", { Authorization: "Bearer qwer1234tyui0987asdf" });`
	secs = ExtractSecrets([]byte(body), "https://app.example.com/bundle.js")
	for _, s := range secs {
		if s.Value == "qwer1234tyui0987asdf" {
			if s.Type != "bearer_token" {
				t.Errorf("unknown host retyped to %q", s.Type)
			}
			if !strings.Contains(s.Description, "used with internal.example.org") {
				t.Errorf("note missing unknown host: %q", s.Description)
			}
		}
	}
}

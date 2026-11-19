package secrets

import (
	"encoding/base64"
	"strings"
	"testing"
)

// The 2026-10 batch produced 15/15 false positives for openai_api_key: CSRF tokens and
// minified substrings share the loose "sk-" + alphanumerics shape. A real key carries
// either the long project-key prefix or the classic T3BlbkFJ marker.
func TestOpenAIKeyShapeIsStrict(t *testing.T) {
	for _, body := range []string{
		`var csrf = "sk-QWERTYUIOPASDFGHJKLZXCVBNMQWERTY";`,
		`a="sk-abc123def456ghi789jkl012mno345";`,
		`const t = "sk-9f8e7d6c5b4a39281706f5e4d3c2b1a09";`,
	} {
		for _, s := range ExtractSecrets([]byte(body), "https://example.com/app.js") {
			if s.Type == "openai_api_key" {
				t.Errorf("loose sk- shape reported as a key: %q", s.Value)
			}
		}
	}

	classic := `var k = "sk-abcdefghij0123456789T3BlbkFJZYXWVUTSRQPONMLKJIHG";`
	if !corpusHasType(ExtractSecrets([]byte(classic), "https://example.com/app.js"), "openai_api_key") {
		t.Error("a classic sk- key with the T3BlbkFJ marker was not reported")
	}
	project := `var k = "sk-proj-` + strings.Repeat("aB3xK9", 8) + `";`
	if !corpusHasType(ExtractSecrets([]byte(project), "https://example.com/app.js"), "openai_api_key") {
		t.Error("a sk-proj- key was not reported")
	}

	// A 48-character alphanumeric blob that happens to contain the marker, with no
	// "sk-" prefix, is not an OpenAI key. It was reported as a critical finding on
	// the sprinto scan (OpenAI answered 401 invalid_api_key for it).
	markerOnly := `var k = "abcdefghij0123456789T3BlbkFJZYXWVUTSRQPONMLKJIHG";`
	for _, s := range ExtractSecrets([]byte(markerOnly), "https://example.com/app.js") {
		if s.Type == "openai_api_key" {
			t.Errorf("marker without the sk- prefix reported as an OpenAI key: %q", s.Value)
		}
	}
}

// TestSendGridKeyShapeIsBounded pins the bare rule to SendGrid's real SG.<22>.<43>
// shape. An unbounded rule claimed a 257-character Cloudflare challenge token as a
// critical SendGrid key (measured 2026-10-23, the provider answered 401).
func TestSendGridKeyShapeIsBounded(t *testing.T) {
	real := `var k = "SG.oV3nRqKzXbLmPw9yJs8k.4dT9fG2hZ7cVbXmNqWs8";`
	if !corpusHasType(ExtractSecrets([]byte(real), "https://example.com/app.js"), "sendgrid_api_key") {
		t.Error("a real SG. key was not reported")
	}
	long := `var k = "SG.` + strings.Repeat("a", 22) + `.` + strings.Repeat("b", 60) + `";`
	for _, s := range ExtractSecrets([]byte(long), "https://example.com/app.js") {
		if s.Type == "sendgrid_api_key" {
			t.Errorf("an over-long SG. token was reported as a SendGrid key: %q", s.Value)
		}
	}
}

// github_token ran with (?i), so "gHR_I…" inside a support-forum string registered as a
// critical token. Real tokens are lowercase-prefixed.
func TestGitHubTokenIsCaseSensitive(t *testing.T) {
	loose := `Did you see gHR_Iabcdefghij0123456789ABCDEFGHIJklmno in the log?`
	if corpusHasType(ExtractSecrets([]byte(loose), "https://example.com/thread"), "github_token") {
		t.Error("a mixed-case gh prefix was reported as a GitHub token")
	}
	real := `token = "ghp_` + strings.Repeat("A1b2C3d4E5", 4) + `"`
	if !corpusHasType(ExtractSecrets([]byte(real), "https://example.com/app.js"), "github_token") {
		t.Error("a real ghp_ token was not reported")
	}
}

// private_key_pem matched the BEGIN line alone, so every library constant that ships the
// OpenPGP armor string — and the literal XXXXX placeholder — was a critical finding. The
// header now has to be followed by actual key material.
func TestPEMRequiresKeyBody(t *testing.T) {
	headers := []string{
		"-----BEGIN RSA PRIVATE KEY-----",
		"-----BEGIN EC PRIVATE KEY-----",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"-----BEGIN ENCRYPTED PRIVATE KEY-----",
		"-----BEGIN PGP PRIVATE KEY BLOCK-----",
	}
	for _, h := range headers {
		// A library constant: the armor string on its own, as crypto wrappers ship it.
		body := `const armor = "` + h + `";`
		for _, s := range ExtractSecrets([]byte(body), "https://example.com/lib.js") {
			if s.Type == "private_key_pem" || s.Type == "ssh_private_key_pem" {
				t.Errorf("header-only constant reported as %s: %q", s.Type, h)
			}
		}
		// A placeholder body is not key material either.
		placeholder := h + "\nXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
		for _, s := range ExtractSecrets([]byte(placeholder), "https://example.com/lib.js") {
			if s.Type == "private_key_pem" || s.Type == "ssh_private_key_pem" {
				t.Errorf("placeholder body reported as %s: %q", s.Type, h)
			}
		}
	}

	real := "-----BEGIN RSA PRIVATE KEY-----\n" +
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDk9x2LmQ\n" +
		"pR3Kx7TqWv2LbF9mZ4cNi6YhJsEoU1DgXcv8zQW0mXa5\n" +
		"-----END RSA PRIVATE KEY-----"
	if !corpusHasType(ExtractSecrets([]byte(real), "https://example.com/key.pem"), "private_key_pem") {
		t.Error("a real PEM block was not reported")
	}
	// PGP armor puts a blank line between the header and the base64.
	pgp := "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n" +
		"lQOYBGabcdefghij0123456789ABCDEFGHIJklmnopqrst\n" +
		"-----END PGP PRIVATE KEY BLOCK-----"
	if !corpusHasType(ExtractSecrets([]byte(pgp), "https://example.com/key.asc"), "private_key_pem") {
		t.Error("a real PGP private key block was not reported")
	}
}

// An access key ID inside an AWS presigned URL is an identifier the URL publishes on
// purpose — the signature is the secret. Reporting it turned one public demo key into
// 650 critical rows.
func TestAWSPresignedCredentialIsNotALeakedKey(t *testing.T) {
	presigned := `var u = "https://bucket.s3.amazonaws.com/obj?X-Amz-Algorithm=AWS4-HMAC-SHA256` +
		`&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request` +
		`&X-Amz-Signature=abcdef0123456789";`
	for _, s := range ExtractSecrets([]byte(presigned), "https://example.com/app.js") {
		if s.Type == "aws_access_key_id" {
			t.Errorf("presigned credential reported as a leaked access key: %q", s.Value)
		}
	}

	// The same ID outside a presigned URL still reports.
	plain := `var awsId="AKIAIOSFODNN7EXAMPLE";`
	if !corpusHasType(ExtractSecrets([]byte(plain), "https://example.com/app.js"), "aws_access_key_id") {
		t.Error("a real access key ID was not reported")
	}
}

// The generic detectors fire on shape alone, so each needs a context validator: an
// algorithm name, an identifier-shaped bearer literal and an editorial link all borrow
// the credential vocabulary without being credentials.
func TestGenericDetectorsRejectContextNoise(t *testing.T) {
	cases := []struct {
		body string
		why  string
		typ  string
	}{
		{`jwt.sign(payload, "RSASSA-PKCS1-V1_5");`, "algorithm identifier in a signing call", "sensitive_call_arg"},
		{`headers = { Authorization: "Bearer api_ordermanagement_internal_auth" }`, "identifier-shaped bearer literal", "bearer_token"},
		{`fetch("https://blog.example.com/post?token=how-to-deploy")`, "editorial link with a credential word", "credential_in_url"},
	}
	for _, tc := range cases {
		for _, s := range ExtractSecrets([]byte(tc.body), "https://example.com/app.js") {
			if s.Type == tc.typ {
				t.Errorf("%s reported as %s: %q", tc.why, s.Type, s.Value)
			}
		}
	}

	// Genuine material of each shape still reports.
	positives := []struct {
		body string
		typ  string
	}{
		{`jwt.sign(payload, "zK83mQz9LrTbVnXp4WhSdJv");`, "jwt_signing_secret"},
		{`headers = { Authorization: "Bearer Bx83kQht94Lm2ZbWxMvN1Ck5" }`, "bearer_token"},
		{`fetch("https://api.example.com/auth?apikey=aB3xK9mQ7pR2wT8zL4vN")`, "credential_in_url"},
	}
	for _, tc := range positives {
		if !corpusHasType(ExtractSecrets([]byte(tc.body), "https://example.com/app.js"), tc.typ) {
			t.Errorf("genuine %s material was not reported: %s", tc.typ, tc.body)
		}
	}
}

// The Tier-1 batch (2026-10-18) added provider prefixes whose shapes came out of the
// live scans. Each fires on the exact shape the provider issues; the near-miss pins
// below fix what the validators must keep rejecting.
func TestTier1ProviderShapesFire(t *testing.T) {
	cases := []struct {
		body string
		typ  string
	}{
		{`const s="GOCSPX-` + strings.Repeat("Qw3rTy9P", 3) + `Zc6Q";`, "google_oauth_client_secret"},
		{`t = "xapp-1-A04NE1KLW8T-3095211878242-` + strings.Repeat("5f9a2c7d", 8) + `"`, "slack_app_token"},
		{`b = "1234567890:AA` + strings.Repeat("Hx3rTy9P", 4) + `Q"`, "telegram_bot_token"},
		{`w = "https://discord.com/api/webhooks/1102345678901234567/` + strings.Repeat("Qw3rTy9Pz2", 6) + `Qw3rTy"`, "discord_webhook_url"},
		{"m = \"sk.eyJ" + strings.Repeat("1IjoiYWNtZSIs", 6) + "." + strings.Repeat("Zq4", 8) + "\"", "mapbox_secret_token"},
		{"h = \"hf_" + strings.Repeat("Qw3r", 8) + "Qw\"", "huggingface_token"},
		{`k = "sntrys_` + strings.Repeat("Qw3rTy9Pz2Lm5Nv8", 4) + `"`, "sentry_auth_token"},
		{`k = "xkeysib-` + strings.Repeat("0123456789abcdef", 4) + `-Qw3rTy9Pz2Lm5Nv8"`, "brevo_api_key"},
		{`k = "re_` + strings.Repeat("Qw3rTy9P", 4) + `8E"`, "resend_token"},
	}
	for _, tc := range cases {
		if !corpusHasType(ExtractSecrets([]byte(tc.body), "https://example.com/app.js"), tc.typ) {
			t.Errorf("%s not reported from %s", tc.typ, tc.body)
		}
	}
}

// Every near-miss a validator exists for: case-mangled prefixes, doc slugs,
// placeholder webhooks, truncated bodies and identifier-shaped values all borrow the
// provider's vocabulary without being a credential. None may get the provider label.
func TestTier1NearMissesStayQuiet(t *testing.T) {
	cases := []struct {
		body string
		typ  string
		why  string
	}{
		{`s="gocspx-aaaabbbbccccddddeeeeffff"`, "google_oauth_client_secret", "lowercase prefix"},
		{`"xapp-integration-guide"`, "slack_app_token", "documentation slug"},
		{`"https://discord.com/api/webhooks/123/abc"`, "discord_webhook_url", "placeholder webhook id/token"},
		{"p = \"pk.eyJ" + strings.Repeat("1IjoiYWNtZSIs", 6) + "." + strings.Repeat("Zq4", 8) + "\"", "mapbox_secret_token", "public pk. token"},
		{"h = \"hf_" + strings.Repeat("Qw3r", 8) + "\"", "huggingface_token", "wrong length"},
		{`key_secret: "adminDashboardRefreshXYZ"`, "razorpay_key_secret", "identifier-shaped value"},
		{`key_secret: "123456789012345678901234"`, "razorpay_key_secret", "digits only"},
		{`sntrys_short`, "sentry_auth_token", "short body"},
		{`b = "1234567890:AA` + strings.Repeat("Hx3rTy9P", 4) + `"`, "telegram_bot_token", "one char short of the body length"},
		{"r = \"re_" + strings.Repeat("QwerTyuP", 3) + "Asd\"", "resend_token", "letters only, no digit"},
	}
	for _, tc := range cases {
		for _, s := range ExtractSecrets([]byte(tc.body), "https://example.com/app.js") {
			if s.Type == tc.typ {
				t.Errorf("%s reported as %s: %q", tc.why, s.Type, s.Value)
			}
		}
	}
}

// The new provider patterns sit above the generic keyword patterns in the table, so
// when a value is both provider-shaped and behind a keyword (clientSecret, authToken,
// key_secret) the cross-type collapse keeps the provider label. One value, one finding.
func TestProviderLabelBeatsKeywordCollision(t *testing.T) {
	gocspx := "GOCSPX-" + strings.Repeat("Qw3rTy9P", 3) + "Zc6Q"
	sentry := "sntrys_" + strings.Repeat("Qw3rTy9Pz2Lm5Nv8", 4)
	razorpay := strings.Repeat("Qw3rTy9P", 3)
	cases := []struct {
		body  string
		value string
		want  string
	}{
		{`clientSecret: "` + gocspx + `"`, gocspx, "google_oauth_client_secret"},
		{`authToken: "` + sentry + `"`, sentry, "sentry_auth_token"},
		{`key_secret: "` + razorpay + `"`, razorpay, "razorpay_key_secret"},
	}
	for _, tc := range cases {
		var labels []string
		for _, s := range ExtractSecrets([]byte(tc.body), "https://example.com/app.js") {
			if s.Value == tc.value {
				labels = append(labels, s.Type)
			}
		}
		if len(labels) != 1 || labels[0] != tc.want {
			t.Errorf("%s: labels for the value = %v, want exactly [%s]", tc.body, labels, tc.want)
		}
	}
}

// Supabase ships an anon JWT to every browser and keeps the service_role key for the
// backend. The two are one shape; only the decoded role claim tells them apart, so the
// retag runs after extraction and must keep the value verbatim.
func TestSupabaseServiceRoleIsRetagged(t *testing.T) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	sig := "Qw3rTy9Pz2Lm5Nv8Bx4Kd"
	mk := func(role string) string {
		payload := base64.RawURLEncoding.EncodeToString([]byte(`{"role":"` + role + `","iss":"https://abcdefghij.supabase.co/auth/v1","ref":"abcdefghijklmnopqrst"}`))
		return hdr + "." + payload + "." + sig
	}

	svc := mk("service_role")
	secs := ExtractSecrets([]byte(`token: "`+svc+`"`), "https://example.com/app.js")
	found, ok := firstOfType(secs, "supabase_service_role_jwt")
	if !ok {
		t.Fatalf("a service_role JWT was not retagged (got %v)", typesOf(secs))
	}
	if found.Value != svc || found.Severity != "critical" {
		t.Errorf("retag kept value=%q severity=%q, want the raw value at critical", found.Value, found.Severity)
	}

	anon := mk("anon")
	if corpusHasType(ExtractSecrets([]byte(`token: "`+anon+`"`), "https://example.com/app.js"), "supabase_service_role_jwt") {
		t.Error("an anon JWT was retagged as a service key")
	}
}

// The Upstox scan's remaining noise classes: SRI hashes, charset constants and
// Office record names are data, not credentials; template placeholders and JS
// fragments are not passwords; UUIDs and bare hex digests near a credential
// word are identifiers, not keys.
func TestSecretNoiseShapesStayQuiet(t *testing.T) {
	bodies := []string{
		`<script integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx8JfbHKJ">`,
		`var b64="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";`,
		`var c32="0123456789ABCDEFGHJKMNPQRSTVWXYZ";`,
		`password: "%filtered%"`,
		`password = ").concat(encodeURIComponent(e),"`,
		`passphrase: "3fa85f64-5717-4562-b3fc-2c963f66afa6"`,
		`pwd: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"`,
	}
	for _, body := range bodies {
		for _, s := range ExtractSecrets([]byte(body), "https://example.com/app.js") {
			t.Errorf("noise shape reported as %s: %q (%s)", s.Type, s.Value, body)
		}
	}

	// Genuine material of the same detectors still reports.
	positives := []struct {
		body string
		typ  string
	}{
		{`password: "Tr0ub4dor&3xample"`, "password"},
		{`passphrase: "aB3xK9mQ7pR2wT8zL4vN6sY5hJ2kF8d"`, "credential_context_string"},
	}
	for _, tc := range positives {
		if !corpusHasType(ExtractSecrets([]byte(tc.body), "https://example.com/app.js"), tc.typ) {
			t.Errorf("genuine %s material was not reported: %s", tc.typ, tc.body)
		}
	}
}

// Azure Storage account keys are 88-char base64 and only ever appear as the
// AccountKey field of a connection string or config blob. The label is the
// tell; the shape alone is not enough, and a short or unlabelled blob stays
// quiet.
func TestAzureStorageAccountKey(t *testing.T) {
	key := "9gU10Bl9n/oEjcB+oXZ9wiE833JrjaQXBhT3VUAccke67/I4wQr6xUpDzfV7xzHfQyz0D6wchQmSJHdhGIgN/A=="
	if len(key) != 88 {
		t.Fatalf("fixture is %d chars, want 88", len(key))
	}

	connString := `const cs = "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=` + key + `;EndpointSuffix=core.windows.net";`
	found := ExtractSecrets([]byte(connString), "https://example.com/app.js")
	if !corpusHasType(found, "azure_storage_account_key") {
		t.Fatalf("connection-string AccountKey not reported: %+v", found)
	}
	for _, s := range found {
		if s.Type == "azure_storage_account_key" {
			if s.Severity != "critical" {
				t.Errorf("azure_storage_account_key severity = %q, want critical", s.Severity)
			}
			if s.Value != key {
				t.Errorf("value altered: %q", s.Value)
			}
		}
	}

	jsonForm := `{"AccountKey": "` + key + `", "AccountName": "acct"}`
	if !corpusHasType(ExtractSecrets([]byte(jsonForm), "https://example.com/app.js"), "azure_storage_account_key") {
		t.Error("JSON AccountKey form not reported")
	}

	for _, body := range []string{
		`AccountKey=tooshort`,
		`AccountKey=` + strings.Repeat("aB3x", 21) + `aB==`, // 88 chars but only 4 distinct
		`blob.core.windows.net/` + key,                    // right shape, no AccountKey label
	} {
		for _, s := range ExtractSecrets([]byte(body), "https://example.com/app.js") {
			if s.Type == "azure_storage_account_key" {
				t.Errorf("near-miss reported as account key: %q in %q", s.Value, body)
			}
		}
	}
}

// Public-by-design client keys are low, not signal-inflating highs: a Firebase
// web API key is designed to ship in the bundle; the note says what to check.
func TestFirebaseWebKeyIsLowSeverity(t *testing.T) {
	body := `const cfg = { firebaseConfig: { apiKey: "AIzaSyD4iE2xVvF9kQmN7pLrT3wYzA1bC5dF6gH", authDomain: "app.firebaseapp.com" } };`
	found := ExtractSecrets([]byte(body), "https://example.com/app.js")
	var hit *Secret
	for i := range found {
		if found[i].Type == "firebase_web_api_key" {
			hit = &found[i]
		}
	}
	if hit == nil {
		t.Fatal("firebase web API key not reported")
	}
	if hit.Severity != "low" {
		t.Errorf("firebase_web_api_key severity = %q, want low", hit.Severity)
	}
}

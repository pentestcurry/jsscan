package secrets

import (
	"strings"
	"testing"
)

// 24 chars over 12 symbols in near-uniform distribution: entropy log2(12) ≈ 3.59,
// below the generic threshold but above the config-like floor. Not hex-only (g–p).
const lowEntropyKey = "gghhiijjkkmmooppGGHHII00"

// Task 1 — keyword features
func TestCommonWordJunkRejected(t *testing.T) {
	junk := []string{
		"myApiKeyForTestingUserAccount", // camel tokens: api, testing, user, account
		"s3cRETsampLEvaluE12345x",       // secret, sample, value
	}
	for _, v := range junk {
		body := []byte(`var k="` + v + `";`)
		if found := ExtractSecrets(body, "https://example.com/app.js"); len(found) != 0 {
			t.Errorf("sample-style value %q reported: %+v", v, found)
		}
	}

	// A real random value of the same length keeps reporting.
	const real = "Xk7Bp2Qr9WmT5NvJ3HzLd4Fq"
	body := []byte(`var k="` + real + `";`)
	if found := ExtractSecrets(body, "https://example.com/app.js"); !corpusHasValue(found, real) {
		t.Errorf("real random value not reported: %+v", found)
	}
}

// High entropy still escapes the word filter: long random material that happens to
// contain a word-shaped run is not silently dropped.
func TestHighEntropyEscapesWordFilter(t *testing.T) {
	// Deterministic filler whose entropy clears entropyWordEscape while carrying "token".
	v := "grQ9mT4kZ7xWpNbR2vJcLd5Yh8sF3uE6token1qA0zB"
	body := []byte(`var k="` + v + `";`)
	found := ExtractSecrets(body, "https://example.com/app.js")
	if !corpusHasValue(found, v) {
		t.Errorf("high-entropy value containing a word was dropped: %+v", found)
	}
}

func TestPlaceholderAdditions(t *testing.T) {
	for _, v := range []string{"SAMPLE_KEY_12345", "NOTAREALKEY000001", "REPLACE_WITH_YOURS"} {
		body := []byte(`db_password: "` + v + `"`)
		if found := ExtractSecrets(body, "https://example.com/app.js"); len(found) != 0 {
			t.Errorf("placeholder %q reported: %+v", v, found)
		}
	}
}

// Task 2 — context tier
func TestEnvFallbackDefaultDetected(t *testing.T) {
	found := ExtractSecrets([]byte(`apiKey = process.env.API_KEY || "j83Kd92LmZqOs01AvTc4Wn5E";`), "https://example.com/app.js")
	if !corpusHasType(found, "env_fallback_secret") {
		t.Fatalf("env fallback not reported: %+v", found)
	}
	for _, s := range found {
		if s.Type == "env_fallback_secret" && s.Severity != "high" {
			t.Errorf("env fallback severity %q, want high", s.Severity)
		}
	}
}

func TestSigningCallStaticKeyDetected(t *testing.T) {
	found := ExtractSecrets([]byte(`jwt.sign(payload, "zK83mQz9LrTbVnXp4WhSdJv");`), "https://example.com/app.js")
	// A static key passed to jwt.sign is a signing secret: the retype upgrades
	// the sensitive_call_arg claim to jwt_signing_secret at critical.
	if !corpusHasType(found, "jwt_signing_secret") {
		t.Fatalf("signing-call key not reported: %+v", found)
	}
}

func TestBearerLiteralDetected(t *testing.T) {
	found := ExtractSecrets([]byte(`headers = { Authorization: "Bearer Bx83kQht94Lm2ZbWxMvN1Ck5" }`), "https://example.com/app.js")
	if !corpusHasType(found, "bearer_token") {
		t.Fatalf("inlined bearer token not reported: %+v", found)
	}
}

func TestKeywordAdjacentLiteralDetected(t *testing.T) {
	found := ExtractSecrets([]byte(`var runtimeCfg = { token: "Sn83kQht94Lm2ZbWx7cVfPd" };`), "https://example.com/app.js")
	if !corpusHasType(found, "credential_context_string") {
		t.Fatalf("keyword-adjacent literal not reported: %+v", found)
	}
}

// The contexts a credential keyword shares with ordinary application data are not
// credentials: URL-/CSS-encoded labels and asset names ("Nifty%2050" — the exact
// values the uat-chart360/uat-tradingview chunks produced), design tokens
// ("bottom-left"), identifier-shaped values ("cryptoOptsSignJwt") and bare digit
// runs are all data, and none of them was a secret. UUID-shaped values stay by
// design (PostHog/Segment put keys there).
func TestDesignTokensAndEncodedLabelsNotCredentialContext(t *testing.T) {
	js := `var chartCfg = {
		token: "Nifty%2050",
		secret: "NIFTY%20MID%20SELECT",
		apikey: "bottom-left",
		bearer: "cryptoOptsSignJwt",
		password: "3413275019",
		refreshToken: "Sn83kQht94Lm2ZbWx7cVfPd"
	};`
	found := ExtractSecrets([]byte(js), "https://example.com/app.js")
	for _, s := range found {
		if s.Type == "credential_context_string" {
			t.Errorf("data value %q reported as credential_context_string", s.Value)
		}
	}
	// The real value must survive under some claim — a keyword-named pattern
	// (refresh_token here) claims it before the generic context detector sees it.
	claimed := false
	for _, s := range found {
		if s.Value == "Sn83kQht94Lm2ZbWx7cVfPd" {
			claimed = true
		}
	}
	if !claimed {
		t.Fatalf("the real mixed-alphabet value was dropped entirely: %+v", found)
	}
}

// A value a specific pattern names must not gain a second row under the context
// detector (one value, one type).
func TestContextDetectorDoesNotStealClaimedValues(t *testing.T) {
	found := ExtractSecrets([]byte(`apiKey: "`+corpusKey+`"`), "https://example.com/app.js")
	types := corpusTypesFor(found, corpusKey)
	if len(types) != 1 || types[0] != "api_key" {
		t.Fatalf("context detector changed the claim: %v", types)
	}
}

// Task 3 — public-by-design cap
func TestGoogleKeyCappedAsPublicByDesign(t *testing.T) {
	found := ExtractSecrets([]byte(`google_api_key="AIzaSyBCuw6jnw5EEPX-01lPcuAPXQxJzdzdP8E";`), "https://example.com/app.js")
	if !corpusHasType(found, "google_api_key") {
		t.Fatalf("Google key missing: %+v", found)
	}
	for _, s := range found {
		if s.Value != "AIzaSyBCuw6jnw5EEPX-01lPcuAPXQxJzdzdP8E" {
			continue
		}
		if s.Severity != "low" {
			t.Errorf("severity %q, want low for a public-by-design key", s.Severity)
		}
		if !strings.Contains(s.Description, "public-by-design") {
			t.Errorf("description %q missing the public-by-design note", s.Description)
		}
	}
}

func TestSentryDSNDetectedLow(t *testing.T) {
	found := ExtractSecrets([]byte(`dsn = "https://0123456789abcdef0123456789abcdef@sentry.io/1234";`), "https://example.com/app.js")
	if !corpusHasType(found, "sentry_dsn") {
		t.Fatalf("Sentry DSN not reported: %+v", found)
	}
	for _, s := range found {
		if s.Type == "sentry_dsn" && s.Severity != "low" {
			t.Errorf("Sentry DSN severity %q, want low", s.Severity)
		}
	}
}

// Task 4 — config-like filename tier
func TestConfigLikeSourceLowersEntropyFloor(t *testing.T) {
	body := []byte(`cfg="` + lowEntropyKey + `";`)

	fromConfig := ExtractSecrets(body, "https://example.com/app/config.env")
	if len(fromConfig) == 0 {
		t.Fatalf("weak key in a config file not reported: %+v", fromConfig)
	}
	if !strings.Contains(fromConfig[0].Description, "from config-like file") {
		t.Errorf("finding not labelled with its source: %+v", fromConfig[0])
	}

	fromJS := ExtractSecrets(body, "https://example.com/app/app.js")
	if len(fromJS) != 0 {
		t.Errorf("weak key from a plain JS chunk reported: %+v", fromJS)
	}
}

// Task 1 — in-url note
func TestValueInsideURLNoted(t *testing.T) {
	found := ExtractSecrets([]byte(`fetch("https://api.example.com/auth?api_token=Sn83kQht94Lm2ZbWx7cVfPd")`), "https://example.com/app.js")
	if !corpusHasType(found, "credential_in_url") {
		t.Fatalf("token-in-URL not reported: %+v", found)
	}
	for _, s := range found {
		if s.Type == "credential_in_url" && s.Severity != "medium" {
			t.Errorf("credential-in-URL severity %q, want medium", s.Severity)
		}
	}
}

// Audit 2026-10-18 — three FP classes surfaced by the cross-scan secret audit.

func TestSlackDetectorRequiresXoxPrefix(t *testing.T) {
	// Blog slug + support-article path + camel phrase: all previously reported
	// as "slack_token" because the pattern also accepted a bare "slack-" fit.
	junk := []string{
		"https://www.airship.com/blog/the-deliverator-slack-bot-building-on-top-of-urban-commuters",
		"const postEventsDisabledTarget = document.querySelector('#slack-integration-post-events');",
		"Slack-SaaS-Ops-Integration-Guide",
	}
	for _, body := range junk {
		if found := ExtractSecrets([]byte(body), "https://example.com/sitemap.xml"); len(found) != 0 {
			t.Errorf("slug phrase reported as Slack token: %+v", found)
		}
	}
	real := `window.SLACK_TOKEN="xoxb-421196540459-729948633185-ab1c2d3e4f5g"?`
	found := ExtractSecrets([]byte(real), "https://example.com/app.js")
	if !corpusHasType(found, "slack_token") {
		t.Fatalf("real xoxb token not reported: %+v", found)
	}
}

func TestReactPropTypesSecretNotClaimed(t *testing.T) {
	// Every React bundle ships this constant; unminified React sources (also
	// arriving via source-map sourcesContent) used to be reported as a
	// critical "secret_key".
	body := []byte(`module.exports.requirebras = ReactPropTypesSecret;
/** @type {string} */
var ReactPropTypesSecret = 'SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED';
`)
	if found := ExtractSecrets(body, "https://example.com/react.js"); len(found) != 0 {
		t.Errorf("React PropTypes constant reported: %+v", found)
	}
}

func TestAWSAccessKeyIDShapeIsCaseSensitive(t *testing.T) {
	// (?i) on the whole regex made [A-Z0-9] accept lowercase too; the mixed
	// shapes are base64/UTF-16 payloads, not access keys.
	junk := []string{
		`awsAccessKeyId: "AKiAdEDZ0MWQnPO8"`,
		`AWS_ACCESS_KEY_ID="AKIAqgCyALoAYABoAGAA"`,
	}
	for _, body := range junk {
		if found := ExtractSecrets([]byte(body), "https://example.com/app.js"); len(found) != 0 {
			t.Errorf("mixed-case AWS ID reported: %+v", found)
		}
	}
	real := `awsAccessKeyId: "AKIAIOSFODNN7EXAMPLE"`
	found := ExtractSecrets([]byte(real), "https://example.com/app.js")
	if !corpusHasType(found, "aws_access_key_id") {
		t.Fatalf("true-shape AWS ID not reported: %+v", found)
	}
}

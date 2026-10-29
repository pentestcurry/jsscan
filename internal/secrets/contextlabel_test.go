package secrets

import "testing"

// The label rule: the name the source gives a value is a fact about it, and a
// fact beats a coincidence in the bytes around it.
func TestContextLabelNamesACredential(t *testing.T) {
	// A value that passes the shape gate: mixed letters and digits, long
	// enough, no placeholder words.
	const value = "Xq7bRt2mK9pLwZ4vN8cY"

	for _, label := range []string{
		"apiKey", "api_key", "API_KEY", "apikey",
		"stripeSecret", "client_secret", "CLIENTSECRET",
		"refreshToken", "access_token", "sessionToken",
		"password", "passwd", "credential", "credentials",
		"privateKey", "signingKey", "authToken", "idToken",
		"config.apiKey", "window.CONFIG.clientSecret",
	} {
		if !ContextLabel(label, value) {
			t.Errorf("label %q should say the value is a credential", label)
		}
	}
}

// The traps the measurement found: a bare "key" is a translation key, and a
// name that merely contains a credential word is not a credential name.
func TestContextLabelDoesNotOverclaim(t *testing.T) {
	const value = "Xq7bRt2mK9pLwZ4vN8cY"

	for _, label := range []string{
		"key", // the translation-bundle trap
		"keyboard",
		"monkey",
		"notAKey",
		"tokenizer",
		"secretary",
		"passwordPolicy",
		"publicKey",        // a public key is not a secret
		"secretKeyRotated", // a rotation marker, not a credential
		"",
	} {
		if ContextLabel(label, value) {
			t.Errorf("label %q should not say the value is a credential", label)
		}
	}
}

// The name is half the evidence; the value's shape is the other half. A
// placeholder under a credential-shaped name is still not a credential.
//
// A UUID is the one shape that stays: PostHog and Segment put their keys
// there, so a UUID under a credential-shaped name is a credential.
func TestContextLabelStillNeedsTheShape(t *testing.T) {
	for _, value := range []string{
		"sampleValue",
		"Nifty%2050",
		"3413275019",
		"cryptoOptsSignJwt",
		"bottom-left",
		"",
	} {
		if ContextLabel("apiKey", value) {
			t.Errorf("value %q under an apiKey label is not a credential", value)
		}
	}
	if !ContextLabel("apiKey", "014df517-39d1-4453-b7b3-9930c563627c") {
		t.Error("a UUID under a credential-shaped name stays: PostHog and Segment put their keys there")
	}
}

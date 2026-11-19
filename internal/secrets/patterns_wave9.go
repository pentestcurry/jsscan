package secrets

import (
	"regexp"
	"strings"
)

// Wave 9 detectors: five provider credentials added with read-only
// verifiers. Two carry a self-describing token prefix (Docker Hub PAT,
// Buildkite user token); the other three are keyword-bound or context-bound
// because the provider publishes no stable token shape.
//
// The bounded quantifiers ({32,128}, {35}) are followed by an explicit
// delimiter class: RE2 has no lookahead, so without it a longer run of token
// characters would be silently truncated into a valid-looking capture.
var wave9Patterns = []pattern{
	{
		typeName:    "dockerhub_access_token",
		severity:    "critical",
		description: "Docker Hub personal access token",
		regex:       regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9_\-]{27}\b`),
		validator:   validDockerHubAccessToken,
	},
	{
		typeName:    "buildkite_api_token",
		severity:    "high",
		description: "Buildkite API access token",
		regex:       regexp.MustCompile(`\bbkua_[A-Za-z0-9_\-]{20,80}\b`),
		validator:   validBuildkiteAPIToken,
	},
	{
		typeName:    "bitrise_personal_access_token",
		severity:    "high",
		description: "Bitrise personal access token",
		regex:       regexp.MustCompile(`(?i)bitrise(?:[_-]?(?:api|access|personal)?(?:[_-]?token)?)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{32,128})(?:["'\s;,.}\)\]]|$)`),
		validator:   validBitriseToken,
	},
	{
		// Auth0 client secrets are label-bound: the word auth0 must appear on
		// the same line as the client_secret assignment, either before or
		// after it. A bare client_secret without Auth0 context stays the
		// generic type.
		typeName:    "auth0_client_secret",
		severity:    "critical",
		description: "Auth0 client secret",
		regex:       regexp.MustCompile(`(?i)auth0[^\n]{0,160}client[_-]?secret["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{32,128})(?:["'\s;,.}\)\]]|$)`),
		validator:   validAuth0ClientSecret,
	},
	{
		typeName:    "auth0_client_secret",
		severity:    "critical",
		description: "Auth0 client secret",
		regex:       regexp.MustCompile(`(?i)client[_-]?secret["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{32,128})(?:["'\s;,.}\)\]]|$)[^\n]{0,160}auth0`),
		validator:   validAuth0ClientSecret,
	},
	{
		// Firebase web API keys are AIza-shaped Google API keys whose
		// Firebase context (the word firebase, a firebaseapp.com authDomain,
		// or a firebaseio.com databaseURL) appears on the same line, either
		// before or after the key. Without that context the key stays the
		// generic google_api_key.
		typeName:    "firebase_web_api_key",
		severity:    "low",
		description: "Firebase web API key (client key — check API restrictions)",
		regex:       regexp.MustCompile(`(?i)firebase[^\n]{0,200}(AIza[0-9A-Za-z_\-]{35})(?:[^0-9A-Za-z_\-]|$)`),
		validator:   validFirebaseWebAPIKey,
	},
	{
		typeName:    "firebase_web_api_key",
		severity:    "low",
		description: "Firebase web API key (client key — check API restrictions)",
		regex:       regexp.MustCompile(`(AIza[0-9A-Za-z_\-]{35})(?:[^0-9A-Za-z_\-]|$)[^\n]{0,200}(?:firebaseapp\.com|firebaseio\.com|firebasedatabase\.app|firebase)`),
		validator:   validFirebaseWebAPIKey,
	},
}

func validDockerHubAccessToken(v string) bool {
	return strings.HasPrefix(v, "dckr_pat_") && len(v) == len("dckr_pat_")+27
}

func validBuildkiteAPIToken(v string) bool {
	if !strings.HasPrefix(v, "bkua_") || len(v) < 24 || len(v) > 84 {
		return false
	}
	return tokenCharsetOK(v)
}

func validBitriseToken(v string) bool {
	if len(v) < 32 || len(v) > 128 {
		return false
	}
	return tokenCharsetOK(v) && tokenHasDigit(v)
}

func validAuth0ClientSecret(v string) bool {
	if len(v) < 32 || len(v) > 128 {
		return false
	}
	return tokenCharsetOK(v) && tokenHasDigit(v)
}

func validFirebaseWebAPIKey(v string) bool {
	return strings.HasPrefix(v, "AIza") && len(v) == 39 && tokenCharsetOK(v)
}

// tokenCharsetOK reports whether every byte is in the token alphabet shared
// by these providers: letters, digits, underscore and hyphen.
func tokenCharsetOK(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func tokenHasDigit(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' {
			return true
		}
	}
	return false
}

// azurePatterns: the Azure Storage account key. It is 64 random bytes as
// 88-char base64 and only ever appears as the AccountKey field of a
// connection string or config blob — the label is the tell, the shape alone
// is not. No read-only verifier: a storage key proves itself only by touching
// the account, which is a write-path decision, not a probe.
var azurePatterns = []pattern{
	{
		typeName:    "azure_storage_account_key",
		severity:    "critical",
		description: "Azure Storage account key",
		regex:       regexp.MustCompile(`(?i)accountkey["']?\s*[:=]\s*["']?([A-Za-z0-9+/]{86}==)`),
		validator:   validAzureStorageAccountKey,
	},
}

func validAzureStorageAccountKey(v string) bool {
	if len(v) != 88 || !strings.HasSuffix(v, "==") {
		return false
	}
	seen := make(map[byte]struct{}, 88)
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return false
		}
		seen[c] = struct{}{}
	}
	// Sixty-four random bytes base64-encode to a near-full alphabet; a run of
	// one character or a short repeated table is not a key.
	return len(seen) >= 16
}

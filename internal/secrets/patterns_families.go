package secrets

import (
	"regexp"
	"strings"
)

// The provider batch (2026-10-21). Every shape here was read out of the
// provider's own published detector, not guessed: the prefix is the
// provider's, and the length is the length the provider issues.
//
// A family earns a place here only when the *value* is distinctive on its
// own. A keyword plus "any 32 characters" (Apollo, Miro, Algolia, Vercel)
// cannot tell a credential from a hash, and those are not in this file.

// providerPatterns are the credentials whose shape identifies the provider
// without a keyword.
var providerPatterns = []pattern{
	{
		// Contentful's personal access token: the space's whole content.
		regex:       regexp.MustCompile(`\bCFPAT-[A-Za-z0-9_\-]{43}\b`),
		typeName:    "contentful_personal_access_token",
		severity:    "critical",
		description: "Contentful personal access token",
		validator:   validContentfulPAT,
	},
	{
		// Doppler's tokens: the prefix names the token's kind (ct, pt, st, sa,
		// scim, audit) and the body is the secret.
		regex:       regexp.MustCompile(`\bdp\.(?:ct|pt|sa|scim|audit)\.[A-Za-z0-9]{40,44}\b`),
		typeName:    "doppler_token",
		severity:    "critical",
		description: "Doppler token",
		validator:   validDopplerToken,
	},
	{
		// Airtable's personal access token: pat, fourteen characters, a dot,
		// and sixty-four hex. Nothing else has that shape.
		regex:       regexp.MustCompile(`\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b`),
		typeName:    "airtable_personal_access_token",
		severity:    "critical",
		description: "Airtable personal access token",
		validator:   validAirtablePAT,
	},
	{
		// Mailgun's private API key: key- and thirty-two hex. The public key
		// has the same shape with a different prefix and is not a secret.
		regex:       regexp.MustCompile(`\bkey-[a-f0-9]{32}\b`),
		typeName:    "mailgun_private_key",
		severity:    "critical",
		description: "Mailgun private API key",
		validator:   validMailgunPrivateKey,
	},
	{
		// Google's master and account keys for the Gemini API. The body has
		// to mix its character classes, or "account-" plus a number would
		// claim every account id in the codebase.
		regex:       regexp.MustCompile(`\b(?:master-|account-)[0-9A-Za-z]{20}\b`),
		typeName:    "gemini_api_key",
		severity:    "critical",
		description: "Google Gemini API key (master or account key)",
		validator:   validGeminiKey,
	},
}

// validContentfulPAT checks the prefix and the length the provider issues.
func validContentfulPAT(v string) bool {
	return len(v) == 49 && strings.HasPrefix(v, "CFPAT-")
}

// validDopplerToken checks the prefix and the 40-to-44 character body.
func validDopplerToken(v string) bool {
	if !strings.HasPrefix(v, "dp.") {
		return false
	}
	body := v[3:]
	dot := strings.Index(body, ".")
	if dot < 0 {
		return false
	}
	kind := body[:dot]
	switch kind {
	case "ct", "pt", "sa", "scim", "audit":
	default:
		return false
	}
	secret := body[dot+1:]
	return len(secret) >= 40 && len(secret) <= 44
}

// validAirtablePAT checks the pat prefix, the fourteen characters and the
// sixty-four hex after the dot.
func validAirtablePAT(v string) bool {
	if !strings.HasPrefix(v, "pat") {
		return false
	}
	dot := strings.Index(v, ".")
	if dot != 17 {
		return false
	}
	return isLowerHex(v[18:])
}

// validMailgunPrivateKey checks the prefix and the thirty-two hex.
func validMailgunPrivateKey(v string) bool {
	return len(v) == 36 && strings.HasPrefix(v, "key-") && isLowerHex(v[4:])
}

// validGeminiKey checks the prefix and that the body mixes its character
// classes: an account id in the source is not a key.
func validGeminiKey(v string) bool {
	body := v
	if strings.HasPrefix(v, "master-") {
		body = v[len("master-"):]
	} else if strings.HasPrefix(v, "account-") {
		body = v[len("account-"):]
	} else {
		return false
	}
	return len(body) == 20 && hasMixedCharacterClasses(body)
}

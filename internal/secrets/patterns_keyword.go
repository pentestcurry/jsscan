package secrets

import (
	"regexp"
	"strings"
)

// The keyword-anchored batch (2026-10-22). These families have no shape of
// their own: a bare 32-character string is a hash as often as it is a key.
// The provider's name next to the value is the discriminator, and the value's
// own length rule does the rest.
//
// Two of them turned out not to need the keyword at all. Figma issues
// `figd_`-prefixed tokens and Clerk issues `sk_live_`/`sk_test_`-prefixed
// secret keys, so both are shape-shaped rules and live in providerPatterns2
// instead — the prefix is the stronger signal, and the research's own table
// says so.
//
// The keyword may be the whole binding name ("apollo"), part of it
// ("apolloKey", "ALGOLIA_API_KEY"), or a property key ("apollo": "…"). All
// three are the provider's name next to the value, which is what the rule
// asks for, so every rule allows an optional suffix word.
//
// Each rule captures the provider's whole alphabet rather than a fixed
// number of characters, and the length rule lives in the validator. RE2 has no
// negative lookahead, so a fixed count would report the first N characters of
// a longer value — a credential that is not the credential, and the value is
// the thing a reader copies out.

// keywordPatterns are the credentials whose provider name is the only
// discriminator, and whose length rule does the rest.
var keywordPatterns = []pattern{
	{
		// Apollo.io's API key: 22 alphanumerics, next to the word Apollo.
		regex:       regexp.MustCompile(`(?i)apollo(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-zA-Z0-9]{20,40})["']?`),
		typeName:    "apollo_api_key",
		severity:    "high",
		description: "Apollo.io API key",
		validator:   validApolloKey,
	},
	{
		// Autodesk Forge's client id: 32 alphanumerics. The keyword may carry
		// a suffix — autodeskId, autodeskClientId — so the rule allows a word
		// between the provider's name and the separator.
		regex:       regexp.MustCompile(`(?i)autodesk(?:[_-]?client)?(?:[_-]?id)?["']?\s*[:=]\s*["']?([0-9A-Za-z]{28,40})["']?`),
		typeName:    "autodesk_client_id",
		severity:    "low",
		description: "Autodesk Forge client id (public identifier)",
		validator:   validAutodeskClientID,
	},
	{
		// Autodesk Forge's client secret: 16 alphanumerics. The word "secret"
		// is optional because the provider's own detector accepts a bare
		// "autodesk" beside the 16-character value.
		regex:       regexp.MustCompile(`(?i)autodesk(?:[_-]?client)?(?:[_-]?secret)?["']?\s*[:=]\s*["']?([0-9A-Za-z]{14,24})["']?`),
		typeName:    "autodesk_client_secret",
		severity:    "critical",
		description: "Autodesk Forge client secret",
		validator:   validAutodeskClientSecret,
	},
	{
		// Bitly's access token: 40 alphanumerics and dashes, next to Bitly.
		regex:       regexp.MustCompile(`(?i)bitly(?:[_-]?api)?(?:[_-]?token)?["']?\s*[:=]\s*["']?([a-zA-Z0-9\-]{36,48})["']?`),
		typeName:    "bitly_access_token",
		severity:    "high",
		description: "Bitly access token",
		validator:   validBitlyToken,
	},
	{
		// Miro's REST API token: 27 alphanumerics, next to Miro.
		regex:       regexp.MustCompile(`(?i)miro(?:[_-]?api)?(?:[_-]?token)?["']?\s*[:=]\s*["']?([0-9a-zA-Z]{24,34})["']?`),
		typeName:    "miro_api_token",
		severity:    "high",
		description: "Miro REST API token",
		validator:   validMiroToken,
	},
	{
		// PDFShift's API key: 32 hex, next to the name.
		regex:       regexp.MustCompile(`(?i)pdfshift(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([0-9a-f]{28,36})["']?`),
		typeName:    "pdfshift_api_key",
		severity:    "medium",
		description: "PDFShift API key",
		validator:   validPDFShiftKey,
	},
	{
		// PDFLayer's API key: 32 lowercase alphanumerics, next to the name.
		regex:       regexp.MustCompile(`(?i)pdflayer(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-z0-9]{28,36})["']?`),
		typeName:    "pdflayer_api_key",
		severity:    "medium",
		description: "PDFLayer API key",
		validator:   validPDFLayerKey,
	},
	{
		// html2pdf.app's API key: 64 alphanumerics, next to the name.
		regex:       regexp.MustCompile(`(?i)html2pdf(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-zA-Z0-9]{60,72})["']?`),
		typeName:    "html2pdf_api_key",
		severity:    "medium",
		description: "html2pdf.app API key",
		validator:   validHTML2PDFKey,
	},
	{
		// MailerLite's API key: 32 lowercase alphanumerics, next to the name.
		regex:       regexp.MustCompile(`(?i)mailerlite(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-z0-9]{28,36})["']?`),
		typeName:    "mailerlite_api_key",
		severity:    "high",
		description: "MailerLite API key",
		validator:   validMailerLiteKey,
	},
	{
		// ConvertKit's API key: 22 characters, alphanumerics and underscores.
		// The underscore is part of the count and part of the alphabet.
		regex:       regexp.MustCompile(`(?i)convertkit(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-z0-9A-Z_]{20,30})["']?`),
		typeName:    "convertkit_api_key",
		severity:    "high",
		description: "ConvertKit API key",
		validator:   validConvertKitKey,
	},
	{
		// Algolia's admin key: 32 alphanumerics, next to the word Algolia (or
		// next to the appId of an Algolia config). The key alone is
		// indistinguishable from a search-only key, which is public — the
		// application id it is paired with is what tells an admin key from a
		// search key, so the id is the keyword's job.
		regex:       regexp.MustCompile(`(?i)(?:algolia|appid)(?:[_-]?api)?(?:[_-]?key)?["']?\s*[:=]\s*["']?([a-zA-Z0-9]{28,36})["']?`),
		typeName:    "algolia_admin_key",
		severity:    "high",
		description: "Algolia admin API key (the search-only key is public by design)",
		validator:   validAlgoliaKey,
	},
	{
		// PagerDuty's REST API token: twenty characters, alphanumerics plus
		// `_`/`-`, next to the provider's name. No prefix identifies it.
		regex:       regexp.MustCompile(`(?i)pagerduty(?:[_-]?(?:rest|api))?(?:[_-]?(?:token|key))?["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{16,64})["']?`),
		typeName:    "pagerduty_token",
		severity:    "high",
		description: "PagerDuty REST API token",
		validator:   validPagerDutyToken,
	},
	{
		// CircleCI's personal API token: forty hex characters, next to the
		// provider's name. Forty hex alone is a hash as often as a token, so
		// the keyword is the discriminator.
		regex:       regexp.MustCompile(`(?i)circleci(?:[_-]?(?:api))?(?:[_-]?(?:token|key))?["']?\s*[:=]\s*["']?([0-9a-fA-F]{40,64})["']?`),
		typeName:    "circleci_token",
		severity:    "high",
		description: "CircleCI personal API token",
		validator:   validCircleCIToken,
	},
	{
		// DeepSeek has no public prefix shape; the provider's name next to a
		// 30+ character value is the discriminator (research 17).
		regex:       regexp.MustCompile(`(?i)deepseek(?:[_-]?(?:api))?(?:[_-]?(?:key|token))?["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{30,64})["']?`),
		typeName:    "deepseek_api_key",
		severity:    "high",
		description: "DeepSeek API key",
		validator:   validDeepSeekKey,
	},
	{
		// Cohere's key is forty alphanumerics; the keyword is the only shape.
		regex:       regexp.MustCompile(`(?i)cohere(?:[_-]?(?:api))?(?:[_-]?(?:key|token))?["']?\s*[:=]\s*["']?([A-Za-z0-9]{40,64})["']?`),
		typeName:    "cohere_api_key",
		severity:    "high",
		description: "Cohere API key",
		validator:   validCohereKey,
	},
	{
		// Vercel has no public prefix shape; the name next to the value is the
		// discriminator. A project id (prj_…) is not a secret and is rejected.
		regex:       regexp.MustCompile(`(?i)vercel(?:[_-]?(?:api|access))?(?:[_-]?(?:key|token))?["']?\s*[:=]\s*["']?([A-Za-z0-9]{20,64})["']?`),
		typeName:    "vercel_api_token",
		severity:    "high",
		description: "Vercel access token",
		validator:   validVercelToken,
	},
	{
		// Mistral's key is 32 alphanumerics; the keyword is the only shape.
		regex:       regexp.MustCompile(`(?i)mistral(?:[_-]?(?:api))?(?:[_-]?(?:key|token))?["']?\s*[:=]\s*["']?([A-Za-z0-9]{32,64})["']?`),
		typeName:    "mistral_api_key",
		severity:    "high",
		description: "Mistral API key",
		validator:   validMistralKey,
	},
	{
		// Okta's API token: 00 plus forty base64url-safe characters, next to the
		// provider's name (the gitleaks shape). The org domain is not in the
		// value; the context facet supplies it.
		regex:       regexp.MustCompile(`(?i)okta(?:[_-]?(?:api))?(?:[_-]?(?:token|key))?["']?\s*[:=]\s*["']?(00[A-Za-z0-9_=\-]{40})["']?`),
		typeName:    "okta_api_token",
		severity:    "high",
		description: "Okta API token (SSWS)",
		validator:   validOktaToken,
	},
	{
		// Netlify's access token: 40–46 lowercase alphanumerics plus = _ -,
		// next to the provider's name (the gitleaks shape).
		regex:       regexp.MustCompile(`(?i)netlify(?:[_-]?(?:api))?(?:[_-]?(?:token|key))?["']?\s*[:=]\s*["']?([a-z0-9=_\-]{40,46})["']?`),
		typeName:    "netlify_access_token",
		severity:    "high",
		description: "Netlify access token",
		validator:   validNetlifyToken,
	},
}

// validPagerDutyToken checks the provider's own length: twenty characters,
// alphanumerics plus the two separators its keys use.
func validPagerDutyToken(v string) bool {
	if len(v) != 20 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validCircleCIToken checks the forty hex characters.
func validCircleCIToken(v string) bool {
	return len(v) == 40 && isHexOnly(v)
}

// validDeepSeekKey keeps DeepSeek's 30+ character value and its alphabet.
func validDeepSeekKey(v string) bool {
	if len(v) < 30 || len(v) > 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validCohereKey keeps the forty alphanumerics.
func validCohereKey(v string) bool {
	return len(v) == 40 && isAlphanumeric(v)
}

// validVercelToken keeps the value length and rejects a project id.
func validVercelToken(v string) bool {
	if len(v) < 20 || len(v) > 64 || strings.HasPrefix(v, "prj_") {
		return false
	}
	return isAlphanumeric(v)
}

// validMistralKey keeps the 32 alphanumerics.
func validMistralKey(v string) bool {
	return len(v) == 32 && isAlphanumeric(v)
}

// validNetlifyToken keeps the 40–46 lowercase alphabet from the gitleaks shape.
func validNetlifyToken(v string) bool {
	if len(v) < 40 || len(v) > 46 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && c != '=' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validOktaToken keeps the 00 prefix and the 40 base64url-safe characters.
func validOktaToken(v string) bool {
	if len(v) != 42 || !strings.HasPrefix(v, "00") {
		return false
	}
	for i := 2; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '_' && c != '=' && c != '-' {
			return false
		}
	}
	return true
}

// validApolloKey checks the provider's own length: 22 alphanumerics.
func validApolloKey(v string) bool {
	return len(v) == 22 && isAlphanumeric(v)
}

// validAutodeskClientID checks the 32 alphanumerics.
func validAutodeskClientID(v string) bool {
	return len(v) == 32 && isAlphanumeric(v)
}

// validAutodeskClientSecret checks the 16 alphanumerics.
func validAutodeskClientSecret(v string) bool {
	return len(v) == 16 && isAlphanumeric(v)
}

// validBitlyToken checks the 40 characters, alphanumerics and dashes.
func validBitlyToken(v string) bool {
	if len(v) != 40 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '-' {
			return false
		}
	}
	return true
}

// validMiroToken checks the 27 alphanumerics.
func validMiroToken(v string) bool {
	return len(v) == 27 && isAlphanumeric(v)
}

// validPDFShiftKey checks the 32 hex.
func validPDFShiftKey(v string) bool {
	return len(v) == 32 && isLowerHex(v)
}

// validPDFLayerKey checks the 32 lowercase alphanumerics.
func validPDFLayerKey(v string) bool {
	return len(v) == 32 && isLowerAlphanumeric(v)
}

// validHTML2PDFKey checks the 64 alphanumerics.
func validHTML2PDFKey(v string) bool {
	return len(v) == 64 && isAlphanumeric(v)
}

// validMailerLiteKey checks the 32 lowercase alphanumerics.
func validMailerLiteKey(v string) bool {
	return len(v) == 32 && isLowerAlphanumeric(v)
}

// validConvertKitKey checks the 22 characters, alphanumerics and underscores.
func validConvertKitKey(v string) bool {
	if len(v) != 22 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '_' {
			return false
		}
	}
	return true
}

// validAlgoliaKey checks the 32 alphanumerics.
func validAlgoliaKey(v string) bool {
	return len(v) == 32 && isAlphanumeric(v)
}

// isAlphanumeric reports whether every byte is a letter or a digit.
func isAlphanumeric(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return len(s) > 0
}

// isLowerAlphanumeric reports whether every byte is a lowercase letter or a
// digit.
func isLowerAlphanumeric(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') {
			return false
		}
	}
	return len(s) > 0
}

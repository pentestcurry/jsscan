package secrets

import (
	"regexp"
	"strings"
)

// The AI-provider batch (2026). GitGuardian's 2026 report puts AI-service
// secrets at +81% year over year, and the growth is in the providers this
// file covers. Each shape was read out of the provider's own detector — the
// prefix is exclusive, so the regex is the rule and the validator checks the
// length the provider documents.

// aiPatterns are the AI and model-provider credentials whose shape is a
// distinctive prefix: no keyword and no entropy is needed to claim them.
var aiPatterns = []pattern{
	{
		// OpenRouter: one key, every model on the aggregator.
		regex:       regexp.MustCompile(`\bsk-or-v1-[0-9a-f]{64}\b`),
		typeName:    "openrouter_api_key",
		severity:    "critical",
		description: "OpenRouter API key",
		validator:   validOpenRouterKey,
	},
	{
		// Groq's inference key.
		regex:       regexp.MustCompile(`\bgsk_[A-Za-z0-9]{52}\b`),
		typeName:    "groq_api_key",
		severity:    "critical",
		description: "Groq API key",
		validator:   validGroqKey,
	},
	{
		// xAI's (Grok) key: the prefix plus eighty characters.
		regex:       regexp.MustCompile(`\bxai-[0-9A-Za-z_]{80}\b`),
		typeName:    "xai_api_key",
		severity:    "critical",
		description: "xAI API key",
		validator:   validXAIKey,
	},
	{
		// Replicate's model-hosting token.
		regex:       regexp.MustCompile(`\br8_[0-9A-Za-z\-_]{37}\b`),
		typeName:    "replicate_api_token",
		severity:    "critical",
		description: "Replicate API token",
		validator:   validReplicateToken,
	},
	{
		// Perplexity's search API key.
		regex:       regexp.MustCompile(`\bpplx-[a-zA-Z0-9]{48}\b`),
		typeName:    "perplexity_api_key",
		severity:    "high",
		description: "Perplexity API key",
		validator:   validPerplexityKey,
	},
}

// validOpenRouterKey checks the documented length: the prefix plus 64 hex.
func validOpenRouterKey(v string) bool {
	return len(v) == 73 && strings.HasPrefix(v, "sk-or-v1-") && isLowerHex(v[9:])
}

// validGroqKey checks the prefix plus the 52 characters the provider issues.
func validGroqKey(v string) bool {
	return len(v) == 56 && strings.HasPrefix(v, "gsk_")
}

// validXAIKey checks the prefix plus the 80 characters the provider issues.
func validXAIKey(v string) bool {
	return len(v) == 84 && strings.HasPrefix(v, "xai-")
}

// validReplicateToken checks the prefix plus the 37 characters.
func validReplicateToken(v string) bool {
	return len(v) == 40 && strings.HasPrefix(v, "r8_")
}

// validPerplexityKey checks the prefix plus the 48 characters.
func validPerplexityKey(v string) bool {
	return len(v) == 53 && strings.HasPrefix(v, "pplx-")
}

// isLowerHex reports whether every byte is a lowercase hex digit.
func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return len(s) > 0
}

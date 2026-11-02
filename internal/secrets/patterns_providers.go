package secrets

import (
	"regexp"
	"strings"
)

// The provider batch, second half (2026-10-22). Four families whose shape
// identifies the provider without a keyword.
//
// Three of them carry a real credential of their own:
//
//   - Supabase's project key (sbp_) is the management API's personal access
//     token — a different credential from the service_role JWT, and the one
//     that lists projects.
//   - Notion's integration secret (secret_) is the shape Notion issues to an
//     integration, and it is not the ntn_ token the long tail already detects.
//   - Zapier's catch-hook URL *is* the credential: the whole URL carries the
//     capability, so the finding is the URL.
//
// And one is a JWT, whose shape says nothing on its own: Monday's token is
// only Monday's when the source says so, so that one is keyword-anchored.

// providerPatterns2 are the credentials whose shape identifies the provider
// without a keyword.
var providerPatterns2 = []pattern{
	{
		// Supabase's project key: sbp_ and forty lowercase hex. The service-role
		// JWT is a different credential and is detected on its decoded claim.
		regex:       regexp.MustCompile(`\bsbp_[a-z0-9]{40}\b`),
		typeName:    "supabase_project_key",
		severity:    "critical",
		description: "Supabase project API key (management token)",
		validator:   validSupabaseProjectKey,
	},
	{
		// Notion's integration secret: secret_ and forty-three alphanumerics.
		// The ntn_ token is the other Notion credential and is already detected.
		regex:       regexp.MustCompile(`\bsecret_[A-Za-z0-9]{43}\b`),
		typeName:    "notion_integration_secret",
		severity:    "critical",
		description: "Notion integration secret",
		validator:   validNotionIntegrationSecret,
	},
	{
		// Zapier's catch-hook: the URL carries the capability, so the whole URL
		// is the finding. The path is two segments — the hook id and the key.
		regex:       regexp.MustCompile(`https://hooks\.zapier\.com/hooks/catch/[A-Za-z0-9]{10,}/[A-Za-z0-9]{10,}`),
		typeName:    "zapier_catch_hook",
		severity:    "high",
		description: "Zapier catch-hook URL (the URL is the credential)",
		validator:   validZapierCatchHook,
	},
	{
		// Figma's personal access token: figd_ and forty characters. The
		// prefix is exclusive, so the keyword is not needed.
		regex:       regexp.MustCompile(`\bfigd_[A-Za-z0-9_\-]{40}\b`),
		typeName:    "figma_personal_access_token",
		severity:    "high",
		description: "Figma personal access token",
		validator:   validFigmaPAT,
	},
	{
		// Clerk's secret key: sk_live_ or sk_test_ and twenty characters or
		// more. The publishable key (pk_) is public by design and is not
		// reported.
		regex:       regexp.MustCompile(`\bsk_(?:live|test)_[A-Za-z0-9_\-]{20,}\b`),
		typeName:    "clerk_secret_key",
		severity:    "critical",
		description: "Clerk secret key",
		validator:   validClerkSecretKey,
	},
	{
		// PostHog's personal API key: phx_ and at least twenty alphanumerics.
		// The prefix is exclusive, so the keyword is not needed; the endpoint
		// still needs the cloud region, which the context facet supplies.
		regex:       regexp.MustCompile(`\bphx_[A-Za-z0-9]{20,64}\b`),
		typeName:    "posthog_api_key",
		severity:    "high",
		description: "PostHog personal API key",
		validator:   validPostHogKey,
	},
	{
		// Grafana's service-account token: glsa_ and at least sixteen
		// base64url-safe characters. The prefix is exclusive; the stack host
		// is context, not part of the value.
		regex:       regexp.MustCompile(`\bglsa_[A-Za-z0-9_\-]{16,80}\b`),
		typeName:    "grafana_service_account_token",
		severity:    "high",
		description: "Grafana service-account token",
		validator:   validGrafanaToken,
	},
}

// mondayPatterns are the keyword-anchored families whose value has no shape
// of its own. Monday's token is a JWT, so the shape says "a JWT" and only the
// keyword says "a Monday token".
var mondayPatterns = []pattern{
	{
		// Monday.com's API token: a JWT the source names as Monday's.
		regex:       regexp.MustCompile(`(?i)monday[_-]?(?:api[_-]?)?(?:token|pat|key)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-\.=]{40,})["']?`),
		typeName:    "monday_api_token",
		severity:    "critical",
		description: "Monday.com API token",
		validator:   validMondayToken,
	},
}

// validSupabaseProjectKey checks the prefix and the forty lowercase hex.
func validSupabaseProjectKey(v string) bool {
	return len(v) == 44 && strings.HasPrefix(v, "sbp_") && isLowerHex(v[4:])
}

// validNotionIntegrationSecret checks the prefix and the forty-three
// alphanumerics.
func validNotionIntegrationSecret(v string) bool {
	const prefix = "secret_"
	if len(v) != len(prefix)+43 || !strings.HasPrefix(v, prefix) {
		return false
	}
	for i := len(prefix); i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// validFigmaPAT checks the prefix and the forty characters.
func validFigmaPAT(v string) bool {
	const prefix = "figd_"
	if len(v) != len(prefix)+40 || !strings.HasPrefix(v, prefix) {
		return false
	}
	for i := len(prefix); i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validPostHogKey checks the phx_ prefix and the remaining alphanumerics.
func validPostHogKey(v string) bool {
	const prefix = "phx_"
	if !strings.HasPrefix(v, prefix) {
		return false
	}
	rest := v[len(prefix):]
	return len(rest) >= 20 && len(rest) <= 64 && isAlphanumeric(rest)
}

// validGrafanaToken checks the glsa_ prefix and the base64url-safe body.
func validGrafanaToken(v string) bool {
	const prefix = "glsa_"
	if !strings.HasPrefix(v, prefix) {
		return false
	}
	rest := v[len(prefix):]
	if len(rest) < 16 || len(rest) > 80 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validClerkSecretKey checks the prefix and the body Clerk issues.
//
// Clerk's secret key and Stripe's secret key share the sk_live_/sk_test_
// prefix, so the shape has to tell them apart: Stripe issues 24 or more
// alphanumerics with no dash or underscore, while Clerk's body is 20
// characters or more and may carry either. A value that is a valid Stripe key
// is not claimed here, so it still reaches Stripe's own rule.
func validClerkSecretKey(v string) bool {
	const live, test = "sk_live_", "sk_test_"
	var body string
	switch {
	case strings.HasPrefix(v, live):
		body = v[len(live):]
	case strings.HasPrefix(v, test):
		body = v[len(test):]
	default:
		return false
	}
	if len(body) < 20 {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '_' && c != '-' {
			return false
		}
	}
	// A body Stripe would have issued is Stripe's.
	return !(len(body) >= 24 && isAlphanumeric(body))
}

// validZapierCatchHook checks the host, the two path segments and the scheme.
// The hook's own host is the only one that may appear: a crafted value must
// not be able to aim the finding at another address.
func validZapierCatchHook(v string) bool {
	const prefix = "https://hooks.zapier.com/hooks/catch/"
	if !strings.HasPrefix(v, prefix) {
		return false
	}
	parts := strings.Split(v[len(prefix):], "/")
	if len(parts) != 2 {
		return false
	}
	for _, p := range parts {
		if len(p) < 10 {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') {
				return false
			}
		}
	}
	return true
}

// validMondayToken checks that the value is a JWT: three dot-separated
// segments, the first two base64url headers.
func validMondayToken(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts[:2] {
		if len(p) < 10 {
			return false
		}
	}
	return len(parts[2]) >= 20
}

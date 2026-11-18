package secrets

import (
	"regexp"
	"strings"
)

// The long tail of provider credentials.
//
// The registry in secrets.go carries the providers whose formats are
// exclusive to the credential — a prefix nobody else uses, so the shape is
// the signal. This file carries the two other shapes: a provider whose name
// sits next to a value of *that provider's* length, and the generic key
// material that has no provider at all.
//
// The shapes here come from three public catalogues — GitHub's
// secret-scanning partner patterns, the gitleaks rules, and the 2026
// Intruder study of what actually ships in JavaScript bundles (42,000+ tokens
// across 334 types). Every one of them ships with a validator, a bench row
// and a pinned test: a detector without a bench row is a detector nobody has
// tried to break.
//
// Two shapes from the research are deliberately absent. The Zapier catch-hook
// and the Azure DevOps personal access token are the two classes the study
// found that no public catalogue covers, so there is no pinned format for
// them, and a shape-only match on an unpinned shape is a false-positive
// generator. They wait for a real sample.

var extendedPatterns = []pattern{
	{
		// Linear's personal API key: the whole Linear instance — every issue,
		// every project, every roadmap. The prefix is exclusive.
		regex:       regexp.MustCompile(`\blin_api_[A-Za-z0-9]{40}\b`),
		typeName:    "linear_api_key",
		severity:    "critical",
		description: "Linear API key",
		validator:   validLinearAPIKey,
	},
	{
		// Linear's client secret: 32 lowercase hex, next to the word Linear.
		// The word alone is too common to claim a value, so the provider's own
		// length rule does the work.
		regex:       regexp.MustCompile(`(?i)linear["']?\s*[:=]\s*["']?([a-f0-9]{32})["']?`),
		typeName:    "linear_client_secret",
		severity:    "critical",
		description: "Linear client secret",
		validator:   validLinearClientSecret,
	},
	{
		// GitHub's fine-grained personal access token. The classic ghp_ form
		// is already claimed; this is the newer shape and it is a different
		// permission set.
		regex:       regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,255}\b`),
		typeName:    "github_fine_grained_pat",
		severity:    "critical",
		description: "GitHub fine-grained personal access token",
		validator:   validGitHubFineGrainedPAT,
	},
	{
		// GitLab's routable personal access token: the glpat- form plus the
		// routable suffix. The suffix is what makes it a routing token rather
		// than a plain PAT.
		regex:       regexp.MustCompile(`\bglpat-[0-9a-zA-Z_\-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b`),
		typeName:    "gitlab_routable_pat",
		severity:    "critical",
		description: "GitLab routable personal access token",
		validator:   validGitLabRoutablePAT,
	},
	{
		// A Bitbucket client id on its own is a public identifier; the
		// client secret is the credential. Both are reported because a client
		// id next to a secret is what names the pair.
		regex:       regexp.MustCompile(`(?i)bitbucket["']?\s*[:=]\s*["']?([a-z0-9]{32})["']?`),
		typeName:    "bitbucket_client_id",
		severity:    "low",
		description: "Bitbucket OAuth client id (public identifier)",
		validator:   validBitbucketClientID,
	},
	{
		regex:       regexp.MustCompile(`(?i)bitbucket["']?\s*[:=]\s*["']?([a-z0-9=_\-]{64})["']?`),
		typeName:    "bitbucket_client_secret",
		severity:    "critical",
		description: "Bitbucket OAuth client secret",
		validator:   validBitbucketClientSecret,
	},
	{
		// Atlassian's API token: the ATATT3 form. It carries the whole
		// organisation — Jira, Confluence, and the admin API.
		regex:       regexp.MustCompile(`\bATATT3[A-Za-z0-9_\-=]{150,200}\b`),
		typeName:    "atlassian_api_token",
		severity:    "critical",
		description: "Atlassian API token",
		validator:   validAtlassianAPIToken,
	},
	{
		// Notion's integration token: 11 digits, 32 alphanumerics, 3 more.
		regex:       regexp.MustCompile(`\bntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3}\b`),
		typeName:    "notion_api_token",
		severity:    "critical",
		description: "Notion integration token",
		validator:   validNotionAPIToken,
	},
	{
		// Mailchimp's key: 32 hex, then the data-centre suffix. The suffix is
		// what makes it a Mailchimp key and not a hash.
		regex:       regexp.MustCompile(`(?i)mailchimp["']?\s*[:=]\s*["']?([a-f0-9]{32}-us\d\d)["']?`),
		typeName:    "mailchimp_api_key",
		severity:    "critical",
		description: "Mailchimp API key",
		validator:   validMailchimpAPIKey,
	},
	{
		// Intercom's access token: 60 characters.
		regex:       regexp.MustCompile(`(?i)intercom["']?\s*[:=]\s*["']?([a-z0-9=_\-]{60})["']?`),
		typeName:    "intercom_api_key",
		severity:    "critical",
		description: "Intercom access token",
		validator:   validIntercomAPIKey,
	},
	{
		// HubSpot's key is a UUID — a shape with no entropy of its own, so
		// the provider's name has to be next to it.
		regex:       regexp.MustCompile(`(?i)hubspot["']?\s*[:=]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']?`),
		typeName:    "hubspot_api_key",
		severity:    "critical",
		description: "HubSpot API key",
		validator:   validHubSpotAPIKey,
	},
	{
		// Datadog's access token: 40 lowercase alphanumerics. The API key is a
		// 32-hex public identifier; the access token is the credential.
		regex:       regexp.MustCompile(`(?i)datadog["']?\s*[:=]\s*["']?([a-z0-9]{40})["']?`),
		typeName:    "datadog_access_token",
		severity:    "critical",
		description: "Datadog access token",
		validator:   validDatadogAccessToken,
	},
	{
		// A Microsoft Teams incoming webhook. The URL is the posting
		// capability itself, exactly like Slack's and Discord's. It cannot be
		// verified read-only — a webhook answers a GET with an error whether
		// or not it is live — so the severity says "exposed", not "verified".
		regex:       regexp.MustCompile(`https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}@[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}`),
		typeName:    "microsoft_teams_webhook",
		severity:    "high",
		description: "Microsoft Teams incoming webhook (posting capability)",
		validator:   validMicrosoftTeamsWebhook,
	},
	{
		// An age encryption key: a recipient's private key, 58 base32
		// characters after the version tag.
		regex:       regexp.MustCompile(`\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b`),
		typeName:    "age_secret_key",
		severity:    "critical",
		description: "age encryption secret key",
		validator:   validAgeSecretKey,
	},
	{
		// HTTP Basic credentials in a request header. The value is base64 of
		// user:password, so the finding names the shape rather than a
		// provider.
		regex:       regexp.MustCompile(`(?i)authorization\s*:\s*["']?basic\s+([A-Za-z0-9+/]{16,}={0,2})`),
		typeName:    "http_basic_auth_header",
		severity:    "high",
		description: "HTTP Basic authentication header",
		validator:   validHTTPBasicAuth,
	},
	{
		// An npm registry token in a .npmrc. The prefix says npm; the
		// _authToken line says where it is.
		regex:       regexp.MustCompile(`_authToken\s*=\s*(npm_[A-Za-z0-9]{36})\b`),
		typeName:    "npmrc_auth_token",
		severity:    "critical",
		description: "npm registry token in a .npmrc",
		validator:   validNPMRCAuthToken,
	},
	{
		// A Google OAuth2 access token: an opaque string under the ya29.
		// prefix. The prefix is exclusive to Google-issued tokens, so the
		// shape alone is the signal; the tokeninfo endpoint verifies it.
		regex:       regexp.MustCompile(`\bya29\.[A-Za-z0-9._\-]{20,200}`),
		typeName:    "google_oauth_token",
		severity:    "high",
		description: "Google OAuth2 access token",
		validator:   validGoogleOAuthToken,
	},
}

// entropyPattern is the unnamed-credential family, and it is the last entry
// in the registry: a long quoted string with enough entropy to be a key. It
// has to run last, so a specific pattern gets first claim on a value.
var entropyPattern = pattern{
	regex:       regexp.MustCompile(`["']([A-Za-z0-9+/_\-]{20,})["']`),
	typeName:    "high_entropy_string",
	severity:    "low",
	description: "High-entropy string (unverified)",
	validator:   validateHighEntropy,
	generic:     true,
}

// The validators re-check the shape the way the existing ones do: the regex
// finds a candidate, the validator decides whether it is the credential.

func validLinearAPIKey(v string) bool {
	return len(v) == 48 && strings.HasPrefix(v, "lin_api_")
}

func validLinearClientSecret(v string) bool {
	if len(v) != 32 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validGitHubFineGrainedPAT(v string) bool {
	return len(v) > 27 && len(v) <= 262 && strings.HasPrefix(v, "github_pat_")
}

func validGitLabRoutablePAT(v string) bool {
	if !strings.HasPrefix(v, "glpat-") {
		return false
	}
	dot := strings.Index(v, ".")
	if dot < 0 || len(v)-dot-1 != 9 {
		return false
	}
	return true
}

func validBitbucketClientID(v string) bool {
	if len(v) != 32 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

func validBitbucketClientSecret(v string) bool {
	if len(v) != 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
			c != '_' && c != '-' && c != '=' {
			return false
		}
	}
	return true
}

func validAtlassianAPIToken(v string) bool {
	return len(v) >= 155 && len(v) <= 205 && strings.HasPrefix(v, "ATATT3")
}

func validNotionAPIToken(v string) bool {
	if !strings.HasPrefix(v, "ntn_") {
		return false
	}
	body := v[4:]
	if len(body) != 46 {
		return false
	}
	for i := 0; i < 11; i++ {
		if body[i] < '0' || body[i] > '9' {
			return false
		}
	}
	return true
}

func validMailchimpAPIKey(v string) bool {
	if len(v) != 37 {
		return false
	}
	for i := 0; i < 32; i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return strings.HasPrefix(v[32:], "-us")
}

func validIntercomAPIKey(v string) bool {
	if len(v) != 60 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '_' && c != '-' && c != '=' {
			return false
		}
	}
	return true
}

func validHubSpotAPIKey(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') && c != '-' {
			return false
		}
	}
	return v[8] == '-' && v[13] == '-' && v[18] == '-' && v[23] == '-'
}

func validDatadogAccessToken(v string) bool {
	if len(v) != 40 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

func validMicrosoftTeamsWebhook(v string) bool {
	return strings.HasPrefix(v, "https://") && strings.Contains(v, ".webhook.office.com/webhookb2/") &&
		strings.Contains(v, "/IncomingWebhook/")
}

func validAgeSecretKey(v string) bool {
	if len(v) != 74 || !strings.HasPrefix(v, "AGE-SECRET-KEY-1") {
		return false
	}
	for i := len("AGE-SECRET-KEY-1"); i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

func validHTTPBasicAuth(v string) bool {
	if len(v) < 16 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '+' && c != '/' && c != '=' {
			return false
		}
	}
	return true
}

func validNPMRCAuthToken(v string) bool {
	return len(v) == 40 && strings.HasPrefix(v, "npm_")
}

func validGoogleOAuthToken(v string) bool {
	rest, ok := strings.CutPrefix(v, "ya29.")
	if !ok || len(rest) < 20 || len(rest) > 200 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
			c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

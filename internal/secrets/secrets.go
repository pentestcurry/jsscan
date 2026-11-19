package secrets

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

const (
	maxLineLength = 4096 // hard limit per-line to prevent OOM on minified JS

	// Generic entropy detection. A quoted string at least this long carrying at
	// least this much Shannon entropy is reported even when nothing labels it as a
	// credential — the only way to catch a key whose variable name minification
	// destroyed, or an internal token no provider prefix describes.
	entropyMinLength      = 20
	entropyThreshold      = 4.2
	maxEntropyHitsPerBody = 50 // keep the highest-entropy N per body

	// Escape hatches for the context tier.
	//
	// entropyWordEscape: a value carrying this much entropy is kept even when a common
	// word appears inside it — genuine random material almost never spells a dictionary
	// word across 50+ characters, but "test"-stuffed sample strings sit well below it.
	entropyWordEscape = 5.0
	// cfgEntropyFloor: a config-like source (filename says env/config/settings/…) is
	// scanned with a lower entropy floor, since that is where weaker-but-real
	// credentials live and nothing else on such a file is worth reading anyway.
	cfgEntropyFloor = 3.5
)

// commonWordList is the SecretBench "has_words" test distilled: words that appear,
// tokenised, in the placeholder/sample strings people put where a key belongs. A
// candidate that tokenises to one of these (length 4+) is treated as junk unless its
// entropy clears entropyWordEscape.
const commonWordList = `account alerts always appear application asset Bucket changeme client code complete compute connection console content continue cookie credential credential database default deleted demo develop enable entire establish environment expired example fail folder format function global headers hidden include invalid item localhost location message missing module network object option outdated password placeholder please private prompt public replace request required response result sample schema schema search secret security service setting signin simple site stack standard status string table temporary test testing timeout token under update usage user value variable version word`

var commonWordSet = func() map[string]bool {
	set := make(map[string]bool)
	for _, w := range strings.Fields(commonWordList) {
		set[w] = true
	}
	return set
}()

const (
	// Base64 unwrapping. Runtime config is often shipped as a blob and decoded with atob() at
	// load time, which leaves every pattern here blind to it. The blob has to be long enough to
	// carry something, and the decoded result has to read as text.
	maxDecodedBlobsPerBody = 50
)

type Secret struct {
	Type        string  `json:"type"`
	Value       string  `json:"value"`
	Context     string  `json:"context,omitempty"`
	SourceURL   string  `json:"source_url"`
	LineNumber  int     `json:"line_number,omitempty"`
	Severity    string  `json:"severity"`
	Description string  `json:"description"`
	Entropy     float64 `json:"entropy,omitempty"`
	Confidence  string  `json:"confidence,omitempty"`
	// Label is the name the value is bound to in the source: `apiKey`,
	// `chunkHash`. It is evidence, not a verdict — the name says what the
	// value is called, and the triage rules decide what that means. It comes
	// from the original source, because a minified bundle has no names.
	Label string `json:"label,omitempty"`
}

// pattern is one detector: a shape, the type it is reported as, and the
// extra checks that decide whether a candidate is really the credential.
type pattern struct {
	regex       *regexp.Regexp
	typeName    string
	severity    string
	description string
	validator   func(string) bool
	// excludeContext, when set, is matched against the ~80 bytes preceding a hit and
	// suppresses it. An AWS presigned URL carries a real access key *id* — an
	// identifier, not the secret (the signature is) — so those are not long-lived keys.
	excludeContext *regexp.Regexp
	// bodyCheck, when set, receives the text following a hit (plus a one-line
	// lookahead, because chunks are scanned a line at a time) and can reject it on
	// grounds RE2 cannot express: "this PEM header has no key body" needs a
	// backreference RE2 does not have.
	bodyCheck func(string) bool
	// generic marks a detector that fires on shape rather than on a keyword next to
	// the value. Generic entries run last, so a value that a specific pattern has
	// already named is not also reported as an unnamed high-entropy string.
	generic bool
	// claimless marks a supplemental detector (env-fallback defaults, static keys
	// passed to signing calls, keyword-adjacent literals) whose only job is to catch
	// values no pattern above named. Claimed values keep their specific type.
	claimless bool
}

// patterns is the whole registry, in the order that decides who claims a
// value: the specific detectors first — the long tail (patterns.go) before
// the originals, so a routable GitLab token is not reported as a plain one —
// then the supplemental claimless detectors, and the generic entropy family
// last, so a value a specific pattern claimed is not also reported as an
// unnamed string.
var preCorePatterns = append(append(append(append(append(append(append(extendedPatterns, aiPatterns...), providerPatterns...), providerPatterns2...), mondayPatterns...), keywordPatterns...), wave9Patterns...), azurePatterns...)
var patterns = append(append(preCorePatterns, corePatterns...), entropyPattern)

var corePatterns = []pattern{
	{
		// Google OAuth client secrets ship in the login code of SPA bundles — the
		// same class as the Crowdin client_secret this tool found in the wild. The
		// prefix is exclusive to the credential, so a bare shape is safe to claim;
		// the validator re-checks the always-uppercase prefix.
		regex:       regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_\-]{20,60}\b`),
		typeName:    "google_oauth_client_secret",
		severity:    "critical",
		description: "Google OAuth client secret",
		validator:   validGoogleOAuthClientSecret,
	},
	{
		// Socket Mode app-level token: the one Slack credential the xox family does
		// not cover, and it authenticates as the app itself.
		regex:       regexp.MustCompile(`\bxapp-[0-9]-[A-Z0-9]{9,14}-[0-9]{10,16}-[a-zA-Z0-9]{32,70}\b`),
		typeName:    "slack_app_token",
		severity:    "critical",
		description: "Slack app-level token (Socket Mode)",
		validator:   validSlackAppToken,
	},
	{
		// A Telegram bot token is the whole bot: message history, sending as the
		// bot, file downloads. Segment checks make "12345678:AA…" collisions with
		// prose impossible.
		regex:       regexp.MustCompile(`\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}\b`),
		typeName:    "telegram_bot_token",
		severity:    "critical",
		description: "Telegram bot token",
		validator:   validTelegramBotToken,
	},
	{
		// A Discord webhook URL carries the posting capability itself. Slack's is
		// already high for exactly this reason; Discord's ships in front-end configs
		// just as often.
		regex:       regexp.MustCompile(`https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api(?:/v[0-9]+)?/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,120}`),
		typeName:    "discord_webhook_url",
		severity:    "high",
		description: "Discord webhook URL (posting capability)",
		validator:   validDiscordWebhookURL,
	},
	{
		// Mapbox secret tokens are the private sibling of the public pk. tokens that
		// ship in bundles on purpose: account-level access except billing. The
		// sk.eyJ literal is the only reliable tell.
		regex:       regexp.MustCompile(`\bsk\.eyJ[A-Za-z0-9_\-]{40,}\.[A-Za-z0-9_\-]{10,}\b`),
		typeName:    "mapbox_secret_token",
		severity:    "critical",
		description: "Mapbox secret token",
		validator:   validMapboxSecretToken,
	},
	{
		// Hugging Face user token: model and dataset access, billed against the
		// account's quota. Fixed-length random body after hf_.
		regex:       regexp.MustCompile(`\bhf_[A-Za-z0-9]{34}\b`),
		typeName:    "huggingface_token",
		severity:    "high",
		description: "Hugging Face token",
		validator:   validHuggingFaceToken,
	},
	{
		// Hugging Face organization token: a separate credential with the
		// organization's scope. The body is 34 lowercase letters.
		regex:       regexp.MustCompile(`\bapi_org_[a-z]{34}\b`),
		typeName:    "huggingface_org_token",
		severity:    "high",
		description: "Hugging Face organization token",
		validator:   validHuggingFaceOrgToken,
	},
	{
		// Razorpay names its API secret key_secret (24-char base62, no prefix). The
		// generic secret keywords only catch the transposed "secret_key" spelling,
		// so without this the value stayed unnamed; the validator keeps the length
		// constraint and rejects identifier shapes.
		regex:       regexp.MustCompile(`(?i)\bkey[_-]?secret["']?\s*[:=]\s*["']?([A-Za-z0-9]{24})["']?`),
		typeName:    "razorpay_key_secret",
		severity:    "critical",
		description: "Razorpay key secret",
		validator:   validRazorpayKeySecret,
	},
	{
		// Sentry auth tokens reach further than the DSN the tool already reports:
		// release management and org-wide project access.
		regex:       regexp.MustCompile(`\bsntr(?:ys|yu)_[A-Za-z0-9_+=./\-]{40,}`),
		typeName:    "sentry_auth_token",
		severity:    "high",
		description: "Sentry auth token",
		validator:   validSentryAuthToken,
	},
	{
		// Brevo API/SMTP keys: "<xkeysib|xsmtpsib>-<64 hex>-<16 alnum>". Mail-send
		// capability against the account's sending reputation.
		regex:       regexp.MustCompile(`\bx(?:keysib|smtpsib)-[0-9a-fA-F]{64}-[A-Za-z0-9]{16}\b`),
		typeName:    "brevo_api_key",
		severity:    "high",
		description: "Brevo API key",
		validator:   validBrevoKey,
	},
	{
		// Resend API keys: "re_" plus a random body. The body rules — bounded
		// alphanumeric with at least one digit and one letter — keep identifiers
		// such as "re_ComponentDidMountHandler" out of the high list.
		regex:       regexp.MustCompile(`\bre_[A-Za-z0-9]{24,80}\b`),
		typeName:    "resend_token",
		severity:    "high",
		description: "Resend API key",
		validator:   validResendToken,
	},
	{
		regex:       regexp.MustCompile(`(?i)(?:api[_-]?key|apikey|api_key)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{20,})["']?`),
		typeName:    "api_key",
		severity:    "high",
		description: "Generic API key",
	},
	{
		regex:       regexp.MustCompile(`(?i)(?:secret[_-]?key|secret_key|secret)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{20,})["']?`),
		typeName:    "secret_key",
		severity:    "critical",
		description: "Secret key / signing key",
	},
	{
		// (?i) applies to the whole pattern in Go, so [A-Z0-9] would otherwise
		// accept lowercase too — "AKiAdEDZ0MWQnPO8AKhU" was captured as a
		// "valid" access key ID. The validator re-checks the true shape even
		// when the regex matched relaxed text.
		regex:       regexp.MustCompile(`(?i)aws[_-]?access[_-]?key[_-]?id["']?\s*[:=]\s*["']?([A-Z0-9]{20})["']?`),
		typeName:    "aws_access_key_id",
		severity:    "critical",
		description: "AWS Access Key ID",
		validator:   validAWSAccessKeyID,
	},
	{
		regex:       regexp.MustCompile(`(?i)aws[_-]?secret[_-]?access[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9/+=]{40})["']?`),
		typeName:    "aws_secret_access_key",
		severity:    "critical",
		description: "AWS Secret Access Key",
	},
	{
		// Case-sensitive deliberately, with a scar: the value is letters and digits only, so a
		// case-insensitive match reported random characters *inside base64 blobs* as live AWS
		// key IDs — identifier shapes change meaning when they can sit inside encoded data.
		// Real AWS access key IDs are AKIA followed by sixteen uppercase characters.
		regex:          regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		typeName:       "aws_access_key_id",
		severity:       "critical",
		description:    "AWS Access Key ID (bare)",
		excludeContext: presignedAWSCredentialRe,
	},
	{
		regex:       regexp.MustCompile(`(?i)eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}`),
		typeName:    "jwt",
		severity:    "high",
		description: "JSON Web Token",
		validator:   validateJWT,
	},
	{
		regex:       regexp.MustCompile(`(?i)(?:authorization|auth[_-]?token|bearer[_-]?token)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\.=]{20,})["']?`),
		typeName:    "auth_token",
		severity:    "high",
		description: "Authorization / Bearer token",
	},
	{
		regex:       regexp.MustCompile(`(?i)(?:access[_-]?token|accesstoken)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\.]{20,})["']?`),
		typeName:    "access_token",
		severity:    "high",
		description: "OAuth access token",
	},
	{
		regex:       regexp.MustCompile(`(?i)(?:refresh[_-]?token|refreshtoken)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\.]{20,})["']?`),
		typeName:    "refresh_token",
		severity:    "high",
		description: "OAuth refresh token",
	},
	{
		regex:       regexp.MustCompile(`(?i)(?:client[_-]?secret|client_secret)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{20,})["']?`),
		typeName:    "client_secret",
		severity:    "critical",
		description: "OAuth client secret",
	},
	{
		regex:       regexp.MustCompile(`(?i)(?:private[_-]?key|private_key)["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\/\+=]{40,})["']?`),
		typeName:    "private_key",
		severity:    "critical",
		description: "Private key (base64/PEM)",
	},
	{
		regex:       regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`),
		typeName:    "private_key_pem",
		severity:    "critical",
		description: "Private key (PEM format)",
		bodyCheck:   hasPEMBody,
	},
	{
		// Real Slack tokens always carry the xox[abprs]- prefix; the earlier
		// "slack-…" alternative matched blog slugs and support-article paths
		// ("slack-bot-building-on-top-of-urban-commuters") as tokens — a
		// 100% false-positive class on content-heavy sites (audit 2026-10-18).
		regex:       regexp.MustCompile(`(?i)xox[baprs]-[a-zA-Z0-9-]{10,}`),
		typeName:    "slack_token",
		severity:    "high",
		description: "Slack token",
	},
	{
		// Case-sensitive deliberately: the (?i) flag let "gHR_I…" inside a
		// support-forum string register as a token. Real GitHub tokens are
		// lowercase-prefixed (ghp_, gho_, ghu_, ghs_, ghr_).
		regex:       regexp.MustCompile(`gh[pousr]_[a-zA-Z0-9_]{36,}`),
		typeName:    "github_token",
		severity:    "critical",
		description: "GitHub token",
	},
	{
		regex:       regexp.MustCompile(`(?i)glpat-[a-zA-Z0-9_\-]{20,}`),
		typeName:    "gitlab_token",
		severity:    "critical",
		description: "GitLab personal access token",
	},
	{
		regex:       regexp.MustCompile(`(?i)sk_live_[a-zA-Z0-9]{24,}`),
		typeName:    "stripe_secret_key",
		severity:    "critical",
		description: "Stripe secret key (live)",
	},
	{
		regex:       regexp.MustCompile(`(?i)sk_test_[a-zA-Z0-9]{24,}`),
		typeName:    "stripe_secret_key_test",
		severity:    "medium",
		description: "Stripe secret key (test)",
	},
	{
		regex:       regexp.MustCompile(`(?i)pk_live_[a-zA-Z0-9]{24,}`),
		typeName:    "stripe_publishable_key",
		severity:    "low",
		description: "Stripe publishable key (live)",
	},
	{
		regex:       regexp.MustCompile(`(?i)pk_test_[a-zA-Z0-9]{24,}`),
		typeName:    "stripe_publishable_key_test",
		severity:    "low",
		description: "Stripe publishable key (test)",
	},
	{
		regex:       regexp.MustCompile(`(?i)sq0atp-[a-zA-Z0-9_\-]{22,}`),
		typeName:    "square_access_token",
		severity:    "critical",
		description: "Square access token",
	},
	{
		regex:       regexp.MustCompile(`(?i)twilio[_-]?account[_-]?sid["']?\s*[:=]\s*["']?(AC[a-zA-Z0-9]{32})["']?`),
		typeName:    "twilio_account_sid",
		severity:    "high",
		description: "Twilio Account SID",
	},
	{
		regex:       regexp.MustCompile(`(?i)twilio[_-]?auth[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9]{32})["']?`),
		typeName:    "twilio_auth_token",
		severity:    "critical",
		description: "Twilio Auth Token",
	},
	{
		regex:       regexp.MustCompile(`(?i)sendgrid[_-]?api[_-]?key["']?\s*[:=]\s*["']?(SG\.[a-zA-Z0-9_\-]{20,}\.[a-zA-Z0-9_\-]{20,})["']?`),
		typeName:    "sendgrid_api_key",
		severity:    "critical",
		description: "SendGrid API key",
	},
	{
		regex:       regexp.MustCompile(`(?i)mailgun[_-]?api[_-]?key["']?\s*[:=]\s*["']?(key-[a-zA-Z0-9]{32})["']?`),
		typeName:    "mailgun_api_key",
		severity:    "critical",
		description: "Mailgun API key",
	},
	{
		regex:       regexp.MustCompile(`(?i)mandrill[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{32})["']?`),
		typeName:    "mandrill_api_key",
		severity:    "critical",
		description: "Mandrill API key",
	},
	{
		regex:       regexp.MustCompile(`(?i)firebase[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?`),
		typeName:    "firebase_api_key",
		severity:    "medium",
		description: "Firebase API key",
	},
	{
		// The impact value, not the web API key: a readable database URL is what
		// makes a Firebase project a finding. The trailing boundary keeps a longer
		// host from being reported as the provider domain.
		regex:       regexp.MustCompile(`(https://[a-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app))(?:[/"'\s]|$)`),
		typeName:    "firebase_database_url",
		severity:    "high",
		description: "Firebase Realtime Database URL",
		validator:   validFirebaseDatabaseURL,
	},
	{
		regex:       regexp.MustCompile(`(?i)google[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?`),
		typeName:    "google_api_key",
		severity:    "medium",
		description: "Google API key",
	},
	{
		regex:       regexp.MustCompile(`(?i)youtube[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?`),
		typeName:    "youtube_api_key",
		severity:    "medium",
		description: "YouTube API key",
	},
	{
		regex:       regexp.MustCompile(`(?i)maps[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?`),
		typeName:    "google_maps_api_key",
		severity:    "medium",
		description: "Google Maps API key",
	},
	{
		regex:       regexp.MustCompile(`(?i)recaptcha[_-]?secret["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?`),
		typeName:    "recaptcha_secret",
		severity:    "critical",
		description: "reCAPTCHA secret key",
	},
	{
		regex:       regexp.MustCompile(`(?i)discord[_-]?bot[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{50,})["']?`),
		typeName:    "discord_bot_token",
		severity:    "critical",
		description: "Discord bot token",
	},
	{
		regex:       regexp.MustCompile(`(?i)bot[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{50,})["']?`),
		typeName:    "bot_token",
		severity:    "high",
		description: "Generic bot token",
	},
	{
		regex:       regexp.MustCompile(`(?i)heroku[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?`),
		typeName:    "heroku_api_key",
		severity:    "critical",
		description: "Heroku API key",
	},
	{
		regex:       regexp.MustCompile(`(?i)digitalocean[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{40,})["']?`),
		typeName:    "digitalocean_token",
		severity:    "critical",
		description: "DigitalOcean token",
	},
	{
		regex:       regexp.MustCompile(`(?i)cloudflare[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?`),
		typeName:    "cloudflare_api_key",
		severity:    "critical",
		description: "Cloudflare API key",
	},
	{
		// A Cloudflare API *token* (the scoped credential the dashboard
		// issues), distinct from the account's global API key: the token
		// verifies through the purpose-built /user/tokens/verify route.
		regex:       regexp.MustCompile(`(?i)cloudflare[_-]?api[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?`),
		typeName:    "cloudflare_api_token",
		severity:    "critical",
		description: "Cloudflare API token",
		validator:   validCloudflareAPIToken,
	},
	{
		regex:       regexp.MustCompile(`(?i)cloudflare[_-]?zone[_-]?id["']?\s*[:=]\s*["']?([a-zA-Z0-9]{32})["']?`),
		typeName:    "cloudflare_zone_id",
		severity:    "medium",
		description: "Cloudflare Zone ID",
	},
	{
		regex:       regexp.MustCompile(`(?i)datadog[_-]?api[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9]{32})["']?`),
		typeName:    "datadog_api_key",
		severity:    "critical",
		description: "Datadog API key",
	},
	{
		regex:       regexp.MustCompile(`(?i)newrelic[_-]?license[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9]{40})["']?`),
		typeName:    "newrelic_license_key",
		severity:    "critical",
		description: "New Relic license key",
	},
	{
		regex:       regexp.MustCompile(`(?i)PagerDuty[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{30,})["']?`),
		typeName:    "pagerduty_token",
		severity:    "critical",
		description: "PagerDuty token",
	},
	{
		regex:       regexp.MustCompile(`(?i)vault[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-]{20,})["']?`),
		typeName:    "vault_token",
		severity:    "critical",
		description: "HashiCorp Vault token",
	},
	{
		regex:       regexp.MustCompile(`(?i)kubernetes[_-]?service[_-]?account[_-]?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\.]{20,})["']?`),
		typeName:    "k8s_sa_token",
		severity:    "critical",
		description: "Kubernetes service account token",
	},
	{
		regex:       regexp.MustCompile(`(?i)ssh[_-]?private[_-]?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_\-\/\+=]{100,})["']?`),
		typeName:    "ssh_private_key",
		severity:    "critical",
		description: "SSH private key (base64)",
	},
	{
		regex:       regexp.MustCompile(`(?i)-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----`),
		typeName:    "ssh_private_key_pem",
		bodyCheck:   hasPEMBody,
		severity:    "critical",
		description: "SSH private key (PEM)",
	},
	{
		regex:       regexp.MustCompile(`(?i)password["']?\s*[:=]\s*["']([^"']{8,})["']`),
		typeName:    "password",
		severity:    "medium",
		description: "Hardcoded password",
		validator:   validPasswordValue,
	},
	{
		regex:       regexp.MustCompile(`(?i)passwd["']?\s*[:=]\s*["']([^"']{8,})["']`),
		typeName:    "password",
		severity:    "medium",
		description: "Hardcoded password (passwd)",
		validator:   validPasswordValue,
	},
	{
		regex:       regexp.MustCompile(`(?i)db[_-]?password["']?\s*[:=]\s*["']([^"']{8,})["']`),
		typeName:    "db_password",
		severity:    "high",
		description: "Database password",
		validator:   validPasswordValue,
	},
	{
		regex:       regexp.MustCompile(`(?i)database[_-]?password["']?\s*[:=]\s*["']([^"']{8,})["']`),
		typeName:    "db_password",
		severity:    "high",
		description: "Database password",
		validator:   validPasswordValue,
	},
	{
		regex:       regexp.MustCompile(`(?i)jdbc:[^"']*password=[^"']{8,}`),
		typeName:    "jdbc_password",
		severity:    "high",
		description: "JDBC connection string with password",
	},
	{
		regex:       regexp.MustCompile(`(?i)mongodb://[^:]+:([^@]{8,})@`),
		typeName:    "mongodb_password",
		severity:    "high",
		description: "MongoDB connection string with password",
	},
	{
		regex:       regexp.MustCompile(`(?i)redis://[^:]+:([^@]{8,})@`),
		typeName:    "redis_password",
		severity:    "high",
		description: "Redis connection string with password",
	},
	{
		regex:       regexp.MustCompile(`(?i)postgres(?:ql)?://[^:]+:([^@]{8,})@`),
		typeName:    "postgres_password",
		severity:    "high",
		description: "PostgreSQL connection string with password",
	},
	{
		regex:       regexp.MustCompile(`(?i)mysql://[^:]+:([^@]{8,})@`),
		typeName:    "mysql_password",
		severity:    "high",
		description: "MySQL connection string with password",
	},
	{
		// A credential-bearing database URL is a named leak class of its own:
		// wider scheme set than database_url (redis, amqp, mssql, mariadb,
		// cockroachdb) and a hard requirement that userinfo carry credentials.
		// Ordered before database_url so it wins the value when both match; a
		// URL with no '@' in its authority is left to database_url or to
		// nothing, because a bare host:port path is not a secret.
		regex:       regexp.MustCompile(`\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql|mariadb|cockroachdb)://[^\s'"]{10,})\b`),
		typeName:    "database_connection_string",
		severity:    "high",
		description: "Database connection string with credentials — rotate the password immediately",
		validator:   validDatabaseConnString,
	},
	{
		// The whole connection URL, which the password-only detectors above discard. The
		// verifier can at least prove from it that the host:port answers.
		regex:       regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s"'<>;,)\\` + "`" + `]{8,}`),
		typeName:    "database_url",
		severity:    "high",
		description: "Database connection URL",
	},
	{
		// The provider's shape: the api03/admin01 kind prefix and a long
		// key body. The kind prefix is already distinctive; the earlier
		// {93}AA form was stricter than the provider's documented range.
		regex:       regexp.MustCompile(`sk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{80,120}\b`),
		typeName:    "anthropic_api_key",
		severity:    "critical",
		description: "Anthropic API key",
	},
	{
		// The loose "sk-" + 20 alphanumerics shape matched CSRF tokens and minified
		// substrings — 15/15 false positives in the 2026-10 batch. Real keys are
		// either project keys (long) or classic keys that embed the "T3BlbkFJ" marker
		// (base64 of "OpenAI") between two 20-character halves. The prefixed forms
		// — proj, admin, svcacct — all carry that marker, and the admin form is
		// the one that manages the account's other keys.
		// The marker branch requires the "sk-" prefix. Without it, any 48-character
		// alphanumeric blob that happens to contain "T3BlbkFJ" was a critical finding
		// (measured 2026-10-23: a base64 string in a Next.js chunk, no "sk-", rejected
		// by OpenAI as invalid_api_key). A real classic key is sk- + 20 + marker + 20.
		// The admin and service-account forms are pinned by their marker
		// (research 17: 58 characters either side of T3BlbkFJ); a bare
		// sk-admin-/sk-svcacct- prefix without it is not a key.
		regex:       regexp.MustCompile(`sk-proj-[A-Za-z0-9_\-]{40,}|sk-(?:admin|svcacct)-[A-Za-z0-9_\-]{58}T3BlbkFJ[A-Za-z0-9_\-]{58}\b|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b`),
		typeName:    "openai_api_key",
		severity:    "critical",
		description: "OpenAI API key",
	},
	{
		regex:       regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`),
		typeName:    "google_api_key",
		severity:    "high",
		description: "Google API key (bare)",
	},
	{
		regex:       regexp.MustCompile(`"type"\s*:\s*"service_account"`),
		typeName:    "google_service_account",
		severity:    "critical",
		description: "Google service account credential",
	},
	{
		regex:       regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}`),
		typeName:    "slack_webhook",
		severity:    "high",
		description: "Slack incoming webhook",
	},
	{
		// Bare SendGrid key: the "SG.<22>.<43>" format carries dots, which the generic
		// quoted-string shape cannot span, and the keyword-anchored pattern needs the
		// sendgrid_api_key assignment. The segment lengths are bounded to the provider's
		// real shape: an unbounded rule claimed a 257-character Cloudflare challenge
		// token as a critical SendGrid key (measured 2026-10-23, provider answered 401).
		// The surrounding non-token class is consumed so the rule can only match a
		// whole token: without it, a 257-character blob that starts with a valid
		// shape matched its first 71 characters and was reported as a key.
		regex:       regexp.MustCompile(`(?:^|[^A-Za-z0-9_\-])(SG\.[A-Za-z0-9_\-]{20,24}\.[A-Za-z0-9_\-]{20,48})(?:[^A-Za-z0-9_\-]|$)`),
		typeName:    "sendgrid_api_key",
		severity:    "critical",
		description: "SendGrid API key (bare)",
	},
	{
		regex:       regexp.MustCompile(`shpat_[0-9a-fA-F]{32}`),
		typeName:    "shopify_access_token",
		severity:    "critical",
		description: "Shopify access token",
	},
	{
		regex:       regexp.MustCompile(`npm_[a-zA-Z0-9]{36}`),
		typeName:    "npm_token",
		severity:    "high",
		description: "npm access token",
	},
	{
		regex:       regexp.MustCompile(`SK[0-9a-fA-F]{32}`),
		typeName:    "twilio_api_key",
		severity:    "high",
		description: "Twilio API key SID",
	},
	{
		regex:       regexp.MustCompile(`rk_live_[a-zA-Z0-9]{24,}`),
		typeName:    "stripe_restricted_key",
		severity:    "critical",
		description: "Stripe restricted key",
	},
	{
		regex:       regexp.MustCompile(`whsec_[a-zA-Z0-9]{32,}`),
		typeName:    "stripe_webhook_secret",
		severity:    "high",
		description: "Stripe webhook signing secret",
	},
	{
		regex:       regexp.MustCompile(`-----BEGIN (?:ENCRYPTED PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----`),
		typeName:    "private_key_pem",
		severity:    "critical",
		description: "Encrypted/PGP private key",
		bodyCheck:   hasPEMBody,
	},
	{
		// Sentry DSNs are sent to every web worker by design; the shape otherwise only
		// confuses the generic detector. Reported low so the listing can be skimmed.
		regex:       regexp.MustCompile(`https://[0-9a-f]{32}@[a-z.\-]*sentry\.io(?:/\d+)?`),
		typeName:    "sentry_dsn",
		severity:    "low",
		description: "Sentry DSN",
	},
	{
		// Static fallback when a runtime environment variable is missing —
		// key = process.env.API_KEY || "k_production_value". The literal is what
		// actually ships, and no provider prefix names it.
		regex:       regexp.MustCompile(`(?i)(?:process\.env|import\.meta\.env)\s*(?:\.\s*[A-Za-z_][A-Za-z0-9_]*|\[\s*["'\x60][A-Za-z0-9_]+["'\x60]\s*\])?\s*\|\|\s*["'\x60]([A-Za-z0-9_\-/+=]{12,})["'\x60]`),
		typeName:    "env_fallback_secret",
		severity:    "high",
		description: "Hardcoded fallback for missing environment variable",
		claimless:   true,
	},
	{
		// A static literal passed to a signing or password-setting call — the Zendesk
		// SSO case: jwt.sign(payload, "STATIC_HMAC_KEY") makes client-side token
		// minting possible because the key itself is in the bundle.
		regex:       regexp.MustCompile(`(?i)(?:jwt\.sign|\.sign|createhmac|\.hmac|new\s+hmac|setsecret|setpassword|hashpassword)\s*\([^()]{0,80},\s*["'\x60]([A-Za-z0-9_\-/+=.]{8,})["'\x60]`),
		typeName:    "sensitive_call_arg",
		severity:    "high",
		description: "Static secret passed to a signing/credential call",
		validator:   validSigningArg,
		claimless:   true,
	},
	{
		// Bearer token inlined as a response/header literal; the assignment-style
		// auth_token pattern cannot match this because of the space after Bearer.
		regex:       regexp.MustCompile(`(?i)authorization["']?\s*:\s*["'\x60]Bearer\s+([A-Za-z0-9_\-.=+/]{20,})["'\x60]`),
		typeName:    "bearer_token",
		severity:    "high",
		description: "Bearer token (inlined literal)",
		validator:   validInlineBearer,
		claimless:   true,
	},
	{
		// Credentials embedded directly in a request URL — logging hooks, exfil
		// endpoints and API mocks put them in the querstring unquoted.
		regex:       regexp.MustCompile(`(?i)https?://\S{0,200}[?&][A-Za-z0-9_.\-]*(?:token|key|secret|password)[A-Za-z0-9_.\-]*=[A-Za-z0-9_\-./]{10,}`),
		typeName:    "credential_in_url",
		severity:    "medium",
		description: "Credential-shaped value in URL query string (unverified)",
		validator:   validURLQueryCredential,
		claimless:   true,
	},
	{
		// PassFinder-lite: a credential-use word directly attached to an otherwise
		// unnamed literal. token: "…", credentials: "…" and friends fire before the
		// generic detector and give triage a keyword instead of bare entropy.
		// The value window runs to 200 characters (was 40). The cap hid every long
		// credential this detector was best at — a 43-char CFPAT-, a 66-char SG. key,
		// a 64-char service_role JWT header, every JWT. Length is now a scoring
		// input in validContextValue, not a wall, and a long value the AST labels
		// as non-credential is demoted by the label pass.
		regex:       regexp.MustCompile(`(?i)(?:password|passwd|pwd|token|secret|credential|apikey|api[_-]?key|bearer|signin|jwt|passphrase|private[_-]?key|signing[_-]?key)["'\x60]?\s*[:=]\s*["'\x60]([A-Za-z0-9@#$%^&*_\-+=./]{10,200})["'\x60]`),
		typeName:    "credential_context_string",
		severity:    "medium",
		description: "Credential-named string (unverified)",
		validator:   validCredentialContextString,
		claimless:   true,
	},
}

// False-positive detection patterns
var falsePositivePatterns = []*regexp.Regexp{
	// CSS data URIs: data:image/...;base64,...
	regexp.MustCompile(`data:image/(?:png|jpeg|jpg|gif|webp|svg\+xml);base64,[a-zA-Z0-9+/=]{100,}`),
	// SVG path data: M10 10 L20 20 C30 30 40 40 50 50
	regexp.MustCompile(`(?:^|\s)[MmLlHhVvCcSsQqTtAaZz]\s*[\d\.\-\s,]{50,}`),
	// Source map mappings: AAAA,AAAA,AAAA,AAAA
	regexp.MustCompile(`^[A-Za-z0-9+/=]{4,}(?:,[A-Za-z0-9+/=]{4,}){10,}$`),
	// Minified JS common patterns that look like secrets but aren't
	regexp.MustCompile(`^[a-zA-Z0-9]{2,}=[a-zA-Z0-9]{50,}$`), // simple assignments like a=verylongstring
	// The React PropTypes internal constant, which every React bundle ships
	// (var ReactPropTypesSecret = 'SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED').
	// Matched value-only, so a real secret next to it on the same line survives.
	regexp.MustCompile(`^SECRET_DO_NOT_PASS(?:_THIS_OR_YOU_WILL_BE_FIRED)?$`),
	// Subresource-integrity hashes: "sha256-<base64>" is a digest of a public
	// asset, never a credential. SRI appears on every integrity= attribute.
	regexp.MustCompile(`(?i)^sha(?:256|384|512)-[A-Za-z0-9+/=]+$`),
	// Excel/Office binary record names (BrtBeginA, BrtRowHdr, …) that string
	// tables in sheetJS-style parsers enumerate as data.
	regexp.MustCompile(`^Brt[A-Z][A-Za-z0-9]*$`),
}

// Firebase service-account markers. A service-account JSON carries all four
// fields; none of them alone is a credential ("type":"service_account" is a
// library constant), so detection is a multi-field window check, not a regex
// on a single value.
var (
	firebaseTypeRe      = regexp.MustCompile(`"type"\s*:\s*"service_account"`)
	firebaseKeyIDRe     = regexp.MustCompile(`"private_key_id"\s*:\s*"[a-f0-9]{40}"`)
	firebaseEmailRe     = regexp.MustCompile(`"client_email"\s*:\s*"([a-z0-9._-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com)"`)
	firebaseKeyRe       = regexp.MustCompile(`"private_key"\s*:\s*"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	firebaseProjectRe   = regexp.MustCompile(`"project_id"\s*:\s*"([^"]+)"`)
	firebaseWindowChars = 2048
)

// uuidValuePattern matches a value that is entirely a UUID. It is kept apart from
// the shape rules because it is context dependent: a UUID sitting next to "apiKey"
// is a real key shape (Segment, PostHog, Algolia), while a bare one is a bundle's
// correlation id.
var uuidValuePattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// base64ValuePattern matches a value drawn only from the base64 alphabet. Compiled
// once: the confidence check runs per match, and a generic scan can produce hundreds
// of matches in a single bundle.
var base64ValuePattern = regexp.MustCompile(`^[a-zA-Z0-9+/=]+$`)

// isFalsePositive reports whether a candidate secret value is a known
// false-positive shape. It is matched against the value only, never the
// surrounding line, so an unrelated token on the same line cannot suppress a
// real secret.
func isFalsePositive(value string, allowUUID bool) bool {
	for _, pattern := range falsePositivePatterns {
		if pattern.MatchString(value) {
			return true
		}
	}
	return !allowUUID && uuidValuePattern.MatchString(value)
}

// validateHighEntropy keeps a generic quoted-string hit only when it looks like a
// credential rather than an ordinary long string: enough Shannon entropy, more than
// one character class, and none of the shapes that fill a minified bundle â€” paths,
// URLs, digit runs, a single repeated character, or short hex.
func validateHighEntropy(value string) bool {
	return entropyOk(value, entropyThreshold)
}

// valueStopwords are known-fake placeholder values that appear in codebases
// as examples, documentation inline, or test fixtures. A string that matches
// one of these verbatim (after trimming and lowercasing) is never reported,
// regardless of entropy.
var valueStopwords = map[string]bool{
	"0123456789abcdef0123456789abcdef":         true,
	"1234567890abcdef1234567890abcdef":         true,
	"abcdef0123456789abcdef0123456789":         true,
	"0000000000000000000000000000000000000000": true,
	"1111111111111111111111111111111111111111": true,
	"ffffffffffffffffffffffffffffffffffffffff": true,
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":     true,
	"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx":         true,
	"********************************":         true,
	"your-secret-key-here":                     true,
	"your_secret_key_here":                     true,
	"your-api-key-here":                        true,
	"your_api_key_here":                        true,
	"insert-your-api-key-here":                 true,
	"insert_your_api_key_here":                 true,
	"replace-with-your-key":                    true,
	"replace_with_your_key":                    true,
	"replace-me-with-your-key":                 true,
	"sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxx":          true,
	"sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx":  true,
	"ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxx":         true,
	"github_pat_xxxxxxxxxxxxxxxxxxxx":          true,
	"akiaiosfodnn7example":                     true,
	"akiaiosfodnn7examplf":                     true,
	"wjalrxutnfemi/k7mdeng/bpxrficyexamplekey": true,
	"u0vdukvux0tfwv9irvjfx1jfuexbq0vftuu":      true,
	"u0vdukvux0tfwv9irvjfx1jfuexbq0vfvehjuw":   true,
	"qujdrevgr0hjsktmtu5puffsu1rvvldywvo":      true,
	"ywjjzgvmz2hpamtsbw5vchfyc3r1dnd4exo":      true,
	"c2vjcmv0x2tlev9ozxjlx3bszwfzzv9yzxbsywnl": true,
	"c2vjcmv0a2v5agvyzxbszwfzzxjlcgxhy2u":      true,
	"cgfzc3dvcmqxmjm0nty3odkwywjjzgvmz2hpamts": true,
	"bxlwyxnzd29yzdeymzq1njc4otbhymnkzwy":      true,
	"mtizndu2nzg5mdeymzq1njc4otaxmjm0nty3odkw": true,
	"zxlkagjhy2lpaupjvxpjmu5psxnjbli":          true,
	"eyjhbgcioijiuzi1niisinr5cci6ikpxvcj9":     true,
	"mock_key_for_testing_purposes_only":       true,
	"fake_api_key_for_example_purposes":        true,
	"example_api_key_not_a_real_key":           true,
	"this_is_a_fake_key_for_testing":           true,
	"dummy_secret_key_not_real":                true,
	"test_secret_key_do_not_use":               true,
	"placeholder_api_key_value":                true,
	"sample_secret_for_documentation":          true,
	"redacted_for_security_reasons":            true,
	"removed_for_security_reasons":             true,
	"your-access-token-here":                   true,
	"your_refresh_token_here":                  true,
	"your-client-secret-here":                  true,
	"your-app-secret-here":                     true,
	"your-webhook-secret-here":                 true,
	"your-signing-secret-here":                 true,
	"your-private-key-here":                    true,
	"your-encryption-key-here":                 true,
	"changeme1234567890abcdef":                 true,
	"password1234567890abcdef":                 true,
	"letmein1234567890abcdef":                  true,
	"admin1234567890abcdef":                    true,
	"qwerty1234567890abcdef":                   true,
	"asdfgh1234567890abcdef":                   true,
	"zxcvbn1234567890abcdef":                   true,
	"0123456789abcdef":                         true,
	"abcdef0123456789":                         true,
	"fedcba9876543210":                         true,
	"0123456789abcdefabcdef":                   true,
	"0123456789abcdef01234567":                 true,
	"deadbeefdeadbeefdeadbeefdeadbeef":         true,
	"cafebabecafebabecafebabecafebabe":         true,
	"feedfacefeedfacefeedfacefeedface":         true,
	"8badf00d8badf00d8badf00d8badf00d":         true,
	"badc0ffee0ddf00dbadc0ffee0ddf00d":         true,
	"deadc0dedeadc0dedeadc0dedeadc0de":         true,
	"abcdefabcdefabcdefabcdefabcdefab":         true,
	"12341234123412341234123412341234":         true,
	"11112222333344445555666677778888":         true,
	"aaaa1111bbbb2222cccc3333dddd4444":         true,
	"aaaabbbbccccddddeeeeffffgggghhhh":         true,
	"abcd1234abcd1234abcd1234abcd1234":         true,
	"key_key_key_key_key_key_key_key":          true,
	"secret_secret_secret_secret_secret":       true,
	"token_token_token_token_token_token":      true,
	"api_key_api_key_api_key_api_key":          true,
	"password_password_password_password":      true,
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":         true,
	"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb":         true,
	"00000000000000000000000000000000":         true,
	"11111111111111111111111111111111":         true,
	"99999999999999999999999999999999":         true,
}

// entropyOk is validateHighEntropy with a floor parameter, so a config-like source
// can be scanned at cfgEntropyFloor (SecretHunter's filename tier: those files are
// where weaker-but-real credentials live).
func entropyOk(value string, floor float64) bool {
	if len(value) < entropyMinLength {
		return false
	}
	if valueStopwords[strings.ToLower(strings.TrimSpace(value))] {
		return false
	}
	if !hasMixedCharacterClasses(value) {
		return false
	}
	if allDigits(value) {
		return false
	}
	// The id-not-secret allowlist: a digit-free identifier built from the
	// credential keyword vocabulary is a name, not a key, however random its
	// word order looks. This is what keeps an unnamed high-entropy finding from
	// being an identifier.
	if looksLikeIdentifier(value) {
		return false
	}
	if strings.Trim(value, value[:1]) == "" {
		return false
	}
	if strings.HasPrefix(value, "/") || strings.Contains(value, "://") {
		return false
	}
	if isHexOnly(value) && len(value) < 32 {
		return false
	}
	// An alphabet constant (base64/base32/Crockford tables, "abcdef…ABCDEF…")
	// carries long sequential runs no random credential produces. This gate is
	// generic-only: a typed detector's own validator decides its shape.
	if hasSequentialRun(value, 8) {
		return false
	}
	entropy := calculateEntropy(value)
	if containsCommonWord(value) && entropy < entropyWordEscape {
		return false
	}
	return entropy >= floor
}

// containsCommonWord is the SecretBench has_words test: does a common word of
// length 4+ appear anywhere inside the lowercased value, word-boundary position
// regardless — sample strings name themselves ("sAmPLEvaluE"), random credential
// material does not spell words.
// hasSequentialRun reports whether the value contains n or more consecutive
// characters stepping by one inside a single class (a-z, A-Z or 0-9), in
// either direction. Alphabet constants are built from exactly such runs;
// credential material is not.
func hasSequentialRun(value string, n int) bool {
	runes := []rune(value)
	if len(runes) < n {
		return false
	}
	run := 1
	for i := 1; i < len(runes); i++ {
		prev, cur := runes[i-1], runes[i]
		step := cur - prev
		if step != 1 && step != -1 {
			run = 1
			continue
		}
		// A step must stay inside one character class: 'z'->'A' or '9'->'A'
		// wraps are alphabet boundaries, not sequence.
		if (prev >= 'a' && prev <= 'z' && cur >= 'a' && cur <= 'z') ||
			(prev >= 'A' && prev <= 'Z' && cur >= 'A' && cur <= 'Z') ||
			(prev >= '0' && prev <= '9' && cur >= '0' && cur <= '9') {
			run++
			if run >= n {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

func containsCommonWord(value string) bool {
	if len(value) < 4 {
		return false
	}
	lower := strings.ToLower(value)
	for w := range commonWordSet {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

var cfgFilenamePattern = regexp.MustCompile(`(?i)(config|env|settings|cred|token|secret|private|backup)`)

// configLikeURL is the SecretHunter filename tier: judge a body by the name it was
// served under. A .env or config.json file deserves a lower entropy floor;
// an app.js chunk named config-[hash].js stays out (the hash breaks the match).
func configLikeURL(sourceURL string) bool {
	path := sourceURL
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if i := strings.LastIndex(path, "/"); i >= 0 {
		path = path[i+1:]
	}
	return cfgFilenamePattern.MatchString(path)
}

var urlPattern = regexp.MustCompile(`https?://[^\s"'` + "`" + `<>]{0,300}`)

// valueInsideURL reports whether the value sits within a URL on the same chunk —
// a token embedded in a link is triage-relevant even when the link itself stays.
func valueInsideURL(chunk, value string) bool {
	if value == "" || !strings.Contains(chunk, "://") {
		return false
	}
	for _, u := range urlPattern.FindAllString(chunk, 3) {
		if strings.Contains(u, value) {
			return true
		}
	}
	return false
}

// publicByDesignTypes are keys issued to browsers on purpose (notebook research:
// Firebase config, Google/Maps keys, Sentry DSNs). Format matching cannot tell them
// apart from stolen secrets, so they stay in the findings but cap low with a note.
var publicByDesignTypes = map[string]bool{
	"google_api_key":      true,
	"google_maps_api_key": true,
	"firebase_api_key":    true,
	"youtube_api_key":     true,
	"sentry_dsn":          true,
}

// hasMixedCharacterClasses reports whether a value draws on at least two of
// lowercase, uppercase and digits. A single class is a word, a digit run or an
// identifier — not a credential.
func hasMixedCharacterClasses(value string) bool {
	var lower, upper, digit bool
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		}
	}
	classes := 0
	for _, ok := range []bool{lower, upper, digit} {
		if ok {
			classes++
		}
	}
	return classes >= 2
}

func allDigits(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return value != ""
}

func isHexOnly(value string) bool {
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return value != ""
}

// presignedAWSCredentialRe marks an AWS presigned-URL credential parameter. The access
// key ID in one is an identifier the URL publishes on purpose — the signature is the
// secret — so reporting it ranked a public demo key as 650 critical findings.
var presignedAWSCredentialRe = regexp.MustCompile(`X-Amz-Credential=`)

// base64LineRe matches a PEM/armor body line.
var base64LineRe = regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)

// pemLookahead returns the two lines after index i so a header-only chunk can still be
// checked for key material. Two lines cover a PEM block and PGP armor, which puts a
// blank line between the header and the base64.
func pemLookahead(lines []string, i int) string {
	if i+1 >= len(lines) {
		return ""
	}
	end := i + 3
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[i+1:end], "\n")
}

// hasPEMBody reports whether the text following a PEM/armor header carries real key
// material. A header on its own is a library constant — the OpenPGP armor strings and
// several crypto wrappers ship it — and a placeholder body (XXXXX…) is not a key. RE2
// has no backreferences, so "not a run of one character" cannot be a regex.
func hasPEMBody(after string) bool {
	for _, line := range strings.Split(after, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		if len(line) < 20 || !base64LineRe.MatchString(line) {
			return false
		}
		return hasMixedCharacterClasses(line)
	}
	return false
}

// validSigningArg rejects the algorithm-registry vocabulary that shares the signing-call
// shape: RSASSA-PKCS1-V1_5 and friends name an algorithm, not a key.
func validSigningArg(value string) bool {
	if strings.ToUpper(value) == value && strings.Contains(value, "-") {
		return false
	}
	return validateNotPlaceholder(value)
}

// validInlineBearer rejects a bearer literal that is not token-shaped material. The
// observed false positive was an all-letters identifier ("api_or…") that happens to
// follow the Authorization-header shape; a real token mixes character classes.
func validInlineBearer(value string) bool {
	return hasMixedCharacterClasses(value) && validateNotPlaceholder(value)
}

// validURLQueryCredential keeps editorial links out of the detector: an article URL
// whose querystring happens to contain a credential word ("…/post?token=how-to-deploy")
// is not a leak. At least one query value must carry credential material rather than
// read as a slug.
func validURLQueryCredential(rawURL string) bool {
	for _, seg := range strings.Split(rawURL, "&") {
		eq := strings.Index(seg, "=")
		if eq < 0 {
			continue
		}
		if value := seg[eq+1:]; len(value) >= 10 && hasMixedCharacterClasses(value) {
			return true
		}
	}
	return false
}

// validAWSAccessKeyID enforces the real ID shape: an AKIA/ASIA prefix and
// sixteen uppercase-alphanumeric characters, exactly 20 bytes, case-sensitive.
// The regex above runs case-insensitively for the keyword, which silently
// widened the ID class too; mixed-case blobs are base64/UTF-16 payloads, not
// access keys.
func validAWSAccessKeyID(value string) bool {
	if len(value) != 20 {
		return false
	}
	prefix := value[:4]
	if prefix != "AKIA" && prefix != "ASIA" {
		return false
	}
	for _, r := range value[4:] {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'Z':
		default:
			return false
		}
	}
	return true
}

// isAlnumDash reports whether s is only ASCII letters, digits, underscore or dash:
// the body class shared by most provider token prefixes.
func isAlnumDash(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return false
		}
	}
	return s != ""
}

// isASCIIAlnum reports whether s is only ASCII letters and digits.
func isASCIIAlnum(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return s != ""
}

// validGoogleOAuthClientSecret re-checks the shape a case-insensitive run would
// otherwise relax: the GOCSPX- prefix is always uppercase and the body bounded.
func validGoogleOAuthClientSecret(value string) bool {
	const prefix = "GOCSPX-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	body := value[len(prefix):]
	return len(body) >= 20 && len(body) <= 60 && isAlnumDash(body)
}

// validSlackAppToken checks the four dash-separated segments of an xapp token:
// version, app id, numeric id, opaque body. Anything looser turns doc slugs like
// "xapp-integration" into a critical finding.
func validSlackAppToken(value string) bool {
	parts := strings.Split(value, "-")
	if len(parts) != 5 || parts[0] != "xapp" {
		return false
	}
	if len(parts[1]) != 1 || !allDigits(parts[1]) {
		return false
	}
	appID := parts[2]
	if len(appID) < 9 || len(appID) > 14 {
		return false
	}
	for _, r := range appID {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	if len(parts[3]) < 10 || len(parts[3]) > 16 || !allDigits(parts[3]) {
		return false
	}
	body := parts[4]
	return len(body) >= 32 && len(body) <= 70 && isAlnumDash(body)
}

// validTelegramBotToken re-checks the "[digits]:[AA][33 chars]" shape segment by
// segment, so prose like "call 0912345678:AA and wait" stays out.
func validTelegramBotToken(value string) bool {
	i := strings.IndexByte(value, ':')
	if i < 8 || i > 10 {
		return false
	}
	if !allDigits(value[:i]) {
		return false
	}
	rest := value[i+1:]
	if len(rest) != 35 || !strings.HasPrefix(rest, "AA") {
		return false
	}
	return isAlnumDash(rest)
}

// validDiscordWebhookURL splits the URL after "/webhooks/": a 17-20 digit id, a
// slash, then the posting token. The regex anchors the host; this keeps doc
// placeholders ("/webhooks/123/abc") out.
func validDiscordWebhookURL(value string) bool {
	const marker = "/webhooks/"
	i := strings.Index(value, marker)
	if i < 0 {
		return false
	}
	rest := value[i+len(marker):]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return false
	}
	id, token := rest[:slash], rest[slash+1:]
	if len(id) < 17 || len(id) > 20 || !allDigits(id) {
		return false
	}
	return len(token) >= 60 && len(token) <= 120 && isAlnumDash(token)
}

// validMapboxSecretToken keeps the sk.eyJ literal and re-checks the two base64url
// segments after "sk."; the public pk. sibling can never satisfy the prefix.
func validMapboxSecretToken(value string) bool {
	if !strings.HasPrefix(value, "sk.eyJ") {
		return false
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return false
	}
	return len(parts[1]) >= 40 && len(parts[2]) >= 10 && isAlnumDash(parts[1]) && isAlnumDash(parts[2])
}

// validHuggingFaceToken keeps the fixed 34-character random body.
func validHuggingFaceToken(value string) bool {
	return len(value) == 37 && strings.HasPrefix(value, "hf_") && isASCIIAlnum(value[3:])
}

// validHuggingFaceOrgToken keeps the api_org_ prefix and the 34 lowercase
// letters the organization token carries.
func validHuggingFaceOrgToken(value string) bool {
	const prefix = "api_org_"
	if len(value) != len(prefix)+34 || !strings.HasPrefix(value, prefix) {
		return false
	}
	for i := len(prefix); i < len(value); i++ {
		if value[i] < 'a' || value[i] > 'z' {
			return false
		}
	}
	return true
}

// validRazorpayKeySecret keeps the 24-character base62 constraint and rejects the
// identifier shapes ("key_secret: adminDashboardRefresh") a bare keyword admits.
func validRazorpayKeySecret(value string) bool {
	if len(value) != 24 || !isASCIIAlnum(value) {
		return false
	}
	return hasMixedCharacterClasses(value) && !isIdentifierShaped(value)
}

// validSentryAuthToken re-checks the sntrys_/sntryu_ prefix and bounds the opaque
// body (base64-ish; the payloads carry URL-safe characters and dots).
func validSentryAuthToken(value string) bool {
	var body string
	switch {
	case strings.HasPrefix(value, "sntrys_"):
		body = value[len("sntrys_"):]
	case strings.HasPrefix(value, "sntryu_"):
		body = value[len("sntryu_"):]
	default:
		return false
	}
	if len(body) < 40 || len(body) > 400 {
		return false
	}
	for _, r := range body {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '_', r == '-', r == '+', r == '/', r == '=', r == '.':
		default:
			return false
		}
	}
	return true
}

// validBrevoKey re-checks "<xkeysib|xsmtpsib>-<64 hex>-<16 alnum>".
func validBrevoKey(value string) bool {
	parts := strings.SplitN(value, "-", 3)
	if len(parts) != 3 || (parts[0] != "xkeysib" && parts[0] != "xsmtpsib") {
		return false
	}
	if len(parts[1]) != 64 || !isHexOnly(parts[1]) {
		return false
	}
	return len(parts[2]) == 16 && isASCIIAlnum(parts[2])
}

// validResendToken bounds the re_ body and requires a digit/letter mix so the
// identifier vocabulary stays out of a high-severity label. Residual false
// positives are measured by the self-bench.
func validResendToken(value string) bool {
	body := strings.TrimPrefix(value, "re_")
	if body == value || len(body) < 24 || len(body) > 80 || !isASCIIAlnum(body) {
		return false
	}
	var digit, letter bool
	for _, r := range body {
		if r >= '0' && r <= '9' {
			digit = true
		} else {
			letter = true
		}
	}
	return digit && letter
}

// jwtClaims decodes a JWT's payload once; jwtClaimString and jwtClaimInt64 are
// the typed views over it. Only the payload is read — no signature check,
// because the job is to label and route the value, not to establish that it is
// live.
func jwtClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil
	}
	return claims
}

func jwtClaimString(token, claim string) string {
	claims := jwtClaims(token)
	s, _ := claims[claim].(string)
	return s
}

// jwtClaimInt64 reads a numeric claim (exp, iat, nbf). Absent or non-numeric
// claims report false so callers can tell "no exp" from "exp: 0".
func jwtClaimInt64(token, claim string) (int64, bool) {
	claims := jwtClaims(token)
	switch v := claims[claim].(type) {
	case float64:
		return int64(v), true
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n, true
		}
	}
	return 0, false
}

// splitLongLine splits a line longer than maxLineLength into chunks at token boundaries
// to avoid OOM on minified JS while preserving secret detection across boundaries.
func splitLongLine(line string) []string {
	if len(line) <= maxLineLength {
		return []string{line}
	}

	var chunks []string
	remaining := line
	for len(remaining) > maxLineLength {
		// Find a safe split point near maxLineLength (space, semicolon, comma, brace)
		splitIdx := maxLineLength
		for i := maxLineLength - 1; i >= maxLineLength/2; i-- {
			c := remaining[i]
			if c == ' ' || c == '\t' || c == ';' || c == ',' || c == '{' || c == '}' || c == '(' || c == ')' || c == '[' || c == ']' {
				splitIdx = i + 1
				break
			}
		}
		chunks = append(chunks, remaining[:splitIdx])
		remaining = remaining[splitIdx:]
	}
	if len(remaining) > 0 {
		chunks = append(chunks, remaining)
	}
	return chunks
}

// isFallbackType marks the bare keyword patterns whose only job is to catch an assignment no
// provider pattern names. They fire inside provider names too — "google_api_key" contains
// "api_key", "client_secret" contains "secret" — so a specific provider claim outranks them.
func isFallbackType(typeName string) bool {
	return typeName == "api_key" || typeName == "secret_key"
}

// base64BlobPattern matches a base64 run long enough to carry a config blob. It allows no
// whitespace: a wrapped blob would decode in fragments anyway.
var base64BlobPattern = regexp.MustCompile(`[A-Za-z0-9+/]{32,}={0,2}`)

// decodeBase64Text decodes a blob and reports whether the result is text worth scanning. Binary
// output — an image, a font, compressed data — fails the printable check, which is what keeps a
// base64-encoded asset from being scanned as if it were config.
func decodeBase64Text(blob string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(blob, "="))
		if err != nil {
			return "", false
		}
	}
	if len(raw) < 16 || !isMostlyPrintable(raw) {
		return "", false
	}
	return string(raw), true
}

// isMostlyPrintable reports whether a decoded body reads as text.
func isMostlyPrintable(raw []byte) bool {
	printable := 0
	for _, b := range raw {
		if b == '\t' || b == '\n' || b == '\r' || (b >= 0x20 && b < 0x7f) {
			printable++
		}
	}
	return printable*100/len(raw) >= 80
}

// validPasswordValue rejects the shapes a JS bundle pours into a field named password. A ternary
// of UI copy — isPassword ? "Hide password" : "Show password" — matches the keyword-then-colon
// shape, and error message maps look identical to a leaked credential in text form:
// password:"Something went wrong. Please try again.". A credential seldom names itself.
func validPasswordValue(value string) bool {
	if strings.Contains(strings.ToLower(value), "password") {
		return false
	}
	if strings.Contains(value, ". ") {
		return false
	}
	// A printf-style placeholder ("%filtered%", "%s%") or a JS call fragment
	// (").concat(encodeURIComponent(e),") is template/source text, not a secret.
	if passwordTemplateRe.MatchString(value) || strings.ContainsAny(value, "()") {
		return false
	}
	return validateNotPlaceholder(value)
}

// passwordTemplateRe matches a value that is entirely a %name% placeholder.
var passwordTemplateRe = regexp.MustCompile(`^%[^%\s]{1,32}%$`)

// validContextValue gates the credential-named-string detector: it should hold only
// for literals that have not named themselves as sample/placeholder copy — words in
// the value (like "sampleValue") sink a candidate unless the entropy says otherwise.
func validContextValue(value string) bool {
	if !validateNotPlaceholder(value) {
		return false
	}
	// URL-/CSS-encoded payloads ("Nifty%2050", "NIFTY%20MID%20SELECT") are chart
	// labels, asset names and index identifiers; a credential literal is never
	// percent-encoded.
	if percentEncodedRe.MatchString(value) {
		return false
	}
	// A pure digit run is an identifier or a timestamp, not a key.
	if allDigitsRe.MatchString(value) {
		return false
	}
	// Alpha-only identifier-shaped values — camelCase names (cryptoOptsSignJwt)
	// and kebab/snake design tokens (bottom-left) — borrow the credential
	// keyword vocabulary without carrying a credential alphabet.
	if isIdentifierShaped(value) || looksLikeIdentifier(value) {
		return false
	}
	// A printf-style placeholder ("%filtered%") is template text, not a literal.
	if passwordTemplateRe.MatchString(value) {
		return false
	}
	// A long value is only a credential if it carries a credential alphabet:
	// mixed character classes and real entropy. Without this, lifting the window
	// would admit long prose and log lines that follow a keyword.
	if len(value) > 40 && (calculateEntropy(value) < 3.5 || !hasMixedCharacterClasses(value)) {
		return false
	}
	return !(containsCommonWord(value) && calculateEntropy(value) < entropyWordEscape)
}

// validCredentialContextString is validContextValue plus the guess-class
// exclusions: a UUID or a bare hex digest bound by a credential-shaped keyword
// that no typed detector owns is an identifier or a hash (instrument keys,
// aria/config blobs), not a key. UUIDs under apiKey stay — Segment, PostHog and
// Algolia issue them — because the api_key detector claims those first.
func validCredentialContextString(value string) bool {
	if !validContextValue(value) {
		return false
	}
	return !uuidValuePattern.MatchString(value) && !(isHexOnly(value) && len(value) >= 32)
}

// percentEncodedRe matches a single %-escaped octet.
var percentEncodedRe = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// allDigitsRe matches a value made only of digits.
var allDigitsRe = regexp.MustCompile(`^[0-9]+$`)

// camelCaseRe finds a lowercase→uppercase transition inside an alpha run, the
// shape of a source-code identifier rather than a credential value.
var camelCaseRe = regexp.MustCompile(`[a-z][A-Z]`)

// isIdentifierShaped reports whether the value is a name, not a literal: no
// digit anywhere, and either camelCase word boundaries (cryptoOptsSignJwt) or
// hyphen/underscore-separated segments (bottom-left, theme_primary_dark — the
// design-token vocabulary that shares the credential keywords).
func isIdentifierShaped(value string) bool {
	if strings.ContainsAny(value, "0123456789") {
		return false
	}
	if camelCaseRe.MatchString(value) {
		return true
	}
	return strings.ContainsAny(value, "-_")
}

// idStopwords are the word parts that make up identifier names sharing the
// credential keyword vocabulary (access_token, client_secret, api_key,
// refresh_token…). A digit-free value built only from these is a name.
var idStopwords = map[string]bool{
	"access": true, "token": true, "secret": true, "password": true, "passwd": true,
	"pwd": true, "key": true, "apikey": true, "api": true, "client": true, "reset": true,
	"credential": true, "credentials": true, "auth": true, "authorization": true,
	"bearer": true, "jwt": true, "session": true, "refresh": true, "public": true,
	"private": true, "sign": true, "signing": true, "app": true, "application": true,
	"service": true, "server": true, "user": true, "username": true, "account": true,
	"oauth": true, "webhook": true, "url": true, "endpoint": true, "config": true,
	"configuration": true, "value": true, "default": true, "data": true, "string": true,
	"number": true, "object": true, "function": true, "undefined": true, "null": true,
	"true": true, "false": true, "enabled": true, "disabled": true, "primary": true,
	"secondary": true, "internal": true, "external": true, "cloud": true, "storage": true,
	"database": true, "db": true, "host": true, "name": true, "type": true, "mode": true,
	"env": true, "environment": true, "version": true, "path": true, "file": true,
	"resource": true, "request": true, "response": true, "header": true, "body": true,
	"query": true, "param": true, "parameter": true, "field": true, "payload": true,
	"event": true, "message": true, "email": true, "phone": true, "address": true,
	"country": true, "state": true, "city": true, "code": true, "grant": true,
	"scope": true, "role": true, "permission": true, "group": true, "team": true,
	"org": true, "organization": true, "project": true, "workspace": true, "tenant": true,
	"domain": true, "region": true, "zone": true, "cluster": true, "node": true,
	"instance": true, "bucket": true, "container": true, "repository": true,
	"repo": true, "branch": true, "commit": true, "build": true, "deploy": true,
	"release": true, "pipeline": true, "workflow": true, "job": true, "task": true,
	"log": true, "metric": true, "trace": true, "status": true, "info": true,
	"debug": true, "error": true, "warning": true, "critical": true, "high": true,
	"medium": true, "low": true,
	// Design-token vocabulary that shares the credential keywords.
	"theme": true, "dark": true, "light": true, "bottom": true, "top": true,
	"left": true, "right": true, "center": true, "small": true, "large": true,
	"button": true, "input": true, "text": true, "color": true, "background": true,
	"border": true, "margin": true, "padding": true, "font": true, "size": true,
	"weight": true, "style": true, "layout": true, "grid": true, "row": true,
	"column": true, "icon": true, "image": true, "logo": true,
}

// looksLikeIdentifier is the id-not-secret allowlist: a digit-free name, either
// camelCase, hyphen/underscore shaped, or a compound made only of the credential
// keyword vocabulary. detect-secrets' is_likely_id_string and gitleaks' stopwords
// are the prior art; this is the compact form of the same idea, applied to the
// generic family so an identifier never becomes an unnamed high-entropy finding.
func looksLikeIdentifier(value string) bool {
	if strings.ContainsAny(value, "0123456789") {
		return false
	}
	if camelCaseRe.MatchString(value) {
		return true
	}
	parts := strings.FieldsFunc(strings.ToLower(value), func(r rune) bool { return r == '_' || r == '-' })
	if len(parts) == 0 {
		return false
	}
	for _, p := range parts {
		if !idStopwords[p] {
			return false
		}
	}
	return true
}

// capDecodedSeverity bounds a decoded finding at medium. Unwrapping obfuscation is not the same
// as finding a key in the clear, and the two should not sort together in a triage list.
func capDecodedSeverity(severity string) string {
	if severity == "critical" || severity == "high" {
		return "medium"
	}
	return severity
}

// clientBuildPrefixRe names the build-time env prefixes that inline a value
// into every visitor's bundle: Vite's VITE_*, Next.js's NEXT_PUBLIC_*, CRA's
// REACT_APP_* and Expo's EXPO_PUBLIC_*.
var clientBuildPrefixRe = regexp.MustCompile(`\b(?:VITE_|NEXT_PUBLIC_|REACT_APP_|EXPO_PUBLIC_)[A-Z0-9_]+`)

// dangerouslyAllowBrowserRe marks the OpenAI SDK's browser escape hatch: with
// it set, the key executes in every visitor's browser at runtime.
var dangerouslyAllowBrowserRe = regexp.MustCompile(`dangerouslyAllowBrowser\s*:\s*true`)

var credentialPlaceholderRe = regexp.MustCompile(`(?i)your[-_ ]?secret|change[-_ ]?me|replace[-_ ]?with|placeholder|example|dummy|fake|test[-_ ]?secret|secret123|password123|abc123|xxxxx|00000|11111|aaaaa`)
var credentialRepeatedCharRe = regexp.MustCompile(`(.){7,}`)
var credentialWebpackContextRe = regexp.MustCompile(`(?i)webpack|__webpack_require__|webpackChunkName|hot\.accept|module\.hot|process\.env\.NODE_ENV|import\.meta\.hot|@vite/client|vite/client|__vite__|createHotContext|webpackJsonp|__webpack_modules__|installedChunks|webpack-dev-server`)
var credentialSemverRe = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

// credentialContextNote applies the credential_context_string sub-classifiers
// in order: placeholder values, build-tool internals, then structured config
// shapes. The first match wins; an empty return means the finding stands.
func credentialContextNote(value, window string) string {
	lower := strings.ToLower(value)
	if credentialPlaceholderRe.MatchString(lower) || credentialRepeatedCharRe.MatchString(value) {
		return "placeholder value"
	}
	if credentialWebpackContextRe.MatchString(window) {
		return "webpack/build-tool internal"
	}
	if isStructuredConfigValue(value) {
		return "structured value — not a credential shape"
	}
	return ""
}

// isStructuredConfigValue reports values that are configuration, not
// credentials: URLs, file paths, IPs, bare integers and semver strings.
func isStructuredConfigValue(value string) bool {
	if credentialSemverRe.MatchString(value) || regexp.MustCompile(`^\d+$`).MatchString(value) {
		return true
	}
	if net.ParseIP(value) != nil {
		return true
	}
	if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") {
		return true
	}
	if u, err := url.Parse(value); err == nil && u.Scheme != "" && u.Host != "" {
		return true
	}
	return false
}

var httpsURLRe = regexp.MustCompile(`https?://[^\s"'<>\)\]]+`)
var httpsHostRe = regexp.MustCompile(`(?i)^https?://([^/:?#]+)`)

// bearerRetypeByDomain maps a provider's registrable domain to the detector
// type its tokens retag to when a nearby request names the host. The values
// are the type literals the discipline tables declare.
var bearerRetypeByDomain = map[string]string{
	"stripe.com":     "stripe_bearer_token",
	"github.com":     "github_bearer_token",
	"myshopify.com":  "shopify_bearer_token",
	"shopify.com":    "shopify_bearer_token",
	"twilio.com":     "twilio_bearer_token",
	"sendgrid.com":   "sendgrid_bearer_token",
	"mailchimp.com":  "mailchimp_bearer_token",
	"hubapi.com":     "hubspot_bearer_token",
	"intercom.io":    "intercom_bearer_token",
	"intercom.com":   "intercom_bearer_token",
	"zendesk.com":    "zendesk_bearer_token",
	"salesforce.com": "salesforce_bearer_token",
}

// accessTokenContext finds the HTTPS URL nearest the match inside window and
// reports the provider retype (empty when the host is unknown) plus the
// hostname for the note. No URL nearby means no signal at all.
func accessTokenContext(window string, center int) (retype, host string) {
	urls := httpsURLRe.FindAllStringIndex(window, -1)
	if len(urls) == 0 {
		return "", ""
	}
	best, bestDist := -1, len(window)+1
	for i, loc := range urls {
		d := loc[0] - center
		if d < 0 {
			d = -d
		}
		if d < bestDist {
			best, bestDist = i, d
		}
	}
	raw := window[urls[best][0]:urls[best][1]]
	m := httpsHostRe.FindStringSubmatch(raw)
	if m == nil {
		return "", ""
	}
	host = strings.ToLower(m[1])
	for domain, ty := range bearerRetypeByDomain {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return ty, host
		}
	}
	return "", host
}

// bumpSecretSeverity raises a finding one tier. Unknown or empty severities
// pass through unchanged.
func bumpSecretSeverity(severity string) string {
	switch severity {
	case "info":
		return "low"
	case "low":
		return "medium"
	case "medium":
		return "high"
	case "high":
		return "critical"
	default:
		return severity
	}
}

// knownURLCredentialNames are the query-parameter names that are credential
// names in their own right. A param outside this set needs a credential-grade
// value before the finding keeps its severity.
var knownURLCredentialNames = map[string]bool{
	"token": true, "api_key": true, "apikey": true, "secret": true,
	"access_token": true, "auth": true, "password": true, "passwd": true,
	"key": true, "client_secret": true, "refresh_token": true, "bearer": true,
	"authorization": true, "x-api-key": true, "private_key": true,
	"session": true, "sid": true, "jwt": true, "credential": true,
}

// urlQueryParam is one name=value pair from a URL's query string.
type urlQueryParam struct {
	name  string
	value string
}

// urlQueryParams extracts the query pairs from a credential_in_url match. The
// stored value is the URL itself; pairs are split on ? and &, names lowercased.
func urlQueryParams(raw string) []urlQueryParam {
	q := raw
	if i := strings.IndexAny(q, "?&"); i >= 0 {
		q = q[i+1:]
	} else {
		return nil
	}
	var out []urlQueryParam
	for _, seg := range strings.Split(q, "&") {
		eq := strings.Index(seg, "=")
		if eq < 0 {
			continue
		}
		out = append(out, urlQueryParam{
			name:  strings.ToLower(seg[:eq]),
			value: seg[eq+1:],
		})
	}
	return out
}

// matchesTypedSecretShape reports whether a value matches any named (non-generic)
// detector — the ghp_/sk-/xoxb-/AKIA/ya29./sk-ant- family. A value that only the
// entropy family would claim does not count: bare randomness in a URL parameter
// is exactly the noise this gate exists for.
func matchesTypedSecretShape(value string) bool {
	for i := range patterns {
		p := &patterns[i]
		if p.generic {
			continue
		}
		if !p.regex.MatchString(value) {
			continue
		}
		if p.validator != nil && !p.validator(value) {
			continue
		}
		return true
	}
	return false
}

// lowSignalURLParam applies the three-condition noise rule to one query
// parameter: the name is not a known secret name, the value is short or
// low-entropy, and the value matches no typed detector. All three must hold —
// a typed prefix or a known name keeps the finding at its detector severity.
func lowSignalURLParam(name, value string) bool {
	if knownURLCredentialNames[name] {
		return false
	}
	weak := len(value) < 16 || calculateEntropy(value) < 3.2
	return weak && !matchesTypedSecretShape(value)
}

// validDatabaseConnString keeps credential-free URLs out of the detector: the
// authority must carry userinfo ('@'). A bare host:port path is not a secret.
func validDatabaseConnString(v string) bool {
	rest := v
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	authority := rest
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	return strings.LastIndex(authority, "@") >= 0
}

// connStringPassword extracts the password segment of a database URL's
// userinfo, or "" when the authority carries no 'user:password@' shape.
func connStringPassword(v string) string {
	rest := v
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	authority := rest
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return ""
	}
	userinfo := authority[:at]
	if colon := strings.Index(userinfo, ":"); colon >= 0 {
		return userinfo[colon+1:]
	}
	return ""
}

// urlParamLooksCredentialNamed reports whether a query name belongs to the
// credential class the detector itself matches (token/key/secret/password).
func urlParamLooksCredentialNamed(name string) bool {
	return strings.Contains(name, "token") || strings.Contains(name, "key") ||
		strings.Contains(name, "secret") || strings.Contains(name, "password")
}

// classifyCredentialInURL downgrades a credential_in_url finding to info when
// every credential-named query parameter in the URL is low-signal — tracking
// and session params that merely share the name shape. One high-signal
// parameter keeps the detector severity. The type and the stored value are
// untouched.
func classifyCredentialInURL(f *Secret) {
	if f.Type != "credential_in_url" {
		return
	}
	candidates := 0
	for _, prm := range urlQueryParams(f.Value) {
		if !urlParamLooksCredentialNamed(prm.name) {
			continue
		}
		candidates++
		if !lowSignalURLParam(prm.name, prm.value) {
			return
		}
	}
	if candidates == 0 {
		return
	}
	f.Severity = "info"
	f.Description += " — low-signal URL parameter — name or value does not meet credential shape"
}

// jwtSigningContextRe marks the surrounding text that turns an unnamed
// high-entropy value into a JWT/HMAC signing key: the variable names, the
// algorithm names, the signing-call shapes and the bare secret labels.
var jwtSigningContextRe = regexp.MustCompile(`(?i)jwt[_-]?secret|signing[_-]?key|\b(?:HS|RS)(?:256|384|512)\b|jose\.sign|jwt\.sign\s*\(|createhmac\s*\(|crypto\.createhmac|\bsecret["'` + "`" + `]?\s*[:=]`)

// jwtSigningRetypeable lists the unnamed-credential types eligible for the
// signing-key upgrade: the generic entropy family, the keyword-labelled
// strings, the static call arguments and the fallback/supplemental detectors.
// Named token types (access_token, refresh_token, …) and URLs are excluded —
// a token is not key material, and a URL is not either.
var jwtSigningRetypeable = map[string]bool{
	"high_entropy_string":       true,
	"credential_context_string": true,
	"sensitive_call_arg":        true,
	"secret_key":                true,
	"api_key":                   true,
	"labelled_credential":       true,
	"env_fallback_secret":       true,
}

// retagJWTSigningSecret upgrades an unnamed credential to jwt_signing_secret
// when the surrounding context names a JWT/HMAC signing role. Only the generic
// families are eligible: a typed detector already named the value for what it
// is, and the jwt type belongs to the Supabase pass.
func retagJWTSigningSecret(f *Secret) {
	if !jwtSigningRetypeable[f.Type] {
		return
	}
	if len(f.Value) < 20 || f.Entropy < 3.8 {
		return
	}
	if !jwtSigningContextRe.MatchString(f.Context) && !jwtSigningContextRe.MatchString(f.Label) {
		return
	}
	f.Type = "jwt_signing_secret"
	f.Severity = "critical"
	f.Description = "potential JWT signing secret — allows minting arbitrary valid tokens"
	f.Confidence = determineConfidence(f.Type, f.Value, f.Entropy)
}

// validCloudflareAPIToken bounds the scoped token the way the provider issues
// it: tens of characters from the token alphabet, never a paragraph.
func validCloudflareAPIToken(v string) bool {
	if len(v) < 30 || len(v) > 100 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
			c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validFirebaseDatabaseURL accepts one lowercase label under one of the two
// provider domains. The verifier reuses this before building the probe URL, so
// a crafted value can never aim the request at another host.
func validFirebaseDatabaseURL(value string) bool {
	rest, ok := strings.CutPrefix(value, "https://")
	if !ok {
		return false
	}
	host := rest
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	label, ok := strings.CutSuffix(host, ".firebaseio.com")
	if !ok {
		label, ok = strings.CutSuffix(host, ".firebasedatabase.app")
	}
	if !ok || label == "" || len(label) > 63 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return label[0] != '-' && label[len(label)-1] != '-'
}

// ExtractSecrets finds the credentials in a body. It runs every detector,
// including the generic entropy family, and it unwraps the encodings a
// bundler leaves behind.
func ExtractSecrets(body []byte, sourceURL string) []Secret {
	return extractSecrets(body, sourceURL, false)
}

// ExtractTyped is ExtractSecrets without the generic entropy family: only
// the detectors that name a provider or a credential shape run. It is what a
// header block gets — a response header is a small, typed surface, and the
// entropy family turns every session id in a Set-Cookie into a finding.
func ExtractTyped(body []byte, sourceURL string) []Secret {
	return extractSecrets(body, sourceURL, true)
}

func extractSecrets(body []byte, sourceURL string, typedOnly bool) []Secret {
	text := string(body)
	lines := strings.Split(text, "\n")
	var secrets []Secret
	var generic []Secret
	seen := make(map[string]struct{})
	// Values a specific pattern has already named, so the generic detector does not
	// report the same string a second time as an unnamed high-entropy string.
	named := make(map[string]struct{})
	decodedBudget := maxDecodedBlobsPerBody
	cfgLike := configLikeURL(sourceURL)
	// The generic retry at a lower floor only makes sense from a config-like source;
	// anything above the threshold short-circuits the retry.
	entropyFloor := entropyThreshold
	if cfgLike {
		entropyFloor = cfgEntropyFloor
	}

	// scanFirebase runs the multi-field service-account check over one chunk.
	// All four markers must start inside a single firebaseWindowChars window;
	// the reported value is the client_email, which uniquely names the account.
	scanFirebase := func(chunk string, lineNum int, decodedLabel string) {
		var starts []int
		for _, re := range []*regexp.Regexp{firebaseTypeRe, firebaseKeyIDRe, firebaseEmailRe, firebaseKeyRe} {
			for _, m := range re.FindAllStringIndex(chunk, -1) {
				starts = append(starts, m[0])
			}
		}
		for _, start := range starts {
			end := start + firebaseWindowChars
			if end > len(chunk) {
				end = len(chunk)
			}
			window := chunk[start:end]
			if !firebaseTypeRe.MatchString(window) || !firebaseKeyIDRe.MatchString(window) ||
				!firebaseKeyRe.MatchString(window) {
				continue
			}
			em := firebaseEmailRe.FindStringSubmatch(window)
			if em == nil {
				continue
			}
			email := em[1]
			key := "firebase_service_account:" + email + ":" + sourceURL
			if decodedLabel != "" {
				key += ":" + decodedLabel
			}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			named[email] = struct{}{}

			project := "<project-id>"
			if pm := firebaseProjectRe.FindStringSubmatch(window); pm != nil {
				project = pm[1]
			}
			severity, description := "critical",
				"Firebase service account credential — full project admin access; revoke at console.firebase.google.com/project/"+project+"/settings/serviceaccounts"
			if decodedLabel != "" {
				severity = capDecodedSeverity(severity)
				description += " (" + decodedLabel + ")"
			}
			if cfgLike {
				description += " (from config-like file)"
			}
			context := strings.TrimSpace(chunk)
			if len(context) > 200 {
				context = context[:200] + "..."
			}
			secrets = append(secrets, Secret{
				Type:        "firebase_service_account",
				Value:       email,
				Context:     context,
				SourceURL:   sourceURL,
				LineNumber:  lineNum,
				Severity:    severity,
				Description: description,
				Entropy:     calculateEntropy(email),
				Confidence:  determineConfidence("firebase_service_account", email, calculateEntropy(email)),
			})
			return
		}
	}

	// scanChunk runs every pattern over one piece of text. decodedLabel marks a
	// pass over recovered content — a base64 blob or a decoded value — which is
	// labelled as such and never ranked above medium. skipGeneric leaves out
	// the entropy family, which is the noise: a header block or a decoded
	// string gets the typed detectors only.
	scanChunk := func(chunk string, lineNum int, decodedLabel string, floor float64, lookahead string, skipGeneric bool) {
		for _, p := range patterns {
			if p.generic && skipGeneric {
				continue
			}
			matches := p.regex.FindAllStringSubmatchIndex(chunk, -1)
			for _, match := range matches {
				var value string
				if len(match) > 3 && match[2] >= 0 {
					value = chunk[match[2]:match[3]]
				} else {
					value = chunk[match[0]:match[1]]
				}
				value = strings.Trim(value, `"'`)

				// A temporary-credential URL is not a leaked long-lived key: the access
				// key ID is public and the signature is the secret.
				if p.excludeContext != nil {
					start := match[0] - 80
					if start < 0 {
						start = 0
					}
					if p.excludeContext.MatchString(chunk[start:match[0]]) {
						continue
					}
				}
				// A multi-line shape (a PEM body) is checked against what follows the hit
				// in this chunk plus the lookahead line, because chunks are one line.
				if p.bodyCheck != nil {
					rest := chunk[match[1]:]
					if lookahead != "" {
						rest += "\n" + lookahead
					}
					if !p.bodyCheck(rest) {
						continue
					}
				}

				// Skip false positives. A UUID sitting next to a keyword is kept:
				// keys from Segment, PostHog and Algolia are UUID-shaped, while a
				// bare UUID in a bundle is noise.
				if isFalsePositive(value, !p.generic) {
					continue
				}

				key := p.typeName + ":" + value + ":" + sourceURL
				if decodedLabel != "" {
					key += ":" + decodedLabel
				}
				if _, ok := seen[key]; ok {
					continue
				}
				if p.claimless {
					if _, ok := named[value]; ok {
						continue
					}
				}
				validatorOk := p.validator == nil || p.validator(value)
				// A config-like source may carry weaker random material than the
				// default entropy threshold: retry the generic shape at the lower floor.
				if !validatorOk && p.generic && floor < entropyThreshold && entropyOk(value, floor) {
					validatorOk = true
				}
				if !validatorOk {
					continue
				}
				if p.generic {
					if _, ok := named[value]; ok {
						continue
					}
				}
				seen[key] = struct{}{}
				if !p.generic {
					named[value] = struct{}{}
				}

				entropy := calculateEntropy(value)
				confidence := determineConfidence(p.typeName, value, entropy)

				context := strings.TrimSpace(chunk)
				if len(context) > 200 {
					context = context[:200] + "..."
				}

				severity, description := p.severity, p.description
				if decodedLabel != "" {
					severity = capDecodedSeverity(severity)
					description += " (" + decodedLabel + ")"
				}
				if publicByDesignTypes[p.typeName] {
					severity = "low"
					if confidence == "high" {
						confidence = "medium"
					}
					description += " (public-by-design: verify the provider's access restriction)"
				}
				if !p.generic {
					if valueInsideURL(chunk, value) {
						description += " (value appears in a URL)"
					}
				}
				if cfgLike {
					description += " (from config-like file)"
				}
				// A value assigned under a client-build env prefix is public by
				// construction: Vite inlines VITE_*, Next.js inlines
				// NEXT_PUBLIC_*, CRA uses REACT_APP_* and Expo uses
				// EXPO_PUBLIC_*. The build ships the literal to every visitor,
				// so the finding escalates one tier and says why. The generic
				// entropy family is exempt — it already sits at low and a
				// Vite bundle is full of env names.
				if !p.generic && clientBuildPrefixRe.MatchString(chunk) {
					severity = bumpSecretSeverity(severity)
					description += " — client-build prefix — value is public by construction (VITE_/NEXT_PUBLIC_/REACT_APP_/EXPO_PUBLIC_)"
				}
				// The OpenAI SDK's browser escape hatch: dangerouslyAllowBrowser
				// in the surrounding context means the key executes in every
				// visitor's browser, whatever the build prefix says.
				if !p.generic {
					lo := match[0] - 300
					if lo < 0 {
						lo = 0
					}
					hi := match[1] + 300
					if hi > len(chunk) {
						hi = len(chunk)
					}
					if dangerouslyAllowBrowserRe.MatchString(chunk[lo:hi]) {
						severity = bumpSecretSeverity(severity)
						description += " — OpenAI SDK in browser context (dangerouslyAllowBrowser: true) — key is exposed to every visitor"
					}
				}
				// credential_context_string carries the scanner's least certain
				// claims: an assignment-shaped literal no typed detector owns.
				// Three cheap sub-classifiers demote the shapes that are config,
				// not credentials, before triage ever sees them.
				if p.typeName == "credential_context_string" {
					lo := match[0] - 200
					if lo < 0 {
						lo = 0
					}
					hi := match[1] + 200
					if hi > len(chunk) {
						hi = len(chunk)
					}
					if note := credentialContextNote(value, chunk[lo:hi]); note != "" {
						severity = "info"
						description += " — " + note
					}
				}
				// An unnamed bearer with no prefix has no verifier, but the
				// request that carries it usually names its API host nearby.
				// A known provider retypes the finding; any other HTTPS URL
				// at least says where the token was sent.
				typeName := p.typeName
				if p.typeName == "access_token" || p.typeName == "bearer_token" {
					lo := match[0] - 400
					if lo < 0 {
						lo = 0
					}
					hi := match[1] + 400
					if hi > len(chunk) {
						hi = len(chunk)
					}
					if retype, host := accessTokenContext(chunk[lo:hi], match[0]-lo); host != "" {
						verb := "used with"
						if retype != "" {
							typeName = retype
							verb = "sent to"
						}
						description += " — Bearer token " + verb + " " + host
					}
				}

				found := Secret{
					Type:        typeName,
					Value:       value,
					Context:     context,
					SourceURL:   sourceURL,
					LineNumber:  lineNum,
					Severity:    severity,
					Description: description,
					Entropy:     entropy,
					Confidence:  confidence,
				}
				if p.generic {
					generic = append(generic, found)
					continue
				}
				secrets = append(secrets, found)
			}
		}
		scanFirebase(chunk, lineNum, decodedLabel)
	}

	for lineNum, line := range lines {
		// Split long lines to prevent OOM on minified JS
		for _, chunk := range splitLongLine(line) {
			scanChunk(chunk, lineNum+1, "", entropyFloor, pemLookahead(lines, lineNum), typedOnly)
			if decodedBudget <= 0 {
				continue
			}
			// A blob that decodes to text is unwrapped once, so config shipped as base64 and
			// unpacked with atob() is scanned as the text it really is. One level only: a
			// blob inside a blob stays out. The entropy family does not run on it: a
			// decoded blob is derived text, and the noise it adds is not worth reading.
			for _, blob := range base64BlobPattern.FindAllString(chunk, -1) {
				if decodedBudget <= 0 {
					break
				}
				plain, ok := decodeBase64Text(blob)
				if !ok {
					continue
				}
				decodedBudget--
				scanChunk(plain, lineNum+1, "base64-decoded", entropyThreshold, "", true)
			}
			// The encodings a bundler leaves behind: a value split across
			// literals, a list of character codes, an escape sequence, a
			// percent-encoded string. Each recovered string is scanned on its
			// own and labelled with the technique that recovered it.
			for _, dec := range decodeChunk(chunk, lineNum+1, decodedBudget) {
				if decodedBudget <= 0 {
					break
				}
				decodedBudget--
				scanChunk(dec.text, dec.line, dec.label, entropyThreshold, "", true)
			}
		}
	}

	// Collapse cross-type duplicates: the bare api_key keyword claims anything labelled apiKey
	// even when a provider-specific pattern claims the same value, which stored one key twice
	// under two types. Keep the specific type, because after it is known the generic label adds
	// nothing to triage.
	deduped := secrets[:0]
	pick := make(map[string]int, len(secrets))
	for i, f := range secrets {
		if j, ok := pick[f.Value]; !ok {
			pick[f.Value] = i
		} else if isFallbackType(secrets[j].Type) && !isFallbackType(f.Type) {
			pick[f.Value] = i
		}
	}
	for i, f := range secrets {
		if pick[f.Value] == i {
			deduped = append(deduped, f)
		}
	}
	secrets = deduped

	// Typed-detector precedence: a database URL whose password segment is itself
	// a typed credential (ghp_…, sk-…) belongs to that detector — the specific
	// pattern already claimed the password on the same chunk.
	kept := secrets[:0]
	for _, f := range secrets {
		if f.Type == "database_connection_string" {
			if pw := connStringPassword(f.Value); pw != "" && matchesTypedSecretShape(pw) {
				continue
			}
		}
		kept = append(kept, f)
	}
	secrets = kept

	// Data-quality classifiers: URL-credential noise, JWT expiry/issuer and the
	// PEM key-type note all run on the deduplicated set, before the Supabase
	// re-tag (a service_role JWT must still reach critical regardless of what
	// the JWT classifier made of its claims).
	for i := range secrets {
		classifyCredentialInURL(&secrets[i])
		classifyJWT(&secrets[i])
		if secrets[i].Type == "private_key_pem" {
			if note := notePrivateKeyPEM(secrets[i].Value); note != "" {
				secrets[i].Description += " — " + note
			}
		}
	}

	// A Supabase service_role key is an API key with row-level security switched
	// off; it travels in the same JWT shape as every other token, so the upgrade
	// happens on the decoded claim rather than in the pattern table. The decoded
	// cap still applies: a key unwrapped from base64 stays medium.
	for i := range secrets {
		f := &secrets[i]
		if f.Type != "jwt" || jwtClaimString(f.Value, "role") != "service_role" ||
			!strings.Contains(jwtClaimString(f.Value, "iss"), "supabase") {
			continue
		}
		severity := "critical"
		description := "Supabase service_role JWT (full database access — bypasses row-level security)"
		if strings.Contains(f.Description, "(base64-decoded)") {
			severity = "medium"
			description += " (base64-decoded)"
		}
		f.Type, f.Severity, f.Description = "supabase_service_role_jwt", severity, description
	}

	// A minified bundle yields far more high-entropy strings than anyone will read.
	// Keep the ones carrying the most entropy and drop the tail.
	if len(generic) > maxEntropyHitsPerBody {
		sort.Slice(generic, func(i, j int) bool { return generic[i].Entropy > generic[j].Entropy })
		generic = generic[:maxEntropyHitsPerBody]
	}
	out := append(secrets, generic...)
	// The signing-key retype runs on the merged set: the generic family is
	// appended only now, so it could not participate in the classifier pass.
	for i := range out {
		retagJWTSigningSecret(&out[i])
	}
	// Downgrade generic hits whose context identifies them as webpack internals.
	// These are chunk hashes, nonces and framework base64 blobs — not credentials.
	for i := range out {
		if out[i].Type != "high_entropy_string" {
			continue
		}
		if credentialWebpackContextRe.MatchString(out[i].Context) {
			out[i].Severity = "info"
			out[i].Description = "High-entropy string in webpack/build-tool context — likely a chunk hash or nonce"
		}
	}
	return out
}

func validateJWT(token string) bool {
	parts := strings.Split(token, ".")
	return len(parts) == 3
}

func validateNotPlaceholder(value string) bool {
	placeholders := []string{
		"your_password", "your_secret", "your_key", "your_token",
		"changeme", "change_me", "replace_me", "replace_me",
		"xxxxxxxx", "********", "password123", "admin123",
		"test123", "secret123", "api_key_here", "insert_key_here",
		// SecretBench-style placeholders the bare keywords keep admitting.
		"placeholder", "notarealkey", "dummy_value", "sample_key",
		"example_key", "replace_with", "enter_your", "your_api_key",
		"default_value", "lorem", "tobereplaced", "insert_token_here",
	}
	lower := strings.ToLower(value)
	for _, ph := range placeholders {
		if strings.Contains(lower, ph) {
			return false
		}
	}
	return true
}

func GroupBySeverity(secrets []Secret) map[string][]Secret {
	groups := make(map[string][]Secret)
	for _, s := range secrets {
		groups[s.Severity] = append(groups[s.Severity], s)
	}
	return groups
}

func GroupByType(secrets []Secret) map[string][]Secret {
	groups := make(map[string][]Secret)
	for _, s := range secrets {
		groups[s.Type] = append(groups[s.Type], s)
	}
	return groups
}

func FilterBySeverity(secrets []Secret, minSeverity string) []Secret {
	severityOrder := map[string]int{
		"low":      0,
		"medium":   1,
		"high":     2,
		"critical": 3,
	}
	minLevel := severityOrder[minSeverity]
	var filtered []Secret
	for _, s := range secrets {
		if severityOrder[s.Severity] >= minLevel {
			filtered = append(filtered, s)
		}
	}
	return filtered
}

// calculateEntropy computes Shannon entropy of a string.
// Higher entropy indicates more randomness, typical of real secrets.
func calculateEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]int)
	for _, r := range s {
		freq[r]++
	}
	entropy := 0.0
	length := float64(len(s))
	for _, count := range freq {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// determineConfidence assigns a confidence level based on secret type and entropy.
// Returns "high", "medium", or "low".
func determineConfidence(secretType, value string, entropy float64) string {
	// High-confidence prefixes that strongly indicate real secrets
	highConfidencePrefixes := map[string]bool{
		"AKIA":     true, // AWS Access Key ID
		"ghp_":     true, // GitHub Personal Access Token
		"gho_":     true, // GitHub OAuth Token
		"ghu_":     true, // GitHub User Token
		"ghs_":     true, // GitHub Server Token
		"ghr_":     true, // GitHub Refresh Token
		"glpat-":   true, // GitLab Personal Access Token
		"sk_live_": true, // Stripe Live Secret Key
		"sk_test_": true, // Stripe Test Secret Key
		"xoxb-":    true, // Slack Bot Token
		"xoxp-":    true, // Slack User Token
		"xoxa-":    true, // Slack App Token
		"xoxs-":    true, // Slack Config Token
		"xoxr-":    true, // Slack Refresh Token
		"eyJ":      true, // JWT (starts with base64 encoded header)
		"SG.":      true, // SendGrid API Key
		"key-":     true, // Mailgun API Key
		"GOCSPX-":  true, // Google OAuth client secret
		"xapp-":    true, // Slack app-level token (Socket Mode)
		"hf_":      true, // Hugging Face token
		"sk.eyJ":   true, // Mapbox secret token
		"sntrys_":  true, // Sentry org auth token
		"sntryu_":  true, // Sentry user auth token
		"xkeysib-": true, // Brevo API key
	}

	// Check for high-confidence prefixes
	for prefix := range highConfidencePrefixes {
		if strings.HasPrefix(value, prefix) {
			return "high"
		}
	}

	// Type-based confidence
	highConfidenceTypes := map[string]bool{
		"aws_access_key_id":         true,
		"aws_secret_access_key":     true,
		"github_token":              true,
		"gitlab_token":              true,
		"stripe_secret_key":         true,
		"stripe_secret_key_test":    true,
		"slack_token":               true,
		"sendgrid_api_key":          true,
		"mailgun_api_key":           true,
		"jwt":                       true,
		"private_key_pem":           true,
		"ssh_private_key_pem":       true,
		"telegram_bot_token":        true,
		"razorpay_key_secret":       true,
		"supabase_service_role_jwt": true,
		"resend_token":              true,
	}

	if highConfidenceTypes[secretType] {
		// Even for high-confidence types, verify entropy
		if entropy > 3.5 {
			return "high"
		}
		return "medium"
	}

	// Entropy-based confidence for other types
	// Hex strings: max entropy ~4.0 (16 chars)
	// Base64 strings: max entropy ~6.0 (64 chars)
	// Alphanumeric: max entropy ~5.17 (62 chars)
	isHex := isHexOnly(value)
	isBase64 := base64ValuePattern.MatchString(value)

	if isHex && entropy > 3.5 {
		return "high"
	}
	if isBase64 && entropy > 4.2 {
		return "high"
	}
	if entropy > 4.0 {
		return "high"
	}
	if entropy > 3.0 {
		return "medium"
	}
	return "low"
}

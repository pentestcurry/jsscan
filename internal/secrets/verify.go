package secrets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"jsscan/internal/netguard"
)

// This file is the opt-in ACTIVE verification pass. It is deliberately narrow:
// only read-only provider checks, only for credentials a detector already
// found, max 50 probes per pass, every request is the provider's own endpoint
// doing exactly what the key holder does. Nothing is mutated, nothing is
// reminder-blasted — the goal is flipping "looks like a GitHub token" into
// "this GitHub token works", so the user knows what to revoke first.

// Candidate is one (type, value) pair the verifier may probe.
type Candidate struct {
	Type  string
	Value string
	// Secret is the paired secret for credential pairs that cannot be checked alone —
	// AWS signs a request with the access key *and* the secret access key, so an access
	// key ID on its own is unverifiable. Empty means "no pair available".
	Secret string
}

// Verdict is the outcome of one active check. Verified=false includes both
// "rejected by the provider" and "probe failed/inconclusive" — callers must not
// treat a false or inconclusive verdict as evidence the key is dead.
type Verdict struct {
	Type     string
	Value    string
	Verified bool
	Detail   string // short human note (status/condition), never the key itself
}

// verifiableMaps which detector types have a safe live check. Publishable and
// public-by-design keys are deliberately absent — a public key is not a finding.
var verifiableTypes = map[string]bool{
	"github_token":           true,
	"slack_token":            true,
	"stripe_secret_key":      true,
	"stripe_secret_key_test": true,
	"stripe_restricted_key":  true,
	"google_api_key":         true,
	// AWS is verifiable only as a pair: the verifier signs GetCallerIdentity with the
	// access key id and the co-located secret access key.
	"aws_access_key_id": true,
	// Provider keys with a read-only "who am I" endpoint of their own.
	"twilio_api_key":       true,
	"openai_api_key":       true,
	"anthropic_api_key":    true,
	"sendgrid_api_key":     true,
	"shopify_access_token": true,
	"npm_token":            true,
	// database_url carries host:port, so reachability is the only claim a probe can
	// support: a TCP connect, no credentials and no query.
	"database_url": true,
	// Tier-1 batch (Oct 2026): each provider ships a read-only identity endpoint that
	// answers 200 only while the credential is live.
	"telegram_bot_token":        true,
	"discord_webhook_url":       true,
	"mapbox_secret_token":       true,
	"huggingface_token":         true,
	"sentry_auth_token":         true,
	"brevo_api_key":             true,
	"resend_token":              true,
	"supabase_service_role_jwt": true,
	// The long tail (patterns.go). Each of these providers ships a read-only
	// identity endpoint that answers 200 only while the credential is live.
	"github_fine_grained_pat": true,
	"gitlab_routable_pat":     true,
	"notion_api_token":        true,
	"datadog_access_token":    true,
	// The AI-provider batch (2026): each provider ships a read-only identity
	// endpoint that answers 200 only while the credential is live.
	"openrouter_api_key":  true,
	"groq_api_key":        true,
	"xai_api_key":         true,
	"replicate_api_token": true,
	// The provider batch (2026-10-21): each provider ships a read-only
	// identity endpoint that answers 200 only while the credential is live.
	"contentful_personal_access_token": true,
	"doppler_token":                    true,
	"airtable_personal_access_token":   true,
	"mailgun_private_key":              true,
	// The provider batch, second half (2026-10-22): two read-only identity
	// endpoints. The Zapier catch-hook and the Monday token ship without one
	// and say why in noVerifier.
	"supabase_project_key":      true,
	"notion_integration_secret": true,
	// The keyword-anchored batch (2026-10-22): each ships a read-only
	// identity endpoint. The Autodesk pair, Algolia, html2pdf, MailerLite
	// and ConvertKit ship without one and say why in noVerifier.
	"apollo_api_key":              true,
	"bitly_access_token":          true,
	"miro_api_token":              true,
	"figma_personal_access_token": true,
	"clerk_secret_key":            true,
	"pdfshift_api_key":            true,
	"pdflayer_api_key":            true,
	// Deliberately absent from the long tail: microsoft_teams_webhook (a
	// webhook answers a GET with an error whether or not it is live, and the
	// only way to know is to post, which the rules forbid), the keyword-
	// anchored client secrets that need their paired client id, and the
	// Linear, Atlassian, Intercom, HubSpot and Mailchimp types whose
	// endpoints answer on a path the credential does not name.
}

// VerifiableTypes reports the detector types covered by the active verifier.
func VerifiableTypes() map[string]bool {
	out := make(map[string]bool, len(verifiableTypes))
	for k := range verifiableTypes {
		out[k] = true
	}
	return out
}

const (
	verifyConcurrency = 5
	verifyTimeout     = 5 * time.Second
	verifyBodyCap     = 8 * 1024
	// verifyMaxChecks bounds outbound traffic even on a scan full of keys.
	verifyMaxChecks = 50
	// providerGap throttles same-provider requests so a pile of keys for one
	// provider cannot turn into a burst.
	providerGap = 250 * time.Millisecond
)

// Probe targets are package vars so tests can point at a loopback server.
// Production values are the providers' own read-only endpoints.
var (
	githubUserURL      = "https://api.github.com/user"
	slackAuthTestURL   = "https://slack.com/api/auth.test"
	stripeChargesURL   = "https://api.stripe.com/v1/charges?limit=1"
	googleGeocodeURL   = "https://maps.googleapis.com/maps/api/geocode/json?address=1600+Amphitheatre+Parkway,+Mountain+View,+CA"
	openAIModelsURL    = "https://api.openai.com/v1/models"
	anthropicModelsURL = "https://api.anthropic.com/v1/models"
	sendgridProfileURL = "https://api.sendgrid.com/v3/user/profile"
	npmWhoamiURL       = "https://registry.npmjs.org/-/whoami"
	// twilioAccountsURLPrefix has the credential's SID appended, with .json.
	twilioAccountsURLPrefix = "https://api.twilio.com/2010-04-01/Accounts/"

	// Tier-1 batch probe targets. Each is the provider's own read-only "who am I"
	// endpoint; the value only ever goes into the header, path segment or query the
	// provider itself defines for it.
	telegramGetMePrefix    = "https://api.telegram.org/bot" // + token + "/getMe"
	mapboxTokensURL        = "https://api.mapbox.com/tokens/v2?access_token="
	huggingFaceWhoamiURL   = "https://huggingface.co/api/whoami-v2"
	sentryOrganizationsURL = "https://sentry.io/api/0/organizations/"
	brevoAccountURL        = "https://api.brevo.com/v3/account"
	resendDomainsURL       = "https://api.resend.com/domains"

	// The long tail's identity endpoints. Each is the provider's own read-only
	// "who am I" call; the value only ever goes into the header the provider
	// itself defines for it.
	gitlabUserURL      = "https://gitlab.com/api/v4/user"
	notionMeURL        = "https://api.notion.com/v1/users/me"
	datadogValidateURL = "https://api.datadoghq.com/api/v1/validate"

	// The AI-provider batch (2026). Each is a read-only identity endpoint:
	// one GET, no write, no list.
	openRouterKeyURL    = "https://openrouter.ai/api/v1/key"
	groqModelsURL       = "https://api.groq.com/openai/v1/models"
	xaiKeyURL           = "https://api.x.ai/v1/api-key"
	replicatePredictURL = "https://api.replicate.com/v1/predictions"

	// The provider batch (2026-10-21). Each is a read-only GET against the
	// provider's own identity endpoint: nothing is created, listed or deleted.
	contentfulOrgsURL = "https://api.contentful.com/organizations"
	dopplerMeURL      = "https://api.doppler.com/v3/me"
	airtableWhoamiURL = "https://api.airtable.com/v0/meta/whoami"
	mailgunDomainsURL = "https://api.mailgun.net/v3/domains"

	// The provider batch, second half (2026-10-22). Two read-only GETs against
	// the provider's own endpoint; the other two families in the batch ship
	// without a verifier and say why in noVerifier.
	supabaseProjectsURL = "https://api.supabase.com/v1/projects"
	notionUsersURL      = "https://api.notion.com/v1/users"

	// The keyword-anchored batch (2026-10-22). Each is a read-only GET against
	// the provider's own endpoint — nothing is created, listed or deleted.
	apolloUsersURL     = "https://api.apollo.io/api/v1/users/me"
	bitlyUserURL       = "https://api-ssl.bitly.com/v4/user"
	miroMeURL          = "https://api.miro.com/v1/users/me"
	figmaMeURL         = "https://api.figma.com/v1/me"
	clerkInstanceURL   = "https://api.clerk.com/v1/instance"
	pdfshiftUsageURL   = "https://api.pdfshift.io/v3/credits/usage"
	pdflayerCreditsURL = "https://api.pdflayer.com/api/credits"
)

// supabaseRESTURL builds the PostgREST root for a project ref; a test swaps it for a
// loopback server. The ref is charset-checked before it reaches the host, so a crafted
// token cannot aim the probe at an arbitrary address.
var supabaseRESTURL = func(ref string) string {
	return "https://" + ref + ".supabase.co/rest/v1/"
}

// discordProbeHosts allows only Discord's own hosts: the webhook URL is itself the
// credential, so the check refuses to GET any address a crafted value might name.
var discordProbeHosts = []string{
	"https://discord.com/",
	"https://discordapp.com/",
	"https://ptb.discord.com/",
	"https://canary.discord.com/",
}

// dbDial is netguard's pinned dialer in production; a test swaps it to reach a loopback
// listener. Every database_url probe goes through it, so a found connection string can
// never become an SSRF probe against a private address.
var dbDial = netguard.DialContext

// Verify runs the bounded worker pool over the candidates. Duplicate values are
// probed once regardless of how many bundles contained them (the caller usually
// deduplicates too, but the pool is the last line of defence).
func Verify(ctx context.Context, cands []Candidate) []Verdict {
	seen := make(map[string]struct{}, len(cands))
	unique := make([]Candidate, 0, len(cands))
	for _, c := range cands {
		if !verifiableTypes[c.Type] || c.Value == "" {
			continue
		}
		key := c.Type + "\x00" + c.Value
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, c)
	}
	if len(unique) > verifyMaxChecks {
		unique = unique[:verifyMaxChecks]
	}

	limiter := &providerLimiter{last: map[string]time.Time{}}
	client := &http.Client{Timeout: verifyTimeout}

	out := make([]Verdict, 0, len(unique))
	work := make(chan Candidate)
	var mu sync.Mutex
	var wg sync.WaitGroup
	workers := verifyConcurrency
	if len(unique) < workers {
		workers = len(unique)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range work {
				ok, detail := c.check(ctx, client, limiter)
				mu.Lock()
				out = append(out, Verdict{Type: c.Type, Value: c.Value, Verified: ok, Detail: detail})
				mu.Unlock()
			}
		}()
	}
	for _, c := range unique {
		select {
		case work <- c:
		case <-ctx.Done():
			close(work)
			wg.Wait()
			return out
		}
	}
	close(work)
	wg.Wait()
	return out
}

// providerLimiter spaces requests to one provider apart so a pile of keys for
// that provider cannot turn into a burst.
type providerLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (p *providerLimiter) wait(provider string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	next := p.last[provider].Add(providerGap)
	if next.After(now) {
		time.Sleep(next.Sub(now))
		now = next
	}
	p.last[provider] = now
}

func (c Candidate) provider() string {
	switch c.Type {
	case "github_token":
		return "github"
	case "slack_token":
		return "slack"
	case "stripe_secret_key", "stripe_secret_key_test", "stripe_restricted_key":
		return "stripe"
	case "google_api_key":
		return "google"
	case "aws_access_key_id":
		return "aws"
	case "twilio_api_key":
		return "twilio"
	case "openai_api_key":
		return "openai"
	case "anthropic_api_key":
		return "anthropic"
	case "sendgrid_api_key":
		return "sendgrid"
	case "shopify_access_token":
		return "shopify"
	case "npm_token":
		return "npm"
	case "database_url":
		return "database"
	case "telegram_bot_token":
		return "telegram"
	case "discord_webhook_url":
		return "discord"
	case "mapbox_secret_token":
		return "mapbox"
	case "huggingface_token":
		return "huggingface"
	case "sentry_auth_token":
		return "sentry"
	case "brevo_api_key":
		return "brevo"
	case "resend_token":
		return "resend"
	case "supabase_service_role_jwt":
		return "supabase"
	case "github_fine_grained_pat":
		return "github"
	case "gitlab_routable_pat":
		return "gitlab"
	case "notion_api_token":
		return "notion"
	case "datadog_access_token":
		return "datadog"
	case "openrouter_api_key":
		return "openrouter"
	case "groq_api_key":
		return "groq"
	case "xai_api_key":
		return "xai"
	case "replicate_api_token":
		return "replicate"
	case "contentful_personal_access_token":
		return "contentful"
	case "doppler_token":
		return "doppler"
	case "airtable_personal_access_token":
		return "airtable"
	case "mailgun_private_key":
		return "mailgun"
	case "supabase_project_key":
		return "supabase"
	case "notion_integration_secret":
		return "notion"
	case "apollo_api_key":
		return "apollo"
	case "bitly_access_token":
		return "bitly"
	case "miro_api_token":
		return "miro"
	case "figma_personal_access_token":
		return "figma"
	case "clerk_secret_key":
		return "clerk"
	case "pdfshift_api_key":
		return "pdfshift"
	case "pdflayer_api_key":
		return "pdflayer"
	}
	return "other"
}

func (c Candidate) check(ctx context.Context, client *http.Client, limiter *providerLimiter) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	limiter.wait(c.provider())

	var (
		req  *http.Request
		err  error
		code int
		body []byte
	)
	switch c.Type {
	case "aws_access_key_id":
		if c.Secret == "" {
			// An access key id alone cannot be signed with, so there is nothing to ask
			// AWS — reported as not verified rather than guessed at.
			return false, "no paired secret in this scan"
		}
		return verifyAWSPair(ctx, client, c.Value, c.Secret)

	case "github_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, githubUserURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		req.Header.Set("Accept", "application/vnd.github+json")
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "github_fine_grained_pat":
		// The fine-grained token is a bearer like the classic one, and the
		// read-only identity endpoint is the same.
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, githubUserURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		req.Header.Set("Accept", "application/vnd.github+json")
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "gitlab_routable_pat":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, gitlabUserURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("PRIVATE-TOKEN", c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "notion_api_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, notionMeURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		req.Header.Set("Notion-Version", "2022-06-28")
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "datadog_access_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, datadogValidateURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("DD-API-KEY", c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	// The AI-provider batch: one bearer GET each, against the provider's own
	// identity endpoint. Nothing is created, listed or deleted.
	case "openrouter_api_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, openRouterKeyURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "groq_api_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, groqModelsURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "xai_api_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, xaiKeyURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "replicate_api_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, replicatePredictURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	// The provider batch: one GET each, against the provider's own identity
	// endpoint. Nothing is created, listed or deleted.
	case "contentful_personal_access_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, contentfulOrgsURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "doppler_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, dopplerMeURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "airtable_personal_access_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, airtableWhoamiURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "mailgun_private_key":
		// Mailgun authenticates with the API key as a basic-auth password.
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, mailgunDomainsURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.SetBasicAuth("api", c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "supabase_project_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, supabaseProjectsURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "notion_integration_secret":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, notionUsersURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		req.Header.Set("Notion-Version", "2022-06-28")
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		// Notion answers 401 for a bad key and 403 for a live one whose
		// integration may not read this endpoint, so both mean the key works.
		return code == http.StatusOK || code == http.StatusForbidden, probeNote(code)

	// The keyword-anchored batch: one GET each, against the provider's own
	// identity endpoint. Nothing is created, listed or deleted.
	case "apollo_api_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, apolloUsersURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("x-api-key", c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "bitly_access_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, bitlyUserURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "miro_api_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, miroMeURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		req.Header.Set("Accept", "application/json")
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "figma_personal_access_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, figmaMeURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("X-Figma-Token", c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		// Figma answers 403 for every authentication failure, so a 403 is a
		// dead token — the opposite of Notion's rule.
		return code == http.StatusOK, probeNote(code)

	case "clerk_secret_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, clerkInstanceURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "pdfshift_api_key":
		// PDFShift authenticates with the key as a basic-auth password.
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, pdfshiftUsageURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.SetBasicAuth("api", c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "pdflayer_api_key":
		// PDFLayer takes the key as a query parameter.
		req, err = http.NewRequestWithContext(ctx, http.MethodGet,
			pdflayerCreditsURL+"?access_key="+url.QueryEscape(c.Value), nil)
		if err != nil {
			return false, "build error"
		}
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "slack_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, slackAuthTestURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		ok := code == http.StatusOK && jsonHasOKTrue(body)
		return ok, probeNote(code)

	case "stripe_secret_key", "stripe_secret_key_test", "stripe_restricted_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, stripeChargesURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Basic "+basicAuth(c.Value, "")) // Basic auth per spec
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "google_api_key":
		// Read-only geocode ping; the key-restriction response is the verdict:
		// a 200 with OK/ZERO_RESULTS means the key is live and unrestricted enough
		// for Maps. REQUEST_DENIED / 403 means restricted or dead.
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, googleGeocodeURL+"&key="+c.Value, nil)
		if err != nil {
			return false, "build error"
		}
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		status := jsonPath(body, "status")
		switch status {
		case "OK", "ZERO_RESULTS":
			return true, "maps status " + status
		case "REQUEST_DENIED":
			return false, "request_denied (restricted or dead)"
		default:
			if code == http.StatusOK {
				return false, "inconclusive (" + status + ")"
			}
			return false, probeNote(code)
		}

	case "twilio_api_key":
		// Accounts/{SID} with the key as basic-auth username: a live key answers 200.
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, twilioAccountsURLPrefix+c.Value+".json", nil)
		if err != nil {
			return false, "build error"
		}
		req.SetBasicAuth(c.Value, "")
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "openai_api_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, openAIModelsURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "anthropic_api_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, anthropicModelsURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("x-api-key", c.Value)
		req.Header.Set("anthropic-version", "2023-06-01")
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "sendgrid_api_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, sendgridProfileURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "shopify_access_token":
		// Shopify tokens are shop-scoped: the shop hostname is not encoded in the token
		// itself. Without the source URL this cannot be verified — report honestly rather
		// than probing example.myshopify.com and returning a misleading false negative.
		if c.Secret == "" {
			return false, "shop hostname required (set Candidate.Secret to the myshopify.com host)"
		}
		shopURL := "https://" + c.Secret + "/admin/api/2024-01/shop.json"
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, shopURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("X-Shopify-Access-Token", c.Value)
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "npm_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, npmWhoamiURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "telegram_bot_token":
		// getMe is the bot's own read-only identity call: 200 with ok:true proves the
		// token is live without sending anything or reading any chat.
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, telegramGetMePrefix+c.Value+"/getMe", nil)
		if err != nil {
			return false, "build error"
		}
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		ok := code == http.StatusOK && jsonHasOKTrue(body)
		return ok, probeNote(code)

	case "discord_webhook_url":
		// GET returns the webhook's metadata; posting needs POST, which the verifier
		// never issues. The host allowlist keeps a crafted value from aiming the probe
		// at an arbitrary address.
		allowed := false
		for _, p := range discordProbeHosts {
			if strings.HasPrefix(c.Value, p) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false, "host not allowed"
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, c.Value, nil)
		if err != nil {
			return false, "build error"
		}
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "mapbox_secret_token":
		// Listing the account's own tokens: 200 proves the secret token is live. A
		// token narrowly scoped away from tokens:read can answer 403 while live; the
		// check is deliberately literal about 200 and says so here.
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, mapboxTokensURL+url.QueryEscape(c.Value), nil)
		if err != nil {
			return false, "build error"
		}
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "huggingface_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, huggingFaceWhoamiURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "sentry_auth_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, sentryOrganizationsURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "brevo_api_key":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, brevoAccountURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("api-key", c.Value)
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "resend_token":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, resendDomainsURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		if code == http.StatusOK {
			return true, probeNote(code)
		}
		// Sending-only keys are refused by /domains by scope, not by liveness: the
		// provider names the refusal, so it is reported as live-but-restricted
		// instead of dead.
		if (code == http.StatusUnauthorized || code == http.StatusForbidden) && strings.Contains(string(body), "restricted") {
			return true, "live but scope-restricted"
		}
		return false, probeNote(code)

	case "supabase_service_role_jwt":
		// The REST root answers 200 to an accepted key and 401 once revoked — no table
		// is read. The project host comes from the token's own ref/iss claim,
		// charset-checked so a crafted token cannot aim the probe elsewhere.
		ref, ok := supabaseProjectRef(c.Value)
		if !ok {
			return false, "no project ref in token"
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, supabaseRESTURL(ref), nil)
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("apikey", c.Value)
		req.Header.Set("Authorization", "Bearer "+c.Value)
		if code, _, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		return code == http.StatusOK, probeNote(code)

	case "database_url":
		return verifyDatabaseReachable(ctx, c.Value)
	}
	return false, "unsupported type"
}

// verifyDatabaseReachable opens a TCP connection to a database URL's host:port and
// closes it — no credentials, no query, no protocol handshake, because reachability is
// the only claim a bare connection string can support. The dial is netguard-pinned, so
// a URL pointing at a private address is refused rather than probed.
func verifyDatabaseReachable(ctx context.Context, rawURL string) (bool, string) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false, "unparseable url"
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "postgres", "postgresql":
			port = "5432"
		case "mysql":
			port = "3306"
		case "mongodb", "mongodb+srv":
			port = "27017"
		default:
			return false, "unknown scheme"
		}
	}
	dctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	conn, err := dbDial(dctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return false, "connect failed"
	}
	_ = conn.Close()
	return true, "tcp " + port + " accepted"
}

func doProbe(client *http.Client, req *http.Request) (int, []byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, verifyBodyCap))
	return resp.StatusCode, body, nil
}

func probeNote(code int) string {
	switch {
	case code == 200:
		return "http 200"
	case code == 401 || code == 403:
		return "rejected by provider"
	default:
		return "http " + dtoa(code)
	}
}

func jsonHasOKTrue(body []byte) bool {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return false
	}
	ok, _ := m["ok"].(bool)
	return ok
}

func jsonPath(body []byte, field string) string {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return ""
	}
	s, _ := m[field].(string)
	return s
}

func basicAuth(user, pass string) string {
	// RFC 7617 wire format: base64("user:pass").
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

func dtoa(n int) string {
	return strconv.Itoa(n)
}

// supabaseProjectRef derives the project host label from a service-role JWT: the
// payload carries the project id in "ref"; tokens without it carry the host in "iss"
// (https://<ref>.supabase.co/auth/v1). Either way the label must look like a Supabase
// project id, so a crafted token cannot point the probe at an arbitrary host.
func supabaseProjectRef(token string) (string, bool) {
	if ref := jwtClaimString(token, "ref"); validSupabaseRef(ref) {
		return ref, true
	}
	if iss := jwtClaimString(token, "iss"); iss != "" {
		if u, err := url.Parse(iss); err == nil && strings.HasSuffix(u.Hostname(), ".supabase.co") {
			if ref := strings.TrimSuffix(u.Hostname(), ".supabase.co"); validSupabaseRef(ref) {
				return ref, true
			}
		}
	}
	return "", false
}

// validSupabaseRef bounds a project id to the lowercase alphanumeric shape Supabase
// issues; anything else (a dot, a port, a path) is refused before it reaches a host.
func validSupabaseRef(ref string) bool {
	if len(ref) < 10 || len(ref) > 30 {
		return false
	}
	for _, r := range ref {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

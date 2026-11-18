package secrets

import (
	"bytes"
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
	// Context carries the context keys a check needs but the value does not encode:
	// the Algolia application id, the Shopify shop host, and the token_meta_json
	// claims (org, tenant, account id, …). A check that requires one reports
	// "context missing: <key>" rather than probing a guessed endpoint.
	Context map[string]string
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
	// Algolia is verifiable only with its application id, which the value does
	// not encode; the context facet supplies it.
	"algolia_admin_key": true,
	// The provider batch (2026-10-23): one read-only identity GET each.
	"pagerduty_token":               true,
	"posthog_api_key":               true,
	"circleci_token":                true,
	"grafana_service_account_token": true,
	// The E1 AI-provider batch: DeepSeek and Vercel have a balance/user read;
	// the Hugging Face organization token shares the whoami endpoint.
	"deepseek_api_key":      true,
	"vercel_api_token":      true,
	"huggingface_org_token": true,
	// Okta is verifiable only against the org domain the bundle names.
	"okta_api_token":       true,
	"netlify_access_token": true,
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
	"firebase_database_url":       true,
	// The wave-9 batch (2026-11): Buildkite and Bitrise are plain bearer GETs,
	// the Firebase web key is a read-only project-config GET, Auth0 is a
	// client-credentials POST against the tenant the bundle names, and the
	// Docker Hub PAT validates through the documented login exchange.
	"buildkite_api_token":           true,
	"bitrise_personal_access_token": true,
	"firebase_web_api_key":          true,
	"auth0_client_secret":           true,
	"dockerhub_access_token":        true,
	// The 2026-11 token batch: Google OAuth access tokens verify through the
	// tokeninfo endpoint, Cloudflare API tokens through the purpose-built
	// verify route, Discord bot tokens through users/@me, and the Datadog API
	// key shares the validate endpoint its access token already uses.
	"google_oauth_token":   true,
	"cloudflare_api_token": true,
	"discord_bot_token":    true,
	"datadog_api_key":      true,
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
	// npm documents /-/npm/v1/user for authenticated callers; its measured
	// unauthenticated answer is a 401 with an empty body (research note 26).
	npmUserURL = "https://registry.npmjs.org/-/npm/v1/user"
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
	// The measured AccessTokenInvalid body belongs to /users/me (note 26).
	contentfulMeURL   = "https://api.contentful.com/users/me"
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

	// The wave-9 batch. dockerHubLoginURL is the documented PAT validation
	// exchange (POST /v2/users/login, PAT as the basic-auth password); it is
	// a var so the provider test can point it at httptest.
	dockerHubLoginURL = "https://hub.docker.com/v2/users/login"

	// The 2026-11 batch. googleTokeninfoURL takes the token as the
	// access_token query parameter; cloudflareVerifyURL is the
	// purpose-built token check; discordUsersMeURL is the bot identity GET.
	// All vars so provider tests point them at httptest.
	googleTokeninfoURL  = "https://www.googleapis.com/oauth2/v1/tokeninfo"
	cloudflareVerifyURL = "https://api.cloudflare.com/client/v4/user/tokens/verify"
	discordUsersMeURL   = "https://discord.com/api/v10/users/@me"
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

// auth0DomainAllowed pins the tenant domain the Auth0 check dials to
// Auth0's own suffix. The value comes from bundle text, so without this a
// crafted context could aim the client-credentials POST at an arbitrary
// host. A var so a test can admit a loopback server.
var auth0DomainAllowed = func(domain string) bool {
	host := domain
	if u, err := url.Parse(domain); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return strings.HasSuffix(host, ".auth0.com")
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
	case "datadog_access_token", "datadog_api_key":
		return "datadog"
	case "google_oauth_token":
		return "google"
	case "cloudflare_api_token":
		return "cloudflare"
	case "discord_bot_token":
		return "discord"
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
	case "buildkite_api_token":
		return "buildkite"
	case "bitrise_personal_access_token":
		return "bitrise"
	case "firebase_web_api_key":
		return "google"
	case "auth0_client_secret":
		return "auth0"
	case "dockerhub_access_token":
		return "dockerhub"
	}
	return "other"
}

func (c Candidate) check(ctx context.Context, client *http.Client, limiter *providerLimiter) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	limiter.wait(c.provider())

	// The table owns the plain GET checks; the switch below is the remaining
	// provider-specific shapes (pairs, bodies, query params, response parsing).
	if ok, detail, handled := c.runTableCheck(ctx, client); handled {
		return ok, detail
	}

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
			// AWS — reported as inconclusive rather than guessed at.
			return false, "aws_secret_access_key not found in same body — cannot verify without both parts"
		}
		return verifyAWSPair(ctx, client, c.Value, c.Secret)

	case "slack_token":
		// auth.test only speaks for bot and user tokens (and app-level
		// tokens); the xoxa/xoxr/xoxs shapes the detector also claims have no
		// read-only check, so they are skipped rather than probed into a
		// misleading rejection.
		lower := strings.ToLower(c.Value)
		if !strings.HasPrefix(lower, "xoxb-") && !strings.HasPrefix(lower, "xoxp-") &&
			!strings.HasPrefix(lower, "xoxs-") && !strings.HasPrefix(lower, "xapp-") {
			return false, "token prefix has no read-only check (xoxb/xoxp/xoxs/xapp only)"
		}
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

	case "auth0_client_secret":
		// The client-credentials exchange at the tenant's own /oauth/token.
		// Auth0 answers invalid_client for a bad pair and unauthorized_client
		// for a real pair whose client lacks the grant — the second still
		// proves the secret is live. The domain is bundle-derived context, so
		// it is pinned to *.auth0.com before anything is dialed.
		domain := strings.TrimSpace(c.Context["auth0_domain"])
		clientID := strings.TrimSpace(c.Context["auth0_client_id"])
		if domain == "" || clientID == "" {
			return false, "context missing: auth0_domain/auth0_client_id"
		}
		if !auth0DomainAllowed(domain) {
			return false, "auth0_domain is not an auth0.com tenant"
		}
		form := url.Values{}
		form.Set("grant_type", "client_credentials")
		form.Set("client_id", clientID)
		form.Set("client_secret", c.Value)
		req, err = http.NewRequestWithContext(ctx, http.MethodPost,
			strings.TrimSuffix(domain, "/")+"/oauth/token", strings.NewReader(form.Encode()))
		if err != nil {
			return false, "build error"
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		if code == http.StatusOK {
			return true, "token issued"
		}
		switch jsonPath(body, "error") {
		case "invalid_client":
			return false, probeNote(code)
		case "unauthorized_client":
			return true, "credentials accepted; grant not enabled"
		}
		return false, "inconclusive (" + probeNote(code) + ")"

	case "dockerhub_access_token":
		// POST /v2/users/login with the PAT as the basic-auth password mints
		// a JWT — the documented validation path. The username is not
		// encoded in the token, so the context facet must supply it.
		username := strings.TrimSpace(c.Context["dockerhub_username"])
		if username == "" {
			return false, "context missing: dockerhub_username"
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, dockerHubLoginURL, nil)
		if err != nil {
			return false, "build error"
		}
		req.SetBasicAuth(username, c.Value)
		if code, body, err = doProbe(client, req); err != nil {
			return false, "network error"
		}
		if code == http.StatusOK && jsonPath(body, "token") != "" {
			return true, "login token issued"
		}
		return false, "inconclusive (" + probeNote(code) + ")"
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

// bodyContainsAny reports whether the response body carries at least one of the
// markers — the success-body half of checks like tokeninfo's account claims.
func bodyContainsAny(body []byte, markers []string) bool {
	for _, marker := range markers {
		if bytes.Contains(body, []byte(marker)) {
			return true
		}
	}
	return false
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

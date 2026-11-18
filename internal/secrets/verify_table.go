package secrets

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// algoliaKeysURL is the application-scoped admin endpoint. The app id is the
// application identity; the key alone names no host. The variable lets the
// provider test point it at an httptest server.
var (
	algoliaKeysURL      = "https://%s.algolia.net/1/keys"
	pagerDutyUsersMeURL = "https://api.pagerduty.com/users/me"
	circleCIUsersMeURL  = "https://circleci.com/api/v2/me"
	deepSeekBalanceURL  = "https://api.deepseek.com/user/balance"
	vercelUserURL       = "https://api.vercel.com/www/user"
	netlifyUserURL      = "https://api.netlify.com/api/v1/user"

	// Wave 9 endpoints. The two provider identity GETs and the Firebase
	// project-config read are the providers' own read-only endpoints; the
	// token only ever goes where the provider's API defines for it.
	buildkiteUserURL = "https://api.buildkite.com/v2/user"
	bitriseMeURL     = "https://api.bitrise.io/v0.1/me"
	// firestoreDocumentsBase is the Firestore REST root; the project id from
	// the credential's context and the pinned database path are appended per
	// check. A var so the provider tests point it at an httptest server.
	firestoreDocumentsBase = "https://firestore.googleapis.com/v1/projects"
)

// firebaseProjectIDRe is the shape a Firebase project id can take. The id
// becomes a URL path label, so anything looser would let a crafted context
// aim the probe at a different collection path.
var firebaseProjectIDRe = regexp.MustCompile(`^[a-z][a-z0-9-]{2,29}$`)

// Check is one read-only verification probe. It deliberately covers only the
// plain providers: a GET (never a write), one credential placement, and a
// status-code verdict. Providers whose verdict needs body parsing (Google's
// maps status, Slack's ok:true), a request body (Slack), a signed request (AWS)
// or a non-HTTPS probe (database_url) stay in the switch until their shape is
// expressed in this table.
//
// URLFunc is a function, not a string, because the provider tests point the
// endpoint at an httptest server by assigning the package variable; a table
// built at init would freeze the production URL and bypass that seam.
type Check struct {
	Types []string
	// Method is GET unless stated; HEAD is the only other verb used.
	Method string
	// URLFunc builds the endpoint; URLValue builds it from the credential for
	// providers that carry the key in the path or are the URL itself (Mapbox,
	// Telegram, Discord). Exactly one is set.
	URLFunc  func() string
	URLValue func(value string) string
	// AuthHeader/AuthPrefix place the credential in a header ("Bearer " or "").
	AuthHeader string
	AuthPrefix string
	// BasicUser, when set, uses HTTP basic auth with the credential as password.
	BasicUser string
	// QueryParam, when set, appends ?<name>=<credential>.
	QueryParam string
	// Headers are static headers the provider requires.
	Headers map[string]string
	// Success lists the statuses that mean the credential is live. Empty = 200.
	// A provider that answers 403 for a live-but-unprivileged key lists it here.
	Success []int
	// AllowedPrefixesFunc, when set, returns the prefixes a value must start
	// with before a request is built. A webhook URL is attacker-controlled:
	// without this the probe could be aimed at an arbitrary address. It is a
	// function for the same test-seam reason as URLFunc.
	AllowedPrefixesFunc func() []string
	// RequireOKTrue requires a 200 body with `{"ok":true}` (Telegram getMe).
	RequireOKTrue bool
	// RestrictedBody marks a 401/403 whose body contains this text as live but
	// scope-restricted rather than dead (Resend's sending-only keys).
	RestrictedBody string
	// FailureBody is the decisive failure discriminator. A non-success status
	// only counts as "rejected" when the body contains it; a bare 401 with an
	// unexpected body is inconclusive, not a dead-credential claim. Every
	// FailureBody needs a fixture in failureFixtures and a DocURL.
	FailureBody string
	// FailureBodyEmpty is the pinned empty-body failure: a non-success status
	// with an empty body is a rejection, and any other body is inconclusive
	// (npm's measured unauthenticated answer).
	FailureBodyEmpty bool
	// FailureBodyUnpinned marks a row whose provider has a failure body the
	// research has not pinned yet: a non-success status stays inconclusive
	// rather than claiming "rejected" from an unverified shape.
	FailureBodyUnpinned bool
	// FailureStatuses lists statuses that are credential verdicts regardless
	// of body (Anthropic answers 401 and 404 for a bad key; its 400 and 429
	// are ambiguous and stay inconclusive).
	FailureStatuses []int
	// SuccessBodyAny, when set, requires a success status AND a body containing
	// at least one marker — Google tokeninfo's account claims, Datadog's
	// "valid", Cloudflare's "status":"active". A bare 200 without the marker
	// is inconclusive, not live.
	SuccessBodyAny []string
	// DocURL is the provider's own reference for the check, where one is pinned.
	DocURL string
	// RequireContext names the context keys the check cannot run without. A
	// missing key is reported, never guessed.
	RequireContext []string
	// ContextURL builds the endpoint from the context (Algolia's app id).
	ContextURL func(context map[string]string) string
	// ContextHeaders maps a header name to a context key (Algolia sends the app
	// id beside the key).
	ContextHeaders map[string]string
}

// verifierChecks is the first migrated batch: the plain bearer/key GETs from
// the long-tail, AI and provider groups. The switch remains for the rest.
var verifierChecks = []Check{
	{
		Types:      []string{"github_token", "github_fine_grained_pat"},
		URLFunc:    func() string { return githubUserURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		Headers: map[string]string{"Accept": "application/vnd.github+json"},
	},
	{
		Types:      []string{"gitlab_routable_pat"},
		URLFunc:    func() string { return gitlabUserURL },
		AuthHeader: "PRIVATE-TOKEN",
	},
	{
		Types:      []string{"openrouter_api_key"},
		URLFunc:    func() string { return openRouterKeyURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"groq_api_key"},
		URLFunc:    func() string { return groqModelsURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"xai_api_key"},
		URLFunc:    func() string { return xaiKeyURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"replicate_api_token"},
		URLFunc:    func() string { return replicatePredictURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"contentful_personal_access_token"},
		URLFunc:    func() string { return contentfulMeURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		FailureBody: "AccessTokenInvalid",
	},
	{
		Types:      []string{"doppler_token"},
		URLFunc:    func() string { return dopplerMeURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"airtable_personal_access_token"},
		URLFunc:    func() string { return airtableWhoamiURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"notion_api_token"},
		URLFunc:    func() string { return notionMeURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		Headers: map[string]string{"Notion-Version": "2022-06-28"},
	},
	{
		Types:      []string{"datadog_access_token"},
		URLFunc:    func() string { return datadogValidateURL },
		AuthHeader: "DD-API-KEY",
	},
	{
		// The API key shares the validate endpoint but its contract is
		// stricter: 200 must carry "valid":true, anything else is inconclusive.
		Types:          []string{"datadog_api_key"},
		URLFunc:        func() string { return datadogValidateURL },
		AuthHeader:     "DD-API-KEY",
		SuccessBodyAny: []string{`"valid"`},
		DocURL:         "https://docs.datadoghq.com/api/latest/authentication/",
	},
	{
		Types:      []string{"supabase_project_key"},
		URLFunc:    func() string { return supabaseProjectsURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"apollo_api_key"},
		URLFunc:    func() string { return apolloUsersURL },
		AuthHeader: "x-api-key",
	},
	{
		Types:      []string{"bitly_access_token"},
		URLFunc:    func() string { return bitlyUserURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"miro_api_token"},
		URLFunc:    func() string { return miroMeURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		Headers: map[string]string{"Accept": "application/json"},
	},
	{
		Types:      []string{"figma_personal_access_token"},
		URLFunc:    func() string { return figmaMeURL },
		AuthHeader: "X-Figma-Token",
	},
	{
		Types:      []string{"clerk_secret_key"},
		URLFunc:    func() string { return clerkInstanceURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"openai_api_key"},
		URLFunc:    func() string { return openAIModelsURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"sendgrid_api_key"},
		URLFunc:    func() string { return sendgridProfileURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"anthropic_api_key"},
		URLFunc:    func() string { return anthropicModelsURL },
		AuthHeader: "x-api-key",
		Headers:    map[string]string{"anthropic-version": "2023-06-01"},
		// Anthropic checks auth before request shape: 401 and 404 are credential
		// verdicts, while 400 and 429 stay inconclusive. The authentication_error
		// body remains the pinned failure marker for any other status.
		FailureBody:    "authentication_error",
		FailureStatuses: []int{http.StatusUnauthorized, http.StatusNotFound},
		DocURL:         "https://docs.anthropic.com/en/api/errors",
	},
	{
		Types:      []string{"notion_integration_secret"},
		URLFunc:    func() string { return notionUsersURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		Headers: map[string]string{"Notion-Version": "2022-06-28"},
		// Notion answers 401 for a bad key and 403 for a live one whose
		// integration may not read this endpoint; both mean the key works.
		Success: []int{http.StatusOK, http.StatusForbidden},
	},
	{
		Types:     []string{"mailgun_private_key"},
		URLFunc:   func() string { return mailgunDomainsURL },
		BasicUser: "api",
	},
	{
		Types:     []string{"pdfshift_api_key"},
		URLFunc:   func() string { return pdfshiftUsageURL },
		BasicUser: "api",
	},
	{
		Types:      []string{"pdflayer_api_key"},
		URLFunc:    func() string { return pdflayerCreditsURL },
		QueryParam: "access_key",
	},
	{
		Types:      []string{"npm_token"},
		URLFunc:    func() string { return npmUserURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		// The measured unauthenticated answer is a 401 with an empty body.
		FailureBodyEmpty: true,
		DocURL:           "https://pnpm.io/pnpr/endpoints",
	},
	{
		Types:      []string{"huggingface_token", "huggingface_org_token"},
		URLFunc:    func() string { return huggingFaceWhoamiURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"deepseek_api_key"},
		URLFunc:    func() string { return deepSeekBalanceURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		FailureBodyUnpinned: true,
	},
	{
		Types:      []string{"vercel_api_token"},
		URLFunc:    func() string { return vercelUserURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		FailureBodyUnpinned: true,
	},
	{
		Types:          []string{"okta_api_token"},
		RequireContext: []string{"okta_domain"},
		ContextURL: func(c map[string]string) string {
			host := strings.TrimSuffix(strings.TrimSpace(c["okta_domain"]), "/")
			if !strings.HasPrefix(host, "https://") && !strings.HasPrefix(host, "http://") {
				return ""
			}
			return host + "/api/v1/users/me"
		},
		AuthHeader: "Authorization", AuthPrefix: "SSWS ",
		FailureBody: "E0000011",
		DocURL:      "https://developer.okta.com/docs/guides/create-an-api-token/main/",
	},
	{
		Types:      []string{"netlify_access_token"},
		URLFunc:    func() string { return netlifyUserURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		FailureBodyUnpinned: true,
		DocURL:              "https://open-api.netlify.com/",
	},
	{
		Types:      []string{"sentry_auth_token"},
		URLFunc:    func() string { return sentryOrganizationsURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	},
	{
		Types:      []string{"brevo_api_key"},
		URLFunc:    func() string { return brevoAccountURL },
		AuthHeader: "api-key",
	},
	{
		Types:      []string{"resend_token"},
		URLFunc:    func() string { return resendDomainsURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		// A sending-only key is refused by /domains by scope, not by liveness.
		RestrictedBody: "restricted",
	},
	{
		Types:    []string{"mapbox_secret_token"},
		URLValue: func(v string) string { return mapboxTokensURL + url.QueryEscape(v) },
	},
	{
		Types:         []string{"telegram_bot_token"},
		URLValue:      func(v string) string { return telegramGetMePrefix + v + "/getMe" },
		RequireOKTrue: true,
	},
	{
		Types:               []string{"discord_webhook_url"},
		URLValue:            func(v string) string { return v },
		AllowedPrefixesFunc: func() []string { return discordProbeHosts },
	},
	{
		Types:          []string{"algolia_admin_key"},
		RequireContext: []string{"app_id"},
		ContextURL: func(c map[string]string) string {
			app := strings.TrimSpace(c["app_id"])
			// The app id is the host label; anything but uppercase letters and
			// digits would let a crafted context aim the probe elsewhere.
			if app == "" || len(app) > 16 {
				return ""
			}
			for _, r := range app {
				if !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') {
					return ""
				}
			}
			return fmt.Sprintf(algoliaKeysURL, app)
		},
		AuthHeader:     "X-Algolia-API-Key",
		ContextHeaders: map[string]string{"X-Algolia-Application-Id": "app_id"},
	},
	{
		Types:      []string{"pagerduty_token"},
		URLFunc:    func() string { return pagerDutyUsersMeURL },
		AuthHeader: "Authorization", AuthPrefix: "Token token=",
		Headers:     map[string]string{"Accept": "application/vnd.pagerduty+json;version=2"},
		FailureBody: `"error"`,
		DocURL:      "https://docs.pagerduty.com/developer/api/reference/rest/users/get-current-user",
	},
	{
		Types:       []string{"circleci_token"},
		URLFunc:     func() string { return circleCIUsersMeURL },
		AuthHeader:  "Circle-Token",
		FailureBody: "You must log in first",
		DocURL:      "https://circleci.com/docs/api/v2/",
	},
	{
		Types:          []string{"posthog_api_key"},
		RequireContext: []string{"posthog_host"},
		ContextURL: func(c map[string]string) string {
			return strings.TrimSuffix(c["posthog_host"], "/") + "/api/users/@me/"
		},
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		// Note 26 names a PostHog error body but does not pin its shape, so a
		// 401 stays inconclusive until a capture exists.
		FailureBodyUnpinned: true,
		DocURL:              "https://posthog.com/docs/api/personal-api-keys",
	},
	{
		Types:          []string{"grafana_service_account_token"},
		RequireContext: []string{"grafana_host"},
		ContextURL: func(c map[string]string) string {
			host := strings.TrimSuffix(strings.TrimSpace(c["grafana_host"]), "/")
			if !strings.HasPrefix(host, "https://") && !strings.HasPrefix(host, "http://") {
				return ""
			}
			return host + "/api/user"
		},
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		FailureBody: `"message"`,
		DocURL:      "https://grafana.com/docs/grafana/latest/administration/service-accounts/",
	},
	{
		Types: []string{"firebase_database_url"},
		URLValue: func(v string) string {
			// Re-validate the host here too: the detector's validator is the first
			// line, this is the one that decides what gets dialed.
			if !validFirebaseDatabaseURL(v) {
				return ""
			}
			return strings.TrimSuffix(v, "/") + "/.json?shallow=true"
		},
		// A 200 means the database answered anonymously: the impact, not just the
		// URL. No failure body is pinned, so a 401 stays inconclusive.
		FailureBodyUnpinned: true,
		DocURL:              "https://firebase.google.com/docs/database/rest/retrieve-data",
	},
	{
		Types:      []string{"buildkite_api_token"},
		URLFunc:    func() string { return buildkiteUserURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		// Buildkite's 401 body is not pinned in the research, so a bare
		// rejection status stays inconclusive rather than claiming dead.
		FailureBodyUnpinned: true,
		DocURL:              "https://buildkite.com/docs/apis/rest-api",
	},
	{
		Types:   []string{"bitrise_personal_access_token"},
		URLFunc: func() string { return bitriseMeURL },
		// Bitrise documents the token as a bare Authorization value — no
		// Bearer prefix.
		AuthHeader: "Authorization",
		// Bitrise's 401 body is not pinned in the research.
		FailureBodyUnpinned: true,
		DocURL:              "https://devcenter.bitrise.io/en/apis/api-overview",
	},
	{
		Types:          []string{"firebase_web_api_key"},
		RequireContext: []string{"firebase_project"},
		ContextURL: func(cctx map[string]string) string {
			project := cctx["firebase_project"]
			if !firebaseProjectIDRe.MatchString(project) {
				return ""
			}
			return firestoreDocumentsBase + "/" + project + "/databases/(default)/documents"
		},
		QueryParam: "key",
		// Firestore answers an invalid key with a 400 API_KEY_INVALID body —
		// decisive. A live key against a locked database answers 403
		// PERMISSION_DENIED, which matches no failure marker and stays
		// inconclusive: the key works, the data does not.
		FailureBody: "API_KEY_INVALID",
		DocURL:      "https://firebase.google.com/docs/firestore/reference/rest",
	},
	{
		// Google OAuth2 access tokens: the tokeninfo endpoint is the
		// read-only "who am I" for them; a bad token answers invalid_token.
		Types:       []string{"google_oauth_token"},
		URLFunc:     func() string { return googleTokeninfoURL },
		QueryParam:  "access_token",
		// A live token returns the account claims; a bare 200 without them is
		// inconclusive rather than live.
		SuccessBodyAny: []string{`"email"`, `"user_id"`},
		FailureBody:    "invalid_token",
		DocURL:      "https://developers.google.com/identity/protocols/oauth2/web-server",
	},
	{
		// Cloudflare API tokens have a purpose-built verify route; a bad
		// token answers success:false.
		Types:      []string{"cloudflare_api_token"},
		URLFunc:    func() string { return cloudflareVerifyURL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		// Only an active token is live; a disabled or expired one answers 200
		// with a different status and stays inconclusive.
		SuccessBodyAny: []string{`"status":"active"`, `"status": "active"`},
		FailureBody:    `"success":false`,
		DocURL:      "https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/",
	},
	{
		// Discord bot tokens: users/@me with the Bot scheme is the identity
		// GET; a bad token answers 401 with its own error body.
		Types:      []string{"discord_bot_token"},
		URLFunc:    func() string { return discordUsersMeURL },
		AuthHeader: "Authorization", AuthPrefix: "Bot ",
		FailureBody: "401: Unauthorized",
		DocURL:      "https://discord.com/developers/docs/reference",
	},
}

// failureFixtures are the decisive failure bodies. Each is the provider's own
// error shape from research/2026-10-23/26-verifiers-2.md: CircleCI's is a
// measured body; PagerDuty's and Grafana's pin the marker, and their message
// text is illustrative. A row with a FailureBody and no entry here is a marker
// nobody has captured — the fixture test refuses it.
var failureFixtures = map[string]string{
	"pagerduty_token":               `{"error":{"message":"Invalid Input Provided"}}`,
	"circleci_token":                `{ "message" : "You must log in first." }`,
	"grafana_service_account_token": `{"message":"Unauthorized"}`,
	// npm's measured failure body is empty; the empty fixture is a pin too.
	"npm_token":                        "",
	"contentful_personal_access_token": `{"message":"An access token is required.","sys":{"id":"AccessTokenInvalid","type":"Error"}}`,
	"okta_api_token":                   `{"errorCode":"E0000011","errorSummary":"Invalid Token provided"}`,
	"firebase_web_api_key":             `{"error":{"code":400,"message":"API_KEY_INVALID","status":"INVALID_ARGUMENT"}}`,
	"anthropic_api_key":                `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`,
	"google_oauth_token":               `{"error":"invalid_token","error_description":"Invalid Value"}`,
	"cloudflare_api_token":             `{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"messages":[],"result":null}`,
	"discord_bot_token":                `{"message":"401: Unauthorized","code":0}`,
}

// unpinnedFailureBodies are the rows whose provider error body the research has
// not pinned. They must not claim "rejected" from an unverified shape.
var unpinnedFailureBodies = map[string]string{
	"posthog_api_key":               "note 26 names a PostHog error body but does not pin its shape",
	"firebase_database_url":         "no 401/403 body has been captured from RTDB; a status alone is inconclusive",
	"buildkite_api_token":           "Buildkite's 401 body shape is not pinned in the research",
	"bitrise_personal_access_token": "Bitrise's 401 body shape is not pinned in the research",
}

// unpinnedDocURLs are fixture rows whose provider reference the research does
// not pin. Stated explicitly rather than guessed.
var unpinnedDocURLs = map[string]string{
	"contentful_personal_access_token": "note 26 records the measured body but no source URL",
}

// verifierByType is the runner's lookup. A duplicate type is a programming
// error the table test catches; the last entry would win at runtime.
var verifierByType = func() map[string]Check {
	m := make(map[string]Check, len(verifierChecks)*2)
	for _, chk := range verifierChecks {
		for _, typ := range chk.Types {
			m[typ] = chk
		}
	}
	return m
}()

// runTableCheck executes one Check. The third return value reports whether the
// table owns this type; false means the switch should handle it.
func (c Candidate) runTableCheck(ctx context.Context, client *http.Client) (bool, string, bool) {
	chk, ok := verifierByType[c.Type]
	if !ok {
		return false, "", false
	}
	okStatus, detail := runCheck(ctx, client, chk, c.Value, c.Context)
	return okStatus, detail, true
}

// runCheck is the table's one runner, kept separate so a test can exercise a
// Check without touching the global index.
func runCheck(ctx context.Context, client *http.Client, chk Check, value string, cctx map[string]string) (bool, string) {
	method := strings.TrimSpace(chk.Method)
	if method == "" {
		method = http.MethodGet
	}
	for _, key := range chk.RequireContext {
		if strings.TrimSpace(cctx[key]) == "" {
			return false, "context missing: " + key
		}
	}
	if chk.AllowedPrefixesFunc != nil {
		allowed := false
		for _, p := range chk.AllowedPrefixesFunc() {
			if strings.HasPrefix(value, p) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false, "host not allowed"
		}
	}
	raw := ""
	if chk.ContextURL != nil {
		raw = chk.ContextURL(cctx)
	} else if chk.URLValue != nil {
		raw = chk.URLValue(value)
	} else if chk.URLFunc != nil {
		raw = chk.URLFunc()
	}
	if raw == "" {
		return false, "no endpoint"
	}
	if chk.QueryParam != "" {
		sep := "?"
		if strings.Contains(raw, "?") {
			sep = "&"
		}
		raw += sep + url.QueryEscape(chk.QueryParam) + "=" + url.QueryEscape(value)
	}
	req, err := http.NewRequestWithContext(ctx, method, raw, nil)
	if err != nil {
		return false, "build error"
	}
	if chk.BasicUser != "" {
		req.SetBasicAuth(chk.BasicUser, value)
	} else if chk.AuthHeader != "" {
		req.Header.Set(chk.AuthHeader, chk.AuthPrefix+value)
	}
	for k, v := range chk.Headers {
		req.Header.Set(k, v)
	}
	for header, key := range chk.ContextHeaders {
		if v := strings.TrimSpace(cctx[key]); v != "" {
			req.Header.Set(header, v)
		}
	}
	code, body, err := doProbe(client, req)
	if err != nil {
		return false, "network error"
	}
	if chk.RequireOKTrue {
		if code == http.StatusOK && jsonHasOKTrue(body) {
			return true, probeNote(code)
		}
		return false, probeNote(code)
	}
	success := chk.Success
	if len(success) == 0 {
		success = []int{http.StatusOK}
	}
	for _, s := range success {
		if code == s {
			if len(chk.SuccessBodyAny) > 0 && !bodyContainsAny(body, chk.SuccessBodyAny) {
				return false, "inconclusive (success body missing marker)"
			}
			return true, probeNote(code)
		}
	}
	if chk.RestrictedBody != "" && (code == http.StatusUnauthorized || code == http.StatusForbidden) &&
		strings.Contains(string(body), chk.RestrictedBody) {
		return true, "live but scope-restricted"
	}
	for _, s := range chk.FailureStatuses {
		if code == s {
			return false, probeNote(code)
		}
	}
	if chk.FailureBodyUnpinned {
		return false, "inconclusive (failure body unpinned)"
	}
	if chk.FailureBodyEmpty {
		if len(strings.TrimSpace(string(body))) == 0 {
			return false, probeNote(code)
		}
		return false, "inconclusive (unexpected error body)"
	}
	if chk.FailureBody != "" {
		if strings.Contains(string(body), chk.FailureBody) {
			return false, probeNote(code)
		}
		return false, "inconclusive (" + probeNote(code) + ")"
	}
	return false, probeNote(code)
}

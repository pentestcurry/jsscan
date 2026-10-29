package secrets

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Unsupported and empty types are filtered before any network happens.
func TestVerifyFiltersUnsupportedAndDedupes(t *testing.T) {
	out := Verify(context.Background(), []Candidate{
		{Type: "slack_token", Value: "xoxb-dup"},
		{Type: "slack_token", Value: "xoxb-dup"},
		{Type: "publishable_key", Value: "pk-live-nope"},
		{Type: "github_token", Value: ""},
	})
	if len(out) != 1 || out[0].Value != "xoxb-dup" {
		t.Fatalf("expected one deduped candidate, got %+v", out)
	}
	if VerifiableTypes()["stripe_publishable_key"] {
		t.Fatal("public-by-design keys must never be actively probed")
	}
}

// GitHub check: bearer accepted or rejected; the value never appears in output.
func TestVerifyGitHub(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("Authorization") != "Bearer good-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	orig := githubUserURL
	githubUserURL = srv.URL
	defer func() { githubUserURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "github_token", Value: "good-token"},
		{Type: "github_token", Value: "bad-token"},
	})
	if len(out) != 2 {
		t.Fatalf("unexpected verdict count: %+v", out)
	}
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good-token"].Verified {
		t.Fatalf("good token should verify: %+v", byVal["good-token"])
	}
	if byVal["bad-token"].Verified {
		t.Fatalf("401 token should not verify: %+v", byVal["bad-token"])
	}
	if byVal["bad-token"].Detail == "" {
		t.Fatal("rejected verdict should carry a note")
	}
	if hits != 2 {
		t.Fatalf("each value must probe once: hits=%d", hits)
	}
}

func TestProviderLimiterSpaces(t *testing.T) {
	l := &providerLimiter{last: map[string]time.Time{}}
	start := time.Now()
	l.wait("github")
	l.wait("github")
	l.wait("github")
	if elapsed := time.Since(start); elapsed < 2*providerGap {
		t.Fatalf("three same-provider waits took %v; expected >= 2 gaps", elapsed)
	}
}

// Twilio: basic-auth with the key as username against Accounts/{SID}.json; 200 = live.
func TestVerifyTwilioLiveKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "SKlive" || pass != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/SKlive.json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	orig := twilioAccountsURLPrefix
	twilioAccountsURLPrefix = srv.URL + "/"
	defer func() { twilioAccountsURLPrefix = orig }()

	out := Verify(context.Background(), []Candidate{{Type: "twilio_api_key", Value: "SKlive"}})
	if len(out) != 1 || !out[0].Verified {
		t.Fatalf("live twilio key should verify: %+v", out)
	}
}

// OpenAI: GET /v1/models with the Bearer token; 200 = live, 401 = rejected.
func TestVerifyOpenAILiveKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-good" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	orig := openAIModelsURL
	openAIModelsURL = srv.URL
	defer func() { openAIModelsURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "openai_api_key", Value: "sk-good"},
		{Type: "openai_api_key", Value: "sk-bad"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["sk-good"].Verified {
		t.Fatalf("good openai key should verify: %+v", out)
	}
	if byVal["sk-bad"].Verified {
		t.Fatalf("rejected openai key must not verify: %+v", out)
	}
}

// database_url verifies by TCP connect only. The dialer is swapped so the loopback
// listener is reachable (production uses the netguard-pinned dialer).
func TestVerifyDatabaseURLReachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	orig := dbDial
	dbDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	defer func() { dbDial = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "database_url", Value: "postgres://user:pass@" + ln.Addr().String() + "/app"},
	})
	if len(out) != 1 || !out[0].Verified {
		t.Fatalf("reachable database should verify: %+v", out)
	}
}

// The Tier-1 providers without a safe read-only probe stay out of the active
// verifier on purpose.
func TestVerifiableTypesExcludeUnprobeableTypes(t *testing.T) {
	for _, typ := range []string{
		"google_oauth_client_secret", // needs the paired client_id and a POST exchange
		"slack_app_token",            // Socket Mode only
		"razorpay_key_secret",        // needs the paired key_id
	} {
		if VerifiableTypes()[typ] {
			t.Fatalf("%s must not be probed", typ)
		}
	}
}

// Telegram: GET /bot<token>/getMe; 200 with ok:true = live.
func TestVerifyTelegramBotToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bot1234567890:AAgood/getMe" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"username":"smokebot"}}`))
	}))
	defer srv.Close()

	orig := telegramGetMePrefix
	telegramGetMePrefix = srv.URL + "/bot"
	defer func() { telegramGetMePrefix = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "telegram_bot_token", Value: "1234567890:AAgood"},
		{Type: "telegram_bot_token", Value: "1234567890:AAbad"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["1234567890:AAgood"].Verified {
		t.Fatalf("live telegram bot should verify: %+v", out)
	}
	if byVal["1234567890:AAbad"].Verified {
		t.Fatalf("rejected telegram bot must not verify: %+v", out)
	}
}

// Discord: the webhook URL itself is the probe target; only GET is issued, and a host
// outside the allowlist is refused before any request.
func TestVerifyDiscordWebhook(t *testing.T) {
	const good = "/api/webhooks/123456789012345678/AAgood"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != good {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"id":"123456789012345678","name":"hook"}`))
	}))
	defer srv.Close()

	orig := discordProbeHosts
	discordProbeHosts = []string{srv.URL + "/"}
	defer func() { discordProbeHosts = orig }()

	bad := srv.URL + "/api/webhooks/123456789012345678/AAbad"
	foreign := "https://evil.example.com" + good
	out := Verify(context.Background(), []Candidate{
		{Type: "discord_webhook_url", Value: srv.URL + good},
		{Type: "discord_webhook_url", Value: bad},
		{Type: "discord_webhook_url", Value: foreign},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal[srv.URL+good].Verified {
		t.Fatalf("live webhook should verify: %+v", out)
	}
	if byVal[bad].Verified {
		t.Fatalf("rejected webhook must not verify: %+v", out)
	}
	if v := byVal[foreign]; v.Verified || v.Detail != "host not allowed" {
		t.Fatalf("foreign host must be refused without a request: %+v", v)
	}
}

// Mapbox: GET /tokens/v2?access_token=... ; 200 = live.
func TestVerifyMapboxSecretToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("access_token") != "sk.good" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	orig := mapboxTokensURL
	mapboxTokensURL = srv.URL + "/tokens/v2?access_token="
	defer func() { mapboxTokensURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "mapbox_secret_token", Value: "sk.good"},
		{Type: "mapbox_secret_token", Value: "sk.bad"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["sk.good"].Verified {
		t.Fatalf("live mapbox token should verify: %+v", out)
	}
	if byVal["sk.bad"].Verified {
		t.Fatalf("rejected mapbox token must not verify: %+v", out)
	}
}

// Supabase: the project host is derived from the token's ref claim; 200 on the REST
// root = accepted, 401 = revoked. A token without a usable ref is reported, not probed.
func TestVerifySupabaseServiceRoleJWT(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"role":"service_role","ref":"abcdefghijklmnopqrst"}`))
	noRef := base64.RawURLEncoding.EncodeToString([]byte(`{"role":"service_role"}`))
	good := "eyJhbGciOiJIUzI1NiJ9." + payload + ".sigsigsig"
	orphan := "eyJhbGciOiJIUzI1NiJ9." + noRef + ".sigsigsig"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apikey") != good {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	orig := supabaseRESTURL
	supabaseRESTURL = func(string) string { return srv.URL + "/rest/v1/" }
	defer func() { supabaseRESTURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "supabase_service_role_jwt", Value: good},
		{Type: "supabase_service_role_jwt", Value: orphan},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal[good].Verified {
		t.Fatalf("accepted supabase key should verify: %+v", out)
	}
	if v := byVal[orphan]; v.Verified || v.Detail != "no project ref in token" {
		t.Fatalf("token without ref must be reported, not probed: %+v", v)
	}
}

// The bearer/api-key endpoints share one shape: provider URL var, one auth header,
// 200 = live. Table-driven so each provider still gets a loopback check.
func TestVerifyTier1HeaderEndpoints(t *testing.T) {
	cases := []struct {
		name   string
		typ    string
		header string
		prefix string
		urlVar *string
	}{
		{"huggingface", "huggingface_token", "Authorization", "Bearer ", &huggingFaceWhoamiURL},
		{"sentry", "sentry_auth_token", "Authorization", "Bearer ", &sentryOrganizationsURL},
		{"brevo", "brevo_api_key", "api-key", "", &brevoAccountURL},
		{"resend", "resend_token", "Authorization", "Bearer ", &resendDomainsURL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const good = "live-value"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(tc.header) != tc.prefix+good {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()

			orig := *tc.urlVar
			*tc.urlVar = srv.URL
			defer func() { *tc.urlVar = orig }()

			out := Verify(context.Background(), []Candidate{
				{Type: tc.typ, Value: good},
				{Type: tc.typ, Value: "dead-value"},
			})
			byVal := map[string]Verdict{}
			for _, v := range out {
				byVal[v.Value] = v
			}
			if !byVal[good].Verified {
				t.Fatalf("live %s key should verify: %+v", tc.name, out)
			}
			if byVal["dead-value"].Verified {
				t.Fatalf("rejected %s key must not verify: %+v", tc.name, out)
			}
		})
	}
}

package secrets

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Wave 10 verifier tests: Slack prefix gate, Anthropic status mapping, and the
// Google/Cloudflare/Discord/Datadog identity checks. Endpoint vars point at
// httptest servers, same seam as the earlier waves.

func TestVerifySlackTokenPrefixGate(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("Authorization") == "Bearer xoxb-good" {
			_, _ = w.Write([]byte(`{"ok":true,"team":"t"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
	}))
	defer srv.Close()
	orig := slackAuthTestURL
	slackAuthTestURL = srv.URL
	defer func() { slackAuthTestURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "slack_token", Value: "xoxb-good"},
		{Type: "slack_token", Value: "xoxb-dead"},
		{Type: "slack_token", Value: "xoxa-notverifiable"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["xoxb-good"].Verified {
		t.Errorf("live slack token did not verify: %+v", byVal["xoxb-good"])
	}
	if v := byVal["xoxb-dead"]; v.Verified {
		t.Errorf("ok:false token verified: %+v", v)
	}
	skipped, ok := byVal["xoxa-notverifiable"]
	if !ok || skipped.Verified || !strings.Contains(skipped.Detail, "no read-only check") {
		t.Errorf("xoxa token = %+v, want skipped inconclusive", skipped)
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Errorf("server saw %d probes, want 2 (xoxa must not be dialed)", got)
	}
}

func TestVerifyAnthropicKeyStatuses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") == "" || r.Header.Get("anthropic-version") == "" {
			t.Error("anthropic check missing x-api-key or anthropic-version header")
		}
		switch r.Header.Get("x-api-key") {
		case "good":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":[]}`))
		case "dead":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
		case "limited":
			w.WriteHeader(http.StatusTooManyRequests)
		case "missing":
			w.WriteHeader(http.StatusNotFound)
		case "badshape":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"invalid_request_error"}}`))
		}
	}))
	defer srv.Close()
	orig := anthropicModelsURL
	anthropicModelsURL = srv.URL
	defer func() { anthropicModelsURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "anthropic_api_key", Value: "good"},
		{Type: "anthropic_api_key", Value: "dead"},
		{Type: "anthropic_api_key", Value: "missing"},
		{Type: "anthropic_api_key", Value: "limited"},
		{Type: "anthropic_api_key", Value: "badshape"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live anthropic key did not verify: %+v", byVal["good"])
	}
	if v := byVal["dead"]; v.Verified {
		t.Errorf("authentication_error key verified: %+v", v)
	}
	if v := byVal["missing"]; v.Verified {
		t.Errorf("404 anthropic key verified: %+v", v)
	}
	for _, v := range []string{"limited", "badshape"} {
		if got := byVal[v]; got.Verified || !strings.Contains(got.Detail, "inconclusive") {
			t.Errorf("%s = %+v, want inconclusive (never a dead-credential claim)", v, got)
		}
	}
}

func TestVerifyGoogleOAuthToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth2/v1/tokeninfo" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		switch r.URL.Query().Get("access_token") {
		case "good":
			_, _ = w.Write([]byte(`{"aud":"123","scope":"openid","email":"a@b.c","expires_in":"3000"}`))
		case "bare":
			_, _ = w.Write([]byte(`{"aud":"123"}`))
		case "dead":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_token","error_description":"Invalid Value"}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	orig := googleTokeninfoURL
	googleTokeninfoURL = srv.URL + "/oauth2/v1/tokeninfo"
	defer func() { googleTokeninfoURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "google_oauth_token", Value: "good"},
		{Type: "google_oauth_token", Value: "bare"},
		{Type: "google_oauth_token", Value: "dead"},
		{Type: "google_oauth_token", Value: "oops"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live oauth token did not verify: %+v", byVal["good"])
	}
	if v := byVal["bare"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("200 without account claims = %+v, want inconclusive", v)
	}
	if v := byVal["dead"]; v.Verified {
		t.Errorf("invalid_token verified: %+v", v)
	}
	if v := byVal["oops"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("5xx = %+v, want inconclusive", v)
	}
}

func TestVerifyCloudflareAPIToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/client/v4/user/tokens/verify" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Error("cloudflare check missing Bearer prefix")
		}
		switch r.Header.Get("Authorization") {
		case "Bearer good":
			_, _ = w.Write([]byte(`{"result":{"id":"t1","status":"active"},"success":true,"errors":[]}`))
		case "Bearer disabled":
			_, _ = w.Write([]byte(`{"result":{"id":"t1","status":"disabled"},"success":true,"errors":[]}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"messages":[],"result":null}`))
		}
	}))
	defer srv.Close()
	orig := cloudflareVerifyURL
	cloudflareVerifyURL = srv.URL + "/client/v4/user/tokens/verify"
	defer func() { cloudflareVerifyURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "cloudflare_api_token", Value: "good"},
		{Type: "cloudflare_api_token", Value: "disabled"},
		{Type: "cloudflare_api_token", Value: "dead"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("active cloudflare token did not verify: %+v", byVal["good"])
	}
	if v := byVal["disabled"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("disabled cloudflare token = %+v, want inconclusive", v)
	}
	if v := byVal["dead"]; v.Verified {
		t.Errorf("success:false token verified: %+v", v)
	}
}

func TestVerifyDiscordBotToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v10/users/@me" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		switch r.Header.Get("Authorization") {
		case "Bot good":
			_, _ = w.Write([]byte(`{"id":"1","username":"bot"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"401: Unauthorized","code":0}`))
		}
	}))
	defer srv.Close()
	orig := discordUsersMeURL
	discordUsersMeURL = srv.URL + "/api/v10/users/@me"
	defer func() { discordUsersMeURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "discord_bot_token", Value: "good"},
		{Type: "discord_bot_token", Value: "dead"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live discord bot token did not verify: %+v", byVal["good"])
	}
	if v := byVal["dead"]; v.Verified {
		t.Errorf("401 discord token verified: %+v", v)
	}
}

func TestVerifyDatadogAPIKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/validate" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("DD-API-KEY") == "good" {
			_, _ = w.Write([]byte(`{"valid":true}`))
			return
		}
		if r.Header.Get("DD-API-KEY") == "bare" {
			_, _ = w.Write([]byte(`{"account":123}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	orig := datadogValidateURL
	datadogValidateURL = srv.URL + "/api/v1/validate"
	defer func() { datadogValidateURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "datadog_api_key", Value: "good"},
		{Type: "datadog_api_key", Value: "bare"},
		{Type: "datadog_api_key", Value: "dead"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("valid datadog api key did not verify: %+v", byVal["good"])
	}
	if v := byVal["bare"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("200 without valid marker = %+v, want inconclusive", v)
	}
	if v := byVal["dead"]; v.Verified {
		t.Errorf("forbidden datadog key verified: %+v", v)
	}
}

func TestClientBuildPrefixEscalatesSeverity(t *testing.T) {
	token := "xoxb-" + strings.Repeat("aB3xK9", 8)
	plain := ExtractSecrets([]byte(fmt.Sprintf(`const s = "%s";`, token)), "https://x.test/a.js")
	prefixed := ExtractSecrets([]byte(fmt.Sprintf(`const VITE_SLACK_TOKEN = "%s";`, token)), "https://x.test/a.js")

	find := func(list []Secret) *Secret {
		for i := range list {
			if list[i].Type == "slack_token" {
				return &list[i]
			}
		}
		return nil
	}
	p, q := find(plain), find(prefixed)
	if p == nil || q == nil {
		t.Fatalf("slack token not detected: plain=%v prefixed=%v", plain, prefixed)
	}
	if p.Severity != "high" {
		t.Fatalf("plain severity = %q, want high", p.Severity)
	}
	if q.Severity != "critical" {
		t.Errorf("prefixed severity = %q, want critical", q.Severity)
	}
	if !strings.Contains(q.Description, "client-build prefix") {
		t.Errorf("prefixed description = %q, want the client-build note", q.Description)
	}
	if strings.Contains(p.Description, "client-build prefix") {
		t.Errorf("plain description wrongly carries the prefix note: %q", p.Description)
	}
}

func TestGoogleOAuthTokenDetected(t *testing.T) {
	value := "ya29.a0AfH6SMkQw3rTy9Pz2Lm5Nv8Bx4KdJ7FgH2JkL9MnB4VcX7Zq"
	found := ExtractSecrets([]byte(`token = "`+value+`";`), "https://x.test/a.js")
	var hit *Secret
	for i := range found {
		if found[i].Type == "google_oauth_token" {
			hit = &found[i]
		}
	}
	if hit == nil {
		t.Fatalf("ya29 token not detected as google_oauth_token: %+v", found)
	}
	if hit.Severity != "high" {
		t.Errorf("severity = %q, want high", hit.Severity)
	}
}

func TestCloudflareAPITokenDetected(t *testing.T) {
	value := "Cf0T0k3nAb3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zA7bC9dE2"
	found := ExtractSecrets([]byte(`cloudflare_api_token: "`+value+`";`), "https://x.test/a.js")
	var hit *Secret
	for i := range found {
		if found[i].Type == "cloudflare_api_token" {
			hit = &found[i]
		}
	}
	if hit == nil {
		t.Fatalf("cloudflare token not detected: %+v", found)
	}
	if hit.Value != value {
		t.Errorf("value = %q, want %q", hit.Value, value)
	}
}

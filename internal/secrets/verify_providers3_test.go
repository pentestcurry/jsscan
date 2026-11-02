package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewProviderDetectors(t *testing.T) {
	cases := []struct{ typ, body string }{
		{"pagerduty_token", `pagerduty: "y_NbAkKc66ryYTWUXYEu";`},
		{"circleci_token", `circleci: "a3f5c9d1b7e2f4069a5c8d3b1e7f2c04d6e8f0a1";`},
		{"posthog_api_key", `posthog: "phx_Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2";`},
	}
	for _, c := range cases {
		t.Run(c.typ, func(t *testing.T) {
			for _, s := range ExtractSecrets([]byte(c.body), "https://example.com/app.js") {
				if s.Type == c.typ {
					return
				}
			}
			t.Errorf("no %s reported for %q", c.typ, c.body)
		})
	}
}

func TestNewProviderDetectorsRejectNearMisses(t *testing.T) {
	cases := []struct{ typ, body string }{
		{"pagerduty_token", `pagerduty: "short";`},
		{"pagerduty_token", `pagerduty: "y_NbAkKc66ryYTWUXYE";`}, // 19 characters
		{"circleci_token", `circleci: "short";`},
		{"circleci_token", `circleci: "a3f5c9d1b7e2f4069a5c8d3b1e7f2c04d6e8f0a";`}, // 39 hex
		{"posthog_api_key", `posthog: "phx_short";`},
	}
	for _, c := range cases {
		t.Run(c.typ, func(t *testing.T) {
			for _, s := range ExtractSecrets([]byte(c.body), "https://example.com/app.js") {
				if s.Type == c.typ {
					t.Errorf("a near-miss was reported as %s: %+v", c.typ, s)
				}
			}
		})
	}
}

func TestVerifyPagerDutyToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/vnd.pagerduty+json;version=2" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.Header.Get("Authorization") {
		case "Token token=good-key":
			w.WriteHeader(http.StatusOK)
		case "Token token=weird-key":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"oops":true}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"Invalid Input Provided","code":2001}}`))
		}
	}))
	defer srv.Close()
	orig := pagerDutyUsersMeURL
	pagerDutyUsersMeURL = srv.URL
	defer func() { pagerDutyUsersMeURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "pagerduty_token", Value: "good-key"},
		{Type: "pagerduty_token", Value: "bad-key"},
		{Type: "pagerduty_token", Value: "weird-key"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good-key"].Verified {
		t.Errorf("live PagerDuty token did not verify: %+v", byVal["good-key"])
	}
	if v := byVal["bad-key"]; v.Verified || v.Detail != "rejected by provider" {
		t.Errorf("decisive 401 = %+v, want rejected", v)
	}
	if v := byVal["weird-key"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("unexpected 401 body = %+v, want inconclusive", v)
	}
}

func TestVerifyCircleCIToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Circle-Token") {
		case "good-key":
			w.WriteHeader(http.StatusOK)
		case "weird-key":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"You must log in first."}`))
		}
	}))
	defer srv.Close()
	orig := circleCIUsersMeURL
	circleCIUsersMeURL = srv.URL
	defer func() { circleCIUsersMeURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "circleci_token", Value: "good-key"},
		{Type: "circleci_token", Value: "bad-key"},
		{Type: "circleci_token", Value: "weird-key"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good-key"].Verified {
		t.Errorf("live CircleCI token did not verify: %+v", byVal["good-key"])
	}
	if v := byVal["bad-key"]; v.Verified || v.Detail != "rejected by provider" {
		t.Errorf("decisive 401 = %+v, want rejected", v)
	}
	if v := byVal["weird-key"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("unexpected 401 body = %+v, want inconclusive", v)
	}
}

func TestVerifyPostHogKey(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("Authorization") == "Bearer good-key" && strings.HasSuffix(r.URL.Path, "/api/users/@me/") {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"type":"authentication_error","code":"authentication_failed"}`))
	}))
	defer srv.Close()

	out := Verify(context.Background(), []Candidate{
		{Type: "posthog_api_key", Value: "good-key", Context: map[string]string{"posthog_host": srv.URL}},
		{Type: "posthog_api_key", Value: "bad-key", Context: map[string]string{"posthog_host": srv.URL}},
		{Type: "posthog_api_key", Value: "no-context"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good-key"].Verified {
		t.Errorf("live PostHog key did not verify: %+v", byVal["good-key"])
	}
	if v := byVal["bad-key"]; v.Verified || !strings.Contains(v.Detail, "unpinned") {
		t.Errorf("unpinned 401 = %+v, want inconclusive", v)
	}
	if v := byVal["no-context"]; v.Verified || v.Detail != "context missing: posthog_host" {
		t.Errorf("no-context key = %+v", v)
	}
	if hits != 2 {
		t.Errorf("hits = %d, want 2 (the no-context row must not probe)", hits)
	}
}

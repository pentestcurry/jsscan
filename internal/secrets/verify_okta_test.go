package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOktaDetector(t *testing.T) {
	value := "00" + strings.Repeat("Qw3rQy9Pz2", 4)
	body := `okta: "` + value + `";`
	found := false
	for _, s := range ExtractSecrets([]byte(body), "https://example.com/app.js") {
		if s.Type == "okta_api_token" {
			found = true
		}
	}
	if !found {
		t.Errorf("no okta token reported for %q", body)
	}
	// The 00 prefix is part of the shape; a 42-character value without it is not.
	for _, s := range ExtractSecrets([]byte(`okta: "11`+strings.Repeat("Qw3rQy9Pz2", 4)+`";`), "https://example.com/app.js") {
		if s.Type == "okta_api_token" {
			t.Errorf("a value without the 00 prefix was reported: %+v", s)
		}
	}
}

func TestVerifyOktaToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "SSWS good" && r.URL.Path == "/api/v1/users/me" {
			w.WriteHeader(http.StatusOK)
			return
		}
		switch r.Header.Get("Authorization") {
		case "SSWS weird":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errorCode":"E0000011","errorSummary":"Invalid Token provided"}`))
		}
	}))
	defer srv.Close()

	ctx := map[string]string{"okta_domain": srv.URL}
	out := Verify(context.Background(), []Candidate{
		{Type: "okta_api_token", Value: "good", Context: ctx},
		{Type: "okta_api_token", Value: "bad", Context: ctx},
		{Type: "okta_api_token", Value: "weird", Context: ctx},
		{Type: "okta_api_token", Value: "no-context"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live Okta token did not verify: %+v", byVal["good"])
	}
	if v := byVal["bad"]; v.Verified || v.Detail != "rejected by provider" {
		t.Errorf("E0000011 401 = %+v, want rejected", v)
	}
	if v := byVal["weird"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("unexpected 401 body = %+v, want inconclusive", v)
	}
	if v := byVal["no-context"]; v.Verified || v.Detail != "context missing: okta_domain" {
		t.Errorf("no-context token = %+v", v)
	}
}

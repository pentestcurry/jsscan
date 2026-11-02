package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGrafanaDetector(t *testing.T) {
	body := `grafanaToken: "glsa_Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8";`
	found := false
	for _, s := range ExtractSecrets([]byte(body), "https://example.com/app.js") {
		if s.Type == "grafana_service_account_token" {
			found = true
		}
	}
	if !found {
		t.Errorf("no grafana token reported for %q", body)
	}
	for _, s := range ExtractSecrets([]byte(`glsa_short`), "https://example.com/app.js") {
		if s.Type == "grafana_service_account_token" {
			t.Errorf("a short glsa_ value was reported: %+v", s)
		}
	}
}

func TestVerifyGrafanaToken(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/api/user" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer good-key":
			w.WriteHeader(http.StatusOK)
		case "Bearer weird-key":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"Unauthorized"}`))
		}
	}))
	defer srv.Close()

	ctx := map[string]string{"grafana_host": srv.URL}
	out := Verify(context.Background(), []Candidate{
		{Type: "grafana_service_account_token", Value: "good-key", Context: ctx},
		{Type: "grafana_service_account_token", Value: "bad-key", Context: ctx},
		{Type: "grafana_service_account_token", Value: "weird-key", Context: ctx},
		{Type: "grafana_service_account_token", Value: "no-context"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good-key"].Verified {
		t.Errorf("live Grafana token did not verify: %+v", byVal["good-key"])
	}
	if v := byVal["bad-key"]; v.Verified || v.Detail != "rejected by provider" {
		t.Errorf("decisive 401 = %+v, want rejected", v)
	}
	if v := byVal["weird-key"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("unexpected 401 body = %+v, want inconclusive", v)
	}
	if v := byVal["no-context"]; v.Verified || v.Detail != "context missing: grafana_host" {
		t.Errorf("no-context token = %+v", v)
	}
	if hits != 3 {
		t.Errorf("hits = %d, want 3 (the no-context row must not probe)", hits)
	}
}

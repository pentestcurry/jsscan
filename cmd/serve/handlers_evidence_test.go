package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"jsscan/internal/auth"
	"jsscan/internal/platform"
)

func TestSelectEvidenceHostsPrefersAPINamesAndRespectsScope(t *testing.T) {
	sc := &platform.Scan{
		Hosts: []platform.HostRow{
			{Host: "api.example.com", Status: "alive", Code: 404},
			{Host: "app.example.com", Status: "alive", Code: 200},
			{Host: "uat.example.com", Status: "alive", Code: 200},
			{Host: "dead.example.com", Status: "dead"},
			{Host: "site.example.com", Status: "alive", Code: 200, OutOfScope: true},
		},
		Excluded: []string{"uat.example.com"},
	}
	got := selectEvidenceHosts(sc, nil, 10)
	if len(got) != 1 || got[0] != "api.example.com" {
		t.Fatalf("hosts = %v, want [api.example.com]", got)
	}
	// A requested host must still be in scope and responding; an arbitrary
	// value cannot aim the evidence pass at a host the scan did not see.
	got = selectEvidenceHosts(sc, []string{"site.example.com", "api.example.com", "evil.example"}, 10)
	if len(got) != 1 || got[0] != "api.example.com" {
		t.Fatalf("requested hosts = %v, want [api.example.com]", got)
	}
}

func TestNormalizeEvidenceSources(t *testing.T) {
	got, err := normalizeEvidenceSources(nil)
	if err != nil || len(got) != 2 || got[0] != "openapi" || got[1] != "wayback" {
		t.Fatalf("defaults = %v, %v", got, err)
	}
	if _, err := normalizeEvidenceSources([]string{"bogus"}); err == nil {
		t.Fatal("unknown source accepted")
	}
	got, err = normalizeEvidenceSources([]string{"Wayback", "wayback", "openapi"})
	if err != nil || len(got) != 2 {
		t.Fatalf("dedupe = %v, %v", got, err)
	}
}

func TestVerifyEvidenceURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	client := srv.Client()
	if status, _ := verifyEvidenceURL(context.Background(), client, http.MethodGet, srv.URL+"/v2/user"); status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
	if status, _ := verifyEvidenceURL(context.Background(), client, http.MethodGet, srv.URL+"/missing"); status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", status)
	}
	if status, _ := verifyEvidenceURL(context.Background(), client, http.MethodOptions, srv.URL+"/v2/order/place"); status != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d, want 204", status)
	}
}

func TestEvidenceProbeMethod(t *testing.T) {
	cases := map[string]string{
		"":       http.MethodGet,
		"GET":    http.MethodGet,
		"HEAD":   http.MethodHead,
		"POST":   http.MethodOptions,
		"PUT":    http.MethodOptions,
		"DELETE": http.MethodOptions,
	}
	for in, want := range cases {
		got, _ := evidenceProbeMethod(in)
		if got != want {
			t.Errorf("evidenceProbeMethod(%q) = %s, want %s", in, got, want)
		}
	}
	if _, note := evidenceProbeMethod("POST"); note == "" {
		t.Error("POST probe should carry a method note")
	}
}

func TestEvidenceSecurityState(t *testing.T) {
	cases := map[string]string{
		`{"security":null}`:            "public",
		`{"security":[]}`:              "public",
		`{"security":[{"OAUTH2":[]}]}`: "auth",
		`{}`:                           "unknown",
		`not-json`:                     "unknown",
	}
	for detail, want := range cases {
		if got := evidenceSecurityState(detail); got != want {
			t.Errorf("evidenceSecurityState(%q) = %q, want %q", detail, got, want)
		}
	}
	if got := evidenceGlobalSecurity(`{}`); got != "public" {
		t.Errorf("global no-security = %q, want public", got)
	}
	if got := evidenceGlobalSecurity(`{"security":[{"OAUTH2":[]}]}`); got != "auth" {
		t.Errorf("global auth = %q, want auth", got)
	}
	if got := effectiveEvidenceSecurity(`{}`, "public"); got != "public" {
		t.Errorf("effective inherited public = %q", got)
	}
	if got := effectiveEvidenceSecurity(`{}`, "auth"); got != "auth" {
		t.Errorf("effective inherited auth = %q", got)
	}
	if got := effectiveEvidenceSecurity(`{"security":null}`, "auth"); got != "public" {
		t.Errorf("operation-level public should win = %q", got)
	}
}

func TestApplyEvidenceAuthAttachesBearer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer tok" {
			http.Error(w, "missing auth", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	client := srv.Client()
	ac := &auth.AuthConfig{BearerToken: "tok"}
	if err := applyEvidenceAuth(context.Background(), client, ac); err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (auth header not attached)", resp.StatusCode)
	}
}

func TestSplitEvidenceSources(t *testing.T) {
	target, public := splitEvidenceSources([]string{"openapi", "wayback", "certspotter"})
	if len(target) != 1 || target[0] != "openapi" {
		t.Fatalf("target = %v", target)
	}
	if len(public) != 2 || public[0] != "wayback" || public[1] != "certspotter" {
		t.Fatalf("public = %v", public)
	}
	if !hasDomainEvidenceSource(public) {
		t.Fatal("certspotter should be a domain source")
	}
}

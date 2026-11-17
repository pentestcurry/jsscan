package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Wave 9 verifier tests. Each provider's endpoint var is pointed at an
// httptest server; the Auth0 tenant domain check is relaxed for loopback the
// same way the other endpoint seams are.

func TestVerifyBuildkiteToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/user" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		switch r.Header.Get("Authorization") {
		case "Bearer good":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"u1"}`))
		default:
			// The failure body is unpinned: any 401 stays inconclusive.
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"unauthorized"}`))
		}
	}))
	defer srv.Close()
	orig := buildkiteUserURL
	buildkiteUserURL = srv.URL + "/v2/user"
	defer func() { buildkiteUserURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "buildkite_api_token", Value: "good"},
		{Type: "buildkite_api_token", Value: "bad"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live Buildkite token did not verify: %+v", byVal["good"])
	}
	if v := byVal["bad"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("unpinned 401 = %+v, want inconclusive", v)
	}
}

func TestVerifyBitriseToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v0.1/me" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		// Bitrise documents a bare Authorization value — no Bearer prefix.
		if r.Header.Get("Authorization") == "Bearer good" {
			t.Error("Bitrise check sent a Bearer prefix the provider does not use")
		}
		switch r.Header.Get("Authorization") {
		case "good":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"slug":"u"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	orig := bitriseMeURL
	bitriseMeURL = srv.URL + "/v0.1/me"
	defer func() { bitriseMeURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "bitrise_personal_access_token", Value: "good"},
		{Type: "bitrise_personal_access_token", Value: "bad"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live Bitrise token did not verify: %+v", byVal["good"])
	}
	if v := byVal["bad"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("unpinned 401 = %+v, want inconclusive", v)
	}
}

func TestVerifyFirebaseWebAPIKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/acme/databases/(default)/documents" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		switch r.URL.Query().Get("key") {
		case "good":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"documents":[]}`))
		case "locked":
			// The key works but the database rules deny the read: inconclusive,
			// never "dead".
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"PERMISSION_DENIED"}}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":400,"message":"API_KEY_INVALID","status":"INVALID_ARGUMENT"}}`))
		}
	}))
	defer srv.Close()
	orig := firestoreDocumentsBase
	firestoreDocumentsBase = srv.URL + "/v1/projects"
	defer func() { firestoreDocumentsBase = orig }()

	ctx := map[string]string{"firebase_project": "acme"}
	out := Verify(context.Background(), []Candidate{
		{Type: "firebase_web_api_key", Value: "good", Context: ctx},
		{Type: "firebase_web_api_key", Value: "bad", Context: ctx},
		{Type: "firebase_web_api_key", Value: "locked", Context: ctx},
		{Type: "firebase_web_api_key", Value: "noctx"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live Firebase web key did not verify: %+v", byVal["good"])
	}
	if v := byVal["bad"]; v.Verified || v.Detail == "" || strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("API_KEY_INVALID 400 = %+v, want a decisive rejection", v)
	}
	// PERMISSION_DENIED means the key authenticated but the database is locked.
	if v := byVal["locked"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("locked database = %+v, want inconclusive", v)
	}
	// No project in context: reported, never probed at a guessed project.
	if v := byVal["noctx"]; v.Verified || !strings.Contains(v.Detail, "context missing") {
		t.Errorf("missing context = %+v, want context missing", v)
	}
}

func TestVerifyAuth0ClientSecret(t *testing.T) {
	var sawForm string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/token" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("Auth0 check used %s, want POST", r.Method)
		}
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		sawForm = string(body)
		switch {
		case strings.Contains(string(body), "client_secret=good"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"t","token_type":"Bearer"}`))
		case strings.Contains(string(body), "client_secret=no-grant"):
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"unauthorized_client","error_description":"Grant type not allowed"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		}
	}))
	defer srv.Close()
	origAllowed := auth0DomainAllowed
	auth0DomainAllowed = func(string) bool { return true }
	defer func() { auth0DomainAllowed = origAllowed }()

	ctx := map[string]string{
		"auth0_domain":     srv.URL,
		"auth0_client_id":  "0123456789abcdef0123456789abcdef",
	}
	out := Verify(context.Background(), []Candidate{
		{Type: "auth0_client_secret", Value: "good", Context: ctx},
		{Type: "auth0_client_secret", Value: "bad", Context: ctx},
		{Type: "auth0_client_secret", Value: "no-grant", Context: ctx},
		{Type: "auth0_client_secret", Value: "orphan"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live Auth0 pair did not verify: %+v", byVal["good"])
	}
	if v := byVal["bad"]; v.Verified || v.Detail != "rejected by provider" {
		t.Errorf("invalid_client = %+v, want rejected", v)
	}
	// unauthorized_client means Auth0 authenticated the pair; the grant is
	// what is disabled, so the credential itself is live.
	if v := byVal["no-grant"]; !v.Verified || !strings.Contains(v.Detail, "grant") {
		t.Errorf("unauthorized_client = %+v, want verified-no-grant", v)
	}
	if v, ok := byVal["orphan"]; !ok || v.Verified || !strings.Contains(v.Detail, "context missing") {
		t.Errorf("missing context = %+v present=%v, want context-missing verdict", v, ok)
	}
	if !strings.Contains(sawForm, "grant_type=client_credentials") ||
		!strings.Contains(sawForm, "client_id=0123456789abcdef0123456789abcdef") {
		t.Errorf("token request form = %q", sawForm)
	}
}

func TestVerifyAuth0DomainPinned(t *testing.T) {
	// A context domain outside *.auth0.com must never be dialed.
	origAllowed := auth0DomainAllowed
	auth0DomainAllowed = origAllowed // production rule
	defer func() { auth0DomainAllowed = origAllowed }()
	if auth0DomainAllowed("https://evil.example.com") {
		t.Error("non-auth0 domain admitted")
	}
	if !auth0DomainAllowed("https://tenant.auth0.com") {
		t.Error("auth0.com tenant refused")
	}
	out := Verify(context.Background(), []Candidate{{
		Type:    "auth0_client_secret",
		Value:   "whateversecretvalue1234567890abcdef",
		Context: map[string]string{"auth0_domain": "https://evil.example.com", "auth0_client_id": "0123456789abcdef0123456789abcdef"},
	}})
	if len(out) != 1 || out[0].Verified || !strings.Contains(out[0].Detail, "not an auth0.com") {
		t.Errorf("off-tenant domain verdict = %+v", out)
	}
}

func TestVerifyDockerHubAccessToken(t *testing.T) {
	var mu sync.Mutex
	gotAuth := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/users/login" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("Docker check used %s, want POST", r.Method)
		}
		u, p, _ := r.BasicAuth()
		mu.Lock()
		gotAuth[p] = u
		mu.Unlock()
		if p == "good" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"token":"jwt"}`))
			return
		}
		// Docker's failure body is not pinned: inconclusive, never "dead".
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	orig := dockerHubLoginURL
	dockerHubLoginURL = srv.URL + "/v2/users/login"
	defer func() { dockerHubLoginURL = orig }()

	ctx := map[string]string{"dockerhub_username": "octocat"}
	out := Verify(context.Background(), []Candidate{
		{Type: "dockerhub_access_token", Value: "good", Context: ctx},
		{Type: "dockerhub_access_token", Value: "bad", Context: ctx},
		{Type: "dockerhub_access_token", Value: "orphan"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live Docker PAT did not verify: %+v", byVal["good"])
	}
	if gotAuth["good"] != "octocat" {
		t.Errorf("basic auth user = %q, want octocat", gotAuth["good"])
	}
	if v := byVal["bad"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("unpinned 401 = %+v, want inconclusive", v)
	}
	if v, ok := byVal["orphan"]; !ok || v.Verified || !strings.Contains(v.Detail, "context missing") {
		t.Errorf("missing username = %+v present=%v, want context-missing verdict", v, ok)
	}
}

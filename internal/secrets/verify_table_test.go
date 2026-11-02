package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestVerifierTableIsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, chk := range verifierChecks {
		if len(chk.Types) == 0 {
			t.Errorf("a check has no types: %+v", chk)
		}
		if chk.URLFunc == nil && chk.URLValue == nil && chk.ContextURL == nil {
			t.Errorf("a check has no URL builder (URLFunc/URLValue/ContextURL): %+v", chk)
		}
		if chk.Method != "" && chk.Method != http.MethodGet && chk.Method != http.MethodHead {
			t.Errorf("check method %q is not read-only", chk.Method)
		}
		for _, typ := range chk.Types {
			if !verifiableTypes[typ] {
				t.Errorf("table type %q is not in verifiableTypes", typ)
			}
			if seen[typ] {
				t.Errorf("type %q appears in more than one check", typ)
			}
			seen[typ] = true
		}
	}
	for typ := range verifierByType {
		if !verifiableTypes[typ] {
			t.Errorf("indexed type %q is not verifiable", typ)
		}
	}
	// The first batch must actually be indexed.
	for _, typ := range []string{"github_token", "gitlab_routable_pat", "openrouter_api_key", "airtable_personal_access_token"} {
		if _, ok := verifierByType[typ]; !ok {
			t.Errorf("migrated type %q is missing from the index", typ)
		}
	}
}

// TestTableRunnerSendsTheCredentialAndMapsStatus pins the runner itself: the
// header placement and the success set.
func TestTableRunnerSendsTheCredentialAndMapsStatus(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if gotAuth != "Bearer live-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	chk := Check{
		Types:      []string{"test_key"},
		URLFunc:    func() string { return srv.URL },
		AuthHeader: "Authorization", AuthPrefix: "Bearer ",
	}
	ok, detail := runCheck(context.Background(), srv.Client(), chk, "live-key", nil)
	if !ok || detail == "" {
		t.Fatalf("live key = %v/%q, want verified with a note", ok, detail)
	}
	if gotAuth != "Bearer live-key" {
		t.Errorf("Authorization header = %q", gotAuth)
	}

	ok, detail = runCheck(context.Background(), srv.Client(), chk, "dead-key", nil)
	if ok || detail == "" {
		t.Fatalf("dead key = %v/%q, want rejected with a note", ok, detail)
	}
}

// TestTableSuccessSetAndQueryParam pins the two non-default shapes: a provider
// that answers 403 for a live-but-unprivileged key, and one that takes the key
// as a query parameter.
func TestTableSuccessSetAndQueryParam(t *testing.T) {
	forbidden := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer forbidden.Close()
	ok, detail := runCheck(context.Background(), forbidden.Client(), Check{
		Types: []string{"notion_like"}, URLFunc: func() string { return forbidden.URL },
		Success: []int{http.StatusOK, http.StatusForbidden},
	}, "live-key", nil)
	if !ok || detail == "" {
		t.Fatalf("403 with Success{200,403} = %v/%q, want verified", ok, detail)
	}

	query := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("access_key") != "query-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer query.Close()
	ok, detail = runCheck(context.Background(), query.Client(), Check{
		Types: []string{"query_like"}, URLFunc: func() string { return query.URL },
		QueryParam: "access_key",
	}, "query-key", nil)
	if !ok || detail == "" {
		t.Fatalf("query-param check = %v/%q, want verified", ok, detail)
	}

	basic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, authOK := r.BasicAuth()
		if !authOK || user != "api" || pass != "basic-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer basic.Close()
	ok, detail = runCheck(context.Background(), basic.Client(), Check{
		Types: []string{"basic_like"}, URLFunc: func() string { return basic.URL },
		BasicUser: "api",
	}, "basic-key", nil)
	if !ok || detail == "" {
		t.Fatalf("basic-auth check = %v/%q, want verified", ok, detail)
	}
}

// TestTableContextFacet pins the context seam: a required key that is missing
// is reported without a request, and a present key builds both the URL and the
// header a context-bound provider needs.
func TestTableContextFacet(t *testing.T) {
	var hits int32
	var gotApp, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		gotApp = r.Header.Get("X-App-Id")
		gotKey = r.Header.Get("X-API-Key")
		if r.URL.Path != "/APP1234567/keys" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	chk := Check{
		Types:          []string{"ctx_like"},
		RequireContext: []string{"app_id"},
		ContextURL:     func(c map[string]string) string { return srv.URL + "/" + c["app_id"] + "/keys" },
		AuthHeader:     "X-API-Key",
		ContextHeaders: map[string]string{"X-App-Id": "app_id"},
	}
	ok, detail := runCheck(context.Background(), srv.Client(), chk, "secret", nil)
	if ok || detail != "context missing: app_id" {
		t.Fatalf("missing context = %v/%q, want the explicit miss", ok, detail)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Errorf("a missing context still issued %d request(s)", hits)
	}
	ok, detail = runCheck(context.Background(), srv.Client(), chk, "secret", map[string]string{"app_id": "APP1234567"})
	if !ok || detail == "" {
		t.Fatalf("present context = %v/%q, want verified", ok, detail)
	}
	if gotApp != "APP1234567" || gotKey != "secret" {
		t.Errorf("headers app=%q key=%q", gotApp, gotKey)
	}
}

// TestVerifyAlgoliaWithContext is the first context-bound provider: the key is
// useless without the application id, and a row with no app id is reported as
// such instead of probing a guessed host.
func TestVerifyAlgoliaWithContext(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("X-Algolia-API-Key") != "admin-key" || r.Header.Get("X-Algolia-Application-Id") != "APP1234567" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	orig := algoliaKeysURL
	algoliaKeysURL = srv.URL + "/%s/keys"
	defer func() { algoliaKeysURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "algolia_admin_key", Value: "admin-key", Context: map[string]string{"app_id": "APP1234567"}},
		{Type: "algolia_admin_key", Value: "no-context"},
	})
	if len(out) != 2 {
		t.Fatalf("got %d verdicts, want 2: %+v", len(out), out)
	}
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["admin-key"].Verified {
		t.Errorf("context-bound Algolia key did not verify: %+v", byVal["admin-key"])
	}
	if v := byVal["no-context"]; v.Verified || v.Detail != "context missing: app_id" {
		t.Errorf("no-context key = %+v", v)
	}
	if hits != 1 {
		t.Errorf("hits = %d, want 1 (the no-context row must not probe)", hits)
	}
}

// TestVerifyUsesTheTableForAMigratedProvider proves the dispatch reaches the
// table: the test patches the same package URL variable the old switch read.
func TestVerifyUsesTheTableForAMigratedProvider(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer live-openrouter" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	orig := openRouterKeyURL
	openRouterKeyURL = srv.URL
	defer func() { openRouterKeyURL = orig }()

	out := Verify(context.Background(), []Candidate{{Type: "openrouter_api_key", Value: "live-openrouter"}})
	if len(out) != 1 || !out[0].Verified {
		t.Fatalf("table-migrated provider did not verify: %+v", out)
	}
}

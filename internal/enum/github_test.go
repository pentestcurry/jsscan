package enum

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGitHubCodeSourceExtractsNamesUnderTheDomain(t *testing.T) {
	var hits int32
	var gotAuth, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		gotAuth = r.Header.Get("Authorization")
		gotQuery = r.URL.Query().Get("q")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []any{
				map[string]any{
					"html_url":   "https://github.com/acme/app/blob/main/config.js",
					"path":       "config.js",
					"repository": map[string]any{"full_name": "acme/app"},
					"text_matches": []any{
						map[string]any{"fragment": `api.example.com and other.example.com, not evil.com`},
					},
				},
			},
		})
	}))
	defer srv.Close()
	orig := githubAPIBase
	githubAPIBase = srv.URL
	defer func() { githubAPIBase = orig }()
	t.Setenv("JSSCAN_GITHUB_TOKEN", "test-token")

	names, err := (GitHubCodeSource{}).Collect(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if !strings.Contains(gotQuery, "example.com") {
		t.Errorf("query = %q", gotQuery)
	}
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	if !set["api.example.com"] || !set["other.example.com"] {
		t.Errorf("names = %v, want the two example.com names", names)
	}
	if set["evil.com"] {
		t.Errorf("an out-of-domain name was emitted: %v", names)
	}
	if hits != 1 {
		t.Errorf("hits = %d, want 1", hits)
	}
}

func TestGitHubCodeSourceNoOpsWithoutAToken(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer srv.Close()
	orig := githubAPIBase
	githubAPIBase = srv.URL
	defer func() { githubAPIBase = orig }()
	t.Setenv("JSSCAN_GITHUB_TOKEN", "")

	names, err := (GitHubCodeSource{}).Collect(context.Background(), "example.com")
	if err != nil || len(names) != 0 {
		t.Fatalf("no-token collect = %v, %v; want no-op", names, err)
	}
	if hits != 0 {
		t.Errorf("a tokenless source sent %d request(s)", hits)
	}
}

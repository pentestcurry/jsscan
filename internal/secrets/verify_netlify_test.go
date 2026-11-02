package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNetlifyDetector(t *testing.T) {
	value := strings.Repeat("abcdefghij", 4) // 40 lowercase
	body := `netlify: "` + value + `";`
	found := false
	for _, s := range ExtractSecrets([]byte(body), "https://example.com/app.js") {
		if s.Type == "netlify_access_token" {
			found = true
		}
	}
	if !found {
		t.Errorf("no netlify token reported for %q", body)
	}
	for _, s := range ExtractSecrets([]byte(`netlify: "short";`), "https://example.com/app.js") {
		if s.Type == "netlify_access_token" {
			t.Errorf("a short value was reported: %+v", s)
		}
	}
}

func TestVerifyNetlifyToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer good" && r.URL.Path == "/api/v1/user" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	orig := netlifyUserURL
	netlifyUserURL = srv.URL + "/api/v1/user"
	defer func() { netlifyUserURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "netlify_access_token", Value: "good"},
		{Type: "netlify_access_token", Value: "bad"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live Netlify token did not verify: %+v", byVal["good"])
	}
	if v := byVal["bad"]; v.Verified || !strings.Contains(v.Detail, "unpinned") {
		t.Errorf("Netlify 401 = %+v, want inconclusive (failure body unpinned)", v)
	}
}

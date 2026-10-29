package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The long tail's identity endpoints: a live credential answers 200, a dead
// one does not, and the value never appears in the verdict.
func TestVerifyLongTailIdentityEndpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("PRIVATE-TOKEN") {
		case "glpat-good":
			w.WriteHeader(http.StatusOK)
			return
		case "":
			switch r.Header.Get("Authorization") {
			case "Bearer nt-good":
				w.WriteHeader(http.StatusOK)
				return
			case "Bearer nt-dead":
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		if r.Header.Get("DD-API-KEY") == "dd-good" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	origGitlab, origNotion, origDatadog := gitlabUserURL, notionMeURL, datadogValidateURL
	gitlabUserURL, notionMeURL, datadogValidateURL = srv.URL, srv.URL, srv.URL
	defer func() {
		gitlabUserURL, notionMeURL, datadogValidateURL = origGitlab, origNotion, origDatadog
	}()

	out := Verify(context.Background(), []Candidate{
		{Type: "gitlab_routable_pat", Value: "glpat-good"},
		{Type: "gitlab_routable_pat", Value: "glpat-dead"},
		{Type: "notion_api_token", Value: "nt-good"},
		{Type: "notion_api_token", Value: "nt-dead"},
		{Type: "datadog_access_token", Value: "dd-good"},
		{Type: "datadog_access_token", Value: "dd-dead"},
	})
	if len(out) != 6 {
		t.Fatalf("expected six verdicts, got %+v", out)
	}
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	for value, want := range map[string]bool{
		"glpat-good": true, "glpat-dead": false,
		"nt-good": true, "nt-dead": false,
		"dd-good": true, "dd-dead": false,
	} {
		v, ok := byVal[value]
		if !ok {
			t.Errorf("no verdict for %s", value)
			continue
		}
		if v.Verified != want {
			t.Errorf("%s verified=%v, want %v (%s)", value, v.Verified, want, v.Detail)
		}
		if v.Detail == "" {
			t.Errorf("%s has no detail; a verdict must say what the provider answered", value)
		}
	}
}

// The types with no read-only endpoint must never be probed.
func TestVerifySkipsTheUnprovableLongTail(t *testing.T) {
	for _, typ := range []string{
		"microsoft_teams_webhook",
		"linear_client_secret",
		"bitbucket_client_secret",
		"mailchimp_api_key",
		"intercom_api_key",
		"hubspot_api_key",
		"atlassian_api_token",
		"age_secret_key",
		"http_basic_auth_header",
		"npmrc_auth_token",
		"bitbucket_client_id",
		"linear_api_key",
	} {
		if VerifiableTypes()[typ] {
			t.Errorf("%s must not be actively probed", typ)
		}
	}
}

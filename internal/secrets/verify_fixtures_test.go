package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFailureFixturesArePinned(t *testing.T) {
	rowsByType := map[string]Check{}
	for _, chk := range verifierChecks {
		for _, typ := range chk.Types {
			rowsByType[typ] = chk
		}
	}
	for typ, chk := range rowsByType {
		if chk.FailureBody == "" && !chk.FailureBodyEmpty {
			if _, unpinned := unpinnedFailureBodies[typ]; unpinned && !chk.FailureBodyUnpinned {
				t.Errorf("%s is listed unpinned but does not set FailureBodyUnpinned", typ)
			}
			continue
		}
		fixture, ok := failureFixtures[typ]
		if !ok {
			t.Errorf("%s has a failure shape but no captured fixture", typ)
			continue
		}
		if chk.FailureBody != "" && !strings.Contains(fixture, chk.FailureBody) {
			t.Errorf("%s fixture %q does not contain its marker %q", typ, fixture, chk.FailureBody)
		}
		if chk.FailureBodyEmpty && fixture != "" {
			t.Errorf("%s is an empty-body row but its fixture is %q", typ, fixture)
		}
		if chk.DocURL == "" && unpinnedDocURLs[typ] == "" {
			t.Errorf("%s has a failure fixture but neither a DocURL nor an unpinned reason", typ)
		}
	}
	for typ := range failureFixtures {
		chk, ok := rowsByType[typ]
		if !ok || (chk.FailureBody == "" && !chk.FailureBodyEmpty) {
			t.Errorf("orphan fixture for %s: no Check row uses it", typ)
		}
	}
	for typ := range unpinnedFailureBodies {
		chk, ok := rowsByType[typ]
		if !ok {
			t.Errorf("unpinned entry for unknown type %s", typ)
			continue
		}
		if chk.FailureBody != "" {
			t.Errorf("%s is listed unpinned but carries FailureBody %q", typ, chk.FailureBody)
		}
		if !chk.FailureBodyUnpinned {
			t.Errorf("%s is listed unpinned but does not set the flag", typ)
		}
	}
	for typ := range unpinnedDocURLs {
		chk, ok := rowsByType[typ]
		if !ok {
			t.Errorf("unpinned-doc entry for unknown type %s", typ)
			continue
		}
		if chk.DocURL != "" {
			t.Errorf("%s is listed unpinned-doc but carries DocURL %q", typ, chk.DocURL)
		}
	}
}

func TestVerifyNPMEmptyBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer good":
			w.WriteHeader(http.StatusOK)
		case "Bearer weird":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	orig := npmUserURL
	npmUserURL = srv.URL
	defer func() { npmUserURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "npm_token", Value: "good"},
		{Type: "npm_token", Value: "bad"},
		{Type: "npm_token", Value: "weird"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live npm token did not verify: %+v", byVal["good"])
	}
	if v := byVal["bad"]; v.Verified || v.Detail != "rejected by provider" {
		t.Errorf("empty-body 401 = %+v, want rejected", v)
	}
	if v := byVal["weird"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("non-empty 401 = %+v, want inconclusive", v)
	}
}

func TestVerifyContentfulMarker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer good":
			w.WriteHeader(http.StatusOK)
		case "Bearer weird":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"nope"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"An access token is required.","sys":{"id":"AccessTokenInvalid"}}`))
		}
	}))
	defer srv.Close()
	orig := contentfulMeURL
	contentfulMeURL = srv.URL
	defer func() { contentfulMeURL = orig }()

	out := Verify(context.Background(), []Candidate{
		{Type: "contentful_personal_access_token", Value: "good"},
		{Type: "contentful_personal_access_token", Value: "bad"},
		{Type: "contentful_personal_access_token", Value: "weird"},
	})
	byVal := map[string]Verdict{}
	for _, v := range out {
		byVal[v.Value] = v
	}
	if !byVal["good"].Verified {
		t.Errorf("live Contentful token did not verify: %+v", byVal["good"])
	}
	if v := byVal["bad"]; v.Verified || v.Detail != "rejected by provider" {
		t.Errorf("AccessTokenInvalid 401 = %+v, want rejected", v)
	}
	if v := byVal["weird"]; v.Verified || !strings.Contains(v.Detail, "inconclusive") {
		t.Errorf("unexpected 401 = %+v, want inconclusive", v)
	}
}

// TestFailureFixturesDriveTheRunner feeds each fixture through a synthetic 401:
// the row must report rejected, while a 401 with no recognized body must say
// inconclusive.
func TestFailureFixturesDriveTheRunner(t *testing.T) {
	rowsByType := map[string]Check{}
	for _, chk := range verifierChecks {
		for _, typ := range chk.Types {
			rowsByType[typ] = chk
		}
	}
	for typ, fixture := range failureFixtures {
		t.Run(typ, func(t *testing.T) {
			chk := rowsByType[typ]
			// Point the request at the test server regardless of the row's URL shape.
			chk.URLValue = nil
			chk.ContextURL = nil
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(fixture))
			}))
			defer srv.Close()
			chk.URLFunc = func() string { return srv.URL }

			cctx := map[string]string{}
			for _, key := range chk.RequireContext {
				cctx[key] = "x"
			}
			ok, detail := runCheck(context.Background(), srv.Client(), chk, "key", cctx)
			if ok || detail != "rejected by provider" {
				t.Errorf("fixture verdict = %v/%q, want rejected", ok, detail)
			}
		})
	}

	// A 401 with no recognized body is not a rejection.
	chk := rowsByType["circleci_token"]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	chk.URLFunc = func() string { return srv.URL }
	if ok, detail := runCheck(context.Background(), srv.Client(), chk, "key", nil); ok || !strings.Contains(detail, "inconclusive") {
		t.Errorf("empty 401 = %v/%q, want inconclusive", ok, detail)
	}

	// An unpinned row never claims rejected.
	ph := rowsByType["posthog_api_key"]
	ph.URLFunc = func() string { return srv.URL }
	ph.ContextURL = nil
	cctx := map[string]string{"posthog_host": "x"}
	if ok, detail := runCheck(context.Background(), srv.Client(), ph, "key", cctx); ok || !strings.Contains(detail, "unpinned") {
		t.Errorf("unpinned PostHog 401 = %v/%q, want inconclusive", ok, detail)
	}
}

package vdp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchPolicyPageOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<html>VDP policy: report to security@demo.net</html>"))
	}))
	defer srv.Close()

	pp := FetchPolicyPage(context.Background(), srv.Client(), srv.URL+"/policy")
	if pp.Status != 200 || pp.Note != "" {
		t.Fatalf("status=%d note=%q", pp.Status, pp.Note)
	}
	if !strings.Contains(pp.Raw, "security@demo.net") {
		t.Fatal("policy body must be stored verbatim")
	}
	if pp.ContentType == "" || pp.FetchedAt.IsZero() {
		t.Fatalf("content type / fetch time missing: %#v", pp)
	}
}

func TestFetchPolicyPageRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer srv.Close()

	pp := FetchPolicyPage(context.Background(), srv.Client(), srv.URL+"/policy")
	if pp.Status != 403 {
		t.Fatalf("status = %d, want 403 recorded", pp.Status)
	}
	if pp.Note == "" || pp.Raw != "" {
		t.Fatalf("a refusal must be a note, not a body: %#v", pp)
	}
}

func TestFetchPolicyPageTransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL + "/policy"
	srv.Close()

	pp := FetchPolicyPage(context.Background(), http.DefaultClient, url)
	if pp.Note == "" {
		t.Fatal("transport error must land in the note")
	}
	if pp.Raw != "" || pp.Status != 0 {
		t.Fatalf("no body/status on transport error: %#v", pp)
	}
}

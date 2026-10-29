package crawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A potential_bac becomes confirmed_idor only when a *different* identifier returns a
// matching object. Two user records served by id, same shape, prove exactly that: the
// baseline is /users/1, the confirmation mutates the id to 2 and must confirm.
func TestIDORConfirmationWithDifferentID(t *testing.T) {
	serve := func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/users/")
		if !strings.HasPrefix(r.URL.Path, "/users/") || id == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"%s","email":"u%s@example.com","role":"user"}`, id, id)
	}
	srv := httptest.NewServer(http.HandlerFunc(serve))
	defer srv.Close()

	observed := &ObservedValues{byKind: map[string][]string{}}
	baseline := replayOnce(context.Background(), srv.Client(), http.MethodGet, srv.URL+"/users/1", nil, "")
	if baseline == nil {
		t.Fatal("baseline probe failed")
	}

	if !confirmIDOR(context.Background(), srv.Client(), http.MethodGet, srv.URL+"/users/1", nil, observed, baseline) {
		t.Fatal("a leaky endpoint serving a second id should confirm as IDOR")
	}
}

// The same request must not confirm when the mutated id is refused, and not when the URL
// has no identifier to mutate at all.
func TestIDORDoesNotConfirmWhenSecondIDRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/users/1" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"1","email":"u1@example.com","role":"user"}`)
	}))
	defer srv.Close()

	observed := &ObservedValues{byKind: map[string][]string{}}
	baseline := replayOnce(context.Background(), srv.Client(), http.MethodGet, srv.URL+"/users/1", nil, "")
	if baseline == nil {
		t.Fatal("baseline probe failed")
	}
	if confirmIDOR(context.Background(), srv.Client(), http.MethodGet, srv.URL+"/users/1", nil, observed, baseline) {
		t.Fatal("403 on the mutated id must not confirm")
	}
	// A path with no identifier-shaped segment cannot be mutated.
	if confirmIDOR(context.Background(), srv.Client(), http.MethodGet, srv.URL+"/users", nil, observed, baseline) {
		t.Fatal("a URL with no identifier must not confirm")
	}
}

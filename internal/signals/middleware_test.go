package signals

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestConfirmMiddlewareBypass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-middleware-subrequest") == "middleware" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	found := ConfirmMiddlewareBypass(srv.Client(), srv.URL+"/admin")
	if len(found) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(found), found)
	}
	if found[0].Kind != KindMiddleware || found[0].Severity != SevHigh {
		t.Errorf("kind/severity = %q/%q, want middleware_bypass/high", found[0].Kind, found[0].Severity)
	}

	// A route that stays walled with the header is not a bypass.
	walled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer walled.Close()
	if got := ConfirmMiddlewareBypass(walled.Client(), walled.URL+"/admin"); len(got) != 0 {
		t.Errorf("a still-walled route produced findings: %+v", got)
	}

	// A route that is already open proves nothing about the middleware.
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer open.Close()
	if got := ConfirmMiddlewareBypass(open.Client(), open.URL+"/public"); len(got) != 0 {
		t.Errorf("an already-open route produced findings: %+v", got)
	}
}

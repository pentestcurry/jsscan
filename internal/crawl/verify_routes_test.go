package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
)

func newTestVerifier(t *testing.T, srv *httptest.Server) (*RouteVerifier, string) {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return NewRouteVerifier(Options{AllowedHosts: []string{u.Hostname()}}, srv.Client()), u.Host
}

// TestProbeRouteNeverSendsWriteVerb pins the standing rule: route verification
// is GET/HEAD/OPTIONS only. A source-typed POST is fingerprinted with OPTIONS,
// and an unknown verb is named from the Allow header rather than by sending a
// write request at an endpoint the crawl has not seen answered.
func TestProbeRouteNeverSendsWriteVerb(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, POST, DELETE")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	rv, host := newTestVerifier(t, srv)

	cases := []struct{ method, want string }{
		{"", "POST"},     // unknown: OPTIONS harvest names POST
		{"POST", "POST"}, // source write verb: OPTIONS fingerprints, POST is never sent
		{"GET", "GET"},   // safe verb: one GET
	}
	for _, tc := range cases {
		mu.Lock()
		methods = nil
		mu.Unlock()
		rec, err := rv.probeRoute(context.Background(), srv.URL+"/api/items", URLRecord{
			Host: host, URL: "/api/items", Source: srv.URL + "/app.js", Method: tc.method,
		})
		if err != nil {
			t.Fatalf("%q: %v", tc.method, err)
		}
		if rec == nil {
			t.Fatalf("%q: no verified record", tc.method)
		}
		if rec.Method != tc.want {
			t.Errorf("%q: record method %q, want %q", tc.method, rec.Method, tc.want)
		}
		mu.Lock()
		sent := append([]string(nil), methods...)
		mu.Unlock()
		for _, m := range sent {
			switch m {
			case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				t.Errorf("%q: sent write verb %s (methods %v)", tc.method, m, sent)
			}
		}
		if tc.method != "GET" {
			if len(sent) != 1 || sent[0] != http.MethodOptions {
				t.Errorf("%q: sent %v, want [OPTIONS]", tc.method, sent)
			}
		}
	}
}

func TestProbeRouteFallsBackToGetWhenOptionsRefused(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	rv, host := newTestVerifier(t, srv)

	rec, err := rv.probeRoute(context.Background(), srv.URL+"/api/items", URLRecord{
		Host: host, URL: "/api/items", Source: srv.URL + "/app.js",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec == nil || rec.Method != http.MethodGet {
		t.Fatalf("record %+v, want a GET verification", rec)
	}
	mu.Lock()
	sent := append([]string(nil), methods...)
	mu.Unlock()
	if len(sent) != 2 || sent[0] != http.MethodOptions || sent[1] != http.MethodGet {
		t.Errorf("sent %v, want [OPTIONS GET]", sent)
	}
}

func TestProbeOnceRefusesWriteVerb(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a write request reached the server: %s", r.Method)
	}))
	defer srv.Close()
	rv, host := newTestVerifier(t, srv)
	if _, _, err := rv.probeOnce(context.Background(), http.MethodPost, srv.URL+"/x", URLRecord{Host: host}); err == nil {
		t.Fatal("probeOnce accepted POST")
	}
}

func TestChooseAllowedMethod(t *testing.T) {
	cases := []struct{ in, want string }{
		{"GET, POST, DELETE", http.MethodPost},
		{"get, head", http.MethodGet},
		{"OPTIONS", ""},
		{"*", ""},
		{"", ""},
		{"PATCH", http.MethodPatch},
	}
	for _, tc := range cases {
		if got := chooseAllowedMethod(tc.in); got != tc.want {
			t.Errorf("chooseAllowedMethod(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

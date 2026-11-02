package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// swapToLoopbackAuthDiff swaps the second identity's transport for a plain one
// so the replay can reach a loopback httptest server (netguard refuses loopback
// by design) — the same seam the websocket probe's wsDial uses.
func swapToLoopbackAuthDiff(t *testing.T) {
	t.Helper()
	orig := secondClientTransport
	secondClientTransport = func(opts Options) http.RoundTripper {
		return transportWithFallback(http.DefaultTransport, opts)
	}
	t.Cleanup(func() { secondClientTransport = orig })
}

// roleClient is a client that names a role on every request, so one handler
// can tell the two identities apart.
func roleClient(role string) *http.Client {
	return &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			req.Header.Set("X-Role", role)
			return http.DefaultTransport.RoundTrip(req)
		}),
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// The leak shape: A creates an object, both A and B can read it back. The sweep
// must confirm the IDOR against the object it created — not a mutated id that
// might not exist.
func TestCreateReadSweepConfirmsCrossUserLeak(t *testing.T) {
	swapToLoopbackAuthDiff(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/orders":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":701,"title":"thing"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/orders/701":
			_, _ = w.Write([]byte(`{"id":701,"title":"thing"}`))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	routes := []URLRecord{{
		Host: "127.0.0.1", URL: srv.URL + "/api/orders", Method: http.MethodPost, StatusCode: http.StatusOK,
	}}
	rows, replayable, stats := runAuthDiff(context.Background(), Options{}, roleClient("owner"), routes, nil, nil, nil)
	if replayable != 1 {
		t.Fatalf("replayable = %d, want 1", replayable)
	}
	if stats.attempts != 1 || stats.confirmed != 1 {
		t.Fatalf("sweep stats = %+v, want attempts=1 confirmed=1", stats)
	}
	var leak *AuthDiffResult
	for i := range rows {
		if rows[i].Verdict == AuthDiffConfirmedIDOR && rows[i].Method == "POST→GET" {
			leak = &rows[i]
		}
	}
	if leak == nil {
		t.Fatalf("no POST→GET confirmed_idor row in %+v", rows)
	}
	if leak.URL != srv.URL+"/api/orders/701" {
		t.Errorf("leak URL = %s, want the appended object URL", leak.URL)
	}
	if leak.SecondID != AuthDiffIdentityUnauthenticated {
		t.Errorf("second identity = %q, want unauthenticated (no secondary auth supplied)", leak.SecondID)
	}
}

// The wall shape: B's read is refused. That is a real cross-user result and the
// stats must say so without inventing a row.
func TestCreateReadSweepCountsWalls(t *testing.T) {
	swapToLoopbackAuthDiff(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/orders":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":9}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/orders/9" && r.Header.Get("X-Role") == "owner":
			_, _ = w.Write([]byte(`{"id":9}`))
		default:
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	}))
	defer srv.Close()

	routes := []URLRecord{{
		Host: "127.0.0.1", URL: srv.URL + "/api/orders", Method: http.MethodPost, StatusCode: http.StatusOK,
	}}
	rows, stats := createReadSweep(context.Background(), roleClient("owner"), roleClient("other"), AuthDiffIdentitySecondary, routes, nil, nil, nil)
	if stats.attempts != 1 || stats.walls != 1 || stats.confirmed != 0 {
		t.Fatalf("stats = %+v, want attempts=1 walls=1 confirmed=0", stats)
	}
	if len(rows) != 0 {
		t.Errorf("rows = %+v, want none (a wall is not a finding)", rows)
	}
}

// A creation that names no identifier has nothing to read back; the sweep
// counts the attempt and stays silent.
func TestCreateReadSweepSkipsIdentifierlessResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	routes := []URLRecord{{
		Host: "127.0.0.1", URL: srv.URL + "/api/orders", Method: http.MethodPost, StatusCode: http.StatusOK,
	}}
	rows, stats := createReadSweep(context.Background(), srv.Client(), srv.Client(), AuthDiffIdentitySecondary, routes, nil, nil, nil)
	if stats.attempts != 1 || stats.confirmed != 0 || stats.walls != 0 || len(rows) != 0 {
		t.Fatalf("stats=%+v rows=%d, want a silent counted attempt", stats, len(rows))
	}
}

// Most APIs number their ids: a numeric id must survive the extraction, and the
// substitution must plant a chosen value in the identifier segment.
func TestStrongestCreatedIdentifierAndSubstitution(t *testing.T) {
	if id, ok := strongestCreatedIdentifier([]byte(`{"title":"x","id":701}`)); !ok || id != "701" {
		t.Errorf("numeric id = %q ok=%v, want 701", id, ok)
	}
	if id, ok := strongestCreatedIdentifier([]byte(`{"order_ref":"a8f3c2d1-1111-4222-8333-444455556666"}`)); !ok || id != "a8f3c2d1-1111-4222-8333-444455556666" {
		t.Errorf("uuid value = %q ok=%v", id, ok)
	}
	if id, ok := strongestCreatedIdentifier([]byte(`{"message":"created"}`)); ok || id != "" {
		t.Errorf("no identifier = %q ok=%v, want none", id, ok)
	}
	if id, ok := strongestCreatedIdentifier([]byte(`{"external_ref":"ord-20931-x"}`)); ok || id != "" {
		// The key is not an id name and the value is a bare slug — too weak to name an object.
		t.Errorf("bare slug under a non-id key = %q ok=%v, want none", id, ok)
	}
	sub, ok := substituteIdentifier("https://api.example.com/orders/42/items", "777")
	if !ok || sub != "https://api.example.com/orders/777/items" {
		t.Errorf("substituteIdentifier = %q ok=%v, want the int segment replaced", sub, ok)
	}
	if _, ok := substituteIdentifier("https://api.example.com/orders", "777"); ok {
		t.Errorf("substituteIdentifier succeeded on a path with no identifier segment")
	}
}

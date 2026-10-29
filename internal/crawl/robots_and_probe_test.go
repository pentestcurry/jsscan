package crawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"jsscan/internal/secrets"
)

// robotsDisallowServer serves a robots.txt that disallows /blocked/, a page linking to a
// script under it, and that script. It reports how often the script was requested.
func robotsDisallowServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var blocked atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, "User-agent: *\nDisallow: /blocked/\n")
	})
	mux.HandleFunc("/blocked/hidden.js", func(w http.ResponseWriter, r *http.Request) {
		blocked.Add(1)
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = fmt.Fprint(w, `var k="Zq7Wm3Rt9Yp2Ld6Nv4Hx8Bs1";`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body><script src="/blocked/hidden.js"></script></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &blocked
}

// Honouring robots.txt is the default: a disallowed script must not be fetched at all.
func TestRobotsDisallowIsHonouredByDefault(t *testing.T) {
	srv, blocked := robotsDisallowServer(t)

	if _, err := Crawl(context.Background(), []SeedHost{{Host: srv.Listener.Addr().String(), Scheme: "http"}}, Options{
		Mode:         ModeMild,
		Concurrency:  2,
		PerHostDelay: 1,
		Transport:    srv.Client().Transport,
	}); err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if n := blocked.Load(); n != 0 {
		t.Fatalf("disallowed script fetched %d time(s) without IgnoreRobots", n)
	}
}

// IgnoreRobots is the whole point of the toggle: the same crawl now reaches the script, which
// is where the key sits.
func TestIgnoreRobotsFetchesDisallowedScript(t *testing.T) {
	srv, blocked := robotsDisallowServer(t)

	var mu sync.Mutex
	found := map[string]bool{}
	res, err := Crawl(context.Background(), []SeedHost{{Host: srv.Listener.Addr().String(), Scheme: "http"}}, Options{
		Mode:         ModeMild,
		Concurrency:  2,
		PerHostDelay: 1,
		Transport:    srv.Client().Transport,
		IgnoreRobots: true,
		OnSecrets: func(src string, got []secrets.Secret) {
			mu.Lock()
			defer mu.Unlock()
			for _, s := range got {
				found[s.Value] = true
			}
		},
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if n := blocked.Load(); n == 0 {
		t.Fatal("disallowed script never fetched with IgnoreRobots set")
	}
	mu.Lock()
	defer mu.Unlock()
	if !found["Zq7Wm3Rt9Yp2Ld6Nv4Hx8Bs1"] {
		t.Fatalf("key inside the disallowed script not reported (counts=%v)", res.Counts)
	}
}

// A probe is only worth a row when it returned a document: a host that answers none of the
// config paths must not gain dozens of dead rows in the URL listing.
func TestConfigProbeRecordsOnlyServedDocuments(t *testing.T) {
	const planted = "aB3xK9mQ7pR2wT8zL4vN6sY1"
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, "User-agent: *\nAllow: /\n")
	})
	mux.HandleFunc("/config.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"apiKey":"%s"}`, planted)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body>nothing to see</body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var mu sync.Mutex
	found := map[string]bool{}
	res, err := Crawl(context.Background(), []SeedHost{{Host: srv.Listener.Addr().String(), Scheme: "http"}}, Options{
		Mode:         ModeMild,
		Concurrency:  2,
		PerHostDelay: 1,
		Transport:    srv.Client().Transport,
		OnSecrets: func(src string, got []secrets.Secret) {
			mu.Lock()
			defer mu.Unlock()
			for _, s := range got {
				found[s.Value] = true
			}
		},
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if got := res.Counts["config_probe"]; got != len(configProbePaths) {
		t.Errorf("config_probe = %d, want %d (one per path)", got, len(configProbePaths))
	}
	if got := res.Counts["config_hit"]; got != 1 {
		t.Errorf("config_hit = %d, want 1", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if !found[planted] {
		t.Fatalf("key in /config.json not reported (counts=%v)", res.Counts)
	}

	var probeRows []string
	for _, u := range res.URLs {
		if u.Source == "config-probe" {
			probeRows = append(probeRows, u.URL)
		}
	}
	// The 404s left no rows: the only config-probe row is the path that was served.
	if len(probeRows) != 1 {
		t.Fatalf("config-probe rows = %v, want exactly the one served path", probeRows)
	}
}

package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An unlimited scan must ignore the caps it was given, not merely prefer larger defaults, and
// it must finish without the limit warning.
func TestUnlimitedIgnoresCaps(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("User-agent: *\nAllow: /\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><script src="/a.js"></script><script src="/b.js"></script></body></html>`))
	})
	for _, path := range []string{"/a.js", "/b.js"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`var a = 1;`))
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	host := srv.Listener.Addr().String()

	// A cap of 1 would normally stop the crawl after the first recorded row.
	res, err := Crawl(context.Background(), []SeedHost{{Host: host, Scheme: "http"}}, Options{
		Mode:        ModeMild,
		Concurrency: 2,
		Transport:   srv.Client().Transport,
		MaxRequests: 1,
		MaxDuration: time.Second,
		Unlimited:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if res.Counts["urls"] < 3 {
		t.Errorf("unlimited crawl recorded only %d url(s); the caps were not lifted: counts=%v warnings=%v",
			res.Counts["urls"], res.Counts, res.Warnings)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "limit reached") {
			t.Errorf("unlimited crawl still reported a limit: %q", w)
		}
	}
}

// Route verification carries its own caps (500 per host, 5,000 total in Max mode) and they
// must be lifted too, or an unlimited crawl still refuses to verify most of what it found.
func TestUnlimitedLiftsRouteVerificationCaps(t *testing.T) {
	capped := NewRouteVerifier(Options{Mode: ModeMax}, nil)
	if capped.maxPerHost != 500 || capped.maxTotal != 5000 {
		t.Errorf("Max mode caps = %d/%d, want 500/5000", capped.maxPerHost, capped.maxTotal)
	}

	open := NewRouteVerifier(Options{Mode: ModeMax, Unlimited: true}, nil)
	if open.maxPerHost != 0 || open.maxTotal != 0 {
		t.Errorf("unlimited caps = %d/%d, want 0/0 (no cap)", open.maxPerHost, open.maxTotal)
	}
}

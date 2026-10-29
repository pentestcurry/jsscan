package crawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"jsscan/internal/secrets"
)

// A key sitting in markup — a data-* attribute, a meta tag, a comment — is invisible to
// the inline-<script> pass, so the page body has to be scanned as text as well.
func TestPageMarkupIsScannedForSecrets(t *testing.T) {
	const planted = "aB3xK9mQ7pR2wT8zL4vN6sY1"
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, "User-agent: *\nAllow: /\n")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><head><meta name="build" content="%s"></head>`+
			`<body><div data-api-key="%s">x</div></body></html>`, planted, planted)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	host := srv.Listener.Addr().String()
	var mu sync.Mutex
	found := map[string]bool{}
	res, err := Crawl(context.Background(), []SeedHost{{Host: host, Scheme: "http"}}, Options{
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
	mu.Lock()
	defer mu.Unlock()
	if !found[planted] {
		t.Fatalf("key in markup not reported (counts=%v)", res.Counts)
	}
}

//go:build cgo

package crawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"
)

func TestCrawlAuditBeforeAfter(t *testing.T) {
	bundle, err := os.ReadFile("testdata/bundle.js")
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script src="/app.js"></script><a href="/api/v1/health">h</a></body></html>`)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write(bundle)
	})
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := Crawl(ctx, []SeedHost{{Host: u.Host, Scheme: "http"}}, Options{
		Mode: ModeMild, Transport: &http.Transport{}, MaxRequests: 60,
		MaxDuration: 20 * time.Second, RequestTimeout: 5 * time.Second, Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}

	var routes []string
	for _, r := range res.URLs {
		if r.Kind == "route" {
			routes = append(routes, r.URL)
		}
	}
	fmt.Println("=== ROUTES FOUND ===")
	for _, r := range routes {
		fmt.Println("  " + r)
	}
	fetched := len(res.URLs) - res.Counts["route"]
	fmt.Printf("=== fetched=%d routes=%d counts[urls]=%d counts[route]=%d\n",
		fetched, len(routes), res.Counts["urls"], res.Counts["route"])

	if res.Counts["urls"] != fetched {
		t.Errorf("count mismatch: Counts[urls]=%d vs actual fetched=%d", res.Counts["urls"], fetched)
	}
	for _, r := range routes {
		if routeContainsAny(r, "EXPR") {
			t.Errorf("EXPR placeholder leaked: %q", r)
		}
		if routeContainsAny(r, "evil.example.net", "commented-out", "block-comment") {
			t.Errorf("junk leaked: %q", r)
		}
	}
	// jsluice truncates a concat tail to its literal prefix, so the query-string
	// case legitimately yields "/api/v1/search?q=" rather than the full path.
	for _, want := range []string{
		"/api/v1/user/profile", "/api/v1/orders", "/api/v1/search?q=",
		"/api/v2/market/quote", "/api/v2/market/{}/ohlc",
		"/api/v3/orders", "/api/v4/portfolio", "/ws/stream/{}", "/graphql",
	} {
		if !routeListHas(routes, want) {
			t.Errorf("expected route missing: %s (got %v)", want, routes)
		}
	}
}

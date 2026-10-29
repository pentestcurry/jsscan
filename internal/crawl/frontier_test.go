package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestCrawlResumesFromSavedFrontier pins the resume contract: the URLs a
// stopped run had discovered but never fetched are handed back in
// Options.Frontier and fetched, even though the host seeds are refused by the
// skip list. Without the frontier a resume starts from the seeds, whose pages
// are skipped, so the pending work is silently lost.
func TestCrawlResumesFromSavedFrontier(t *testing.T) {
	var pendingHits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><title>home</title></html>`))
	})
	mux.HandleFunc("/pending", func(w http.ResponseWriter, r *http.Request) {
		pendingHits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><title>pending</title></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	host := srv.Listener.Addr().String()
	root := "http://" + host + "/"
	pending := "http://" + host + "/pending"

	res, err := Crawl(context.Background(), []SeedHost{{Host: host, Scheme: "http"}}, Options{
		Mode:         ModeMild,
		Concurrency:  2,
		PerHostDelay: time.Millisecond,
		Transport:    srv.Client().Transport,
		MaxRequests:  40,
		// The stopped run already fetched the root, so it is refused; the
		// pending URL was discovered but never fetched and must continue.
		SkipURLs: []string{root},
		Frontier: []FrontierItem{{URL: pending, Host: host, Scheme: "http", Source: "link", Depth: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := pendingHits.Load(); got != 1 {
		t.Fatalf("frontier URL fetched %d time(s), want exactly 1 (urls=%d)", got, len(res.URLs))
	}
	found := false
	for _, u := range res.URLs {
		if strings.HasSuffix(u.URL, "/pending") {
			found = true
		}
	}
	if !found {
		t.Fatalf("frontier URL was not recorded: %+v", res.URLs)
	}
}

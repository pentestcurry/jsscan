package crawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// History must not spend this run's request budget. Charging the skip list against the caps
// made every re-crawl weaker than the last until it fetched nothing at all while still
// reporting success — the scan looked complete and produced no new coverage.
func TestSkipListDoesNotConsumeRequestBudget(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><script src="/app.js"></script></body></html>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`fetch("/api/check-address-validity?addedBy=someone@example.com")`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	host := srv.Listener.Addr().String()

	// History worth far more than the whole budget, as a re-crawl of a crawled scan has.
	skip := make([]string, 0, 60)
	for i := 0; i < 60; i++ {
		skip = append(skip, fmt.Sprintf("http://%s/old/%d.js", host, i))
	}

	res, err := Crawl(context.Background(), []SeedHost{{Host: host, Scheme: "http"}}, Options{
		Mode:        ModeMild,
		Concurrency: 2,
		Transport:   srv.Client().Transport,
		SkipURLs:    skip,
		MaxRequests: 5,
		MaxDuration: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	fetched := ""
	for _, u := range res.URLs {
		if strings.Contains(u.URL, "/app.js") {
			fetched = u.URL
		}
	}
	if fetched == "" {
		t.Errorf("the seed's JS was never fetched, so history consumed the budget: counts=%v warnings=%v",
			res.Counts, res.Warnings)
	}
}

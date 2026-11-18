package crawl

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"jsscan/internal/secrets"
)

// stallToken returns a distinct, detector-valid github_token per page so the
// stall gate sees a *new* secret every time it appears.
func stallToken(n int) string {
	return "ghp_" + strings.Repeat("a1b2c3d4", 4) + fmt.Sprintf("%04d", n)
}

// stallServer serves an unbounded chain /p1 -> /p2 -> ... . secretPages marks
// the pages that carry a fresh secret (non-empty for the stall gate); every
// other page is empty. hits counts every HTTP request the crawl makes.
func stallServer(secretPages map[int]bool, rootSecret bool, hits *atomic.Int64) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var n int
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			body := `<html><a href="/p1">p1</a></html>`
			if rootSecret {
				body = `<html><!-- ` + stallToken(0) + ` --> <a href="/p1">p1</a></html>`
			}
			_, _ = w.Write([]byte(body))
			return
		}
		if _, err := fmt.Sscanf(r.URL.Path, "/p%d", &n); err != nil || n < 1 || n > 30 {
			// Config probes and other root-level guesses: 404, fetched but empty.
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		body := fmt.Sprintf(`<html><a href="/p%d">next</a></html>`, n+1)
		if secretPages[n] {
			body = fmt.Sprintf(`<html><!-- %s --> <a href="/p%d">next</a></html>`, stallToken(n), n+1)
		}
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) { hits.Add(1); http.NotFound(w, r) })
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) { hits.Add(1); http.NotFound(w, r) })
	return httptest.NewServer(mux)
}

func crawlStallOpts(srv *httptest.Server, stallPages int) Options {
	return Options{
		Mode:         ModeMax,
		Concurrency:  1,
		PerHostDelay: 1,
		Transport:    srv.Client().Transport,
		StallPages:   stallPages,
		MaxRequests:  200,
		MaxDuration:  0, // the run's own default applies
		// The stall gate counts what these callbacks emit; the runner always
		// sets them, so the test does too.
		OnSecrets: func(string, []secrets.Secret) {},
		OnRoutes:  func(string, []URLRecord) {},
		OnParams:  func(string, []ParamRecord) {},
	}
}

func TestCrawlStallPagesStopsAfterConsecutiveEmpty(t *testing.T) {
	var hits atomic.Int64
	// Nothing anywhere produces a finding: the first three fetched jobs are
	// all empty, so the run stops after exactly three fetches no matter which
	// jobs the priority queue hands out first.
	srv := stallServer(nil, false, &hits)
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	_, err := Crawl(t.Context(), []SeedHost{{Host: host, Scheme: "http"}}, crawlStallOpts(srv, 3))
	if err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("expected exactly 3 fetches before the stall stop, got %d", got)
	}
}

func TestCrawlStallPagesCountsConsecutiveOnly(t *testing.T) {
	var hits atomic.Int64
	// Secret on the root and odd pages; even pages are empty. By the time the
	// crawl reaches /p5 it has already seen well over three empty pages in
	// total (robots, sitemap, p2, p4) — but never three *consecutive* ones —
	// so the run must keep going.
	secretPages := map[int]bool{1: true, 3: true, 5: true, 7: true, 9: true, 11: true, 13: true, 15: true}
	srv := stallServer(secretPages, true, &hits)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	res, err := Crawl(t.Context(), []SeedHost{{Host: host, Scheme: "http"}}, crawlStallOpts(srv, 3))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, u := range res.URLs {
		found[u.URL] = true
	}
	base := "http://" + host
	for _, n := range []int{5, 7, 9, 11, 13, 15} {
		if !found[fmt.Sprintf("%s/p%d", base, n)] {
			t.Fatalf("expected /p%d to be fetched (total empties already >3): %v", n, urlsOf(res))
		}
	}
}

func TestCrawlStallPagesZeroDisables(t *testing.T) {
	var hits atomic.Int64
	srv := stallServer(nil, false, &hits)
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	_, err := Crawl(t.Context(), []SeedHost{{Host: host, Scheme: "http"}}, crawlStallOpts(srv, 0))
	if err != nil {
		t.Fatal(err)
	}
	// No gate: the unbounded chain plus the probe set run until the request
	// cap — far past the three fetches a stall_pages=3 run makes.
	if hits.Load() <= 10 {
		t.Fatalf("expected the crawl to run well past the stall window, got %d fetches", hits.Load())
	}
}

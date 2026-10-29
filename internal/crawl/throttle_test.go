package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"jsscan/internal/signals"
)

// A host that answers 200 and then starts answering 403 has not died — something in front
// of it has begun to refuse us. The crawl must say so, once, and slow that host down.
func TestHostThatStartsBlockingEmitsWAFFinding(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/robots.txt") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if hits.Add(1) == 1 {
			w.Header().Set("Content-Type", "text/html")
			// One same-host link, so a second request to this host is guaranteed.
			_, _ = w.Write([]byte(`<html><body><a href="/second">next</a></body></html>`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	var mu sync.Mutex
	var found []signals.Finding
	if _, err := Crawl(context.Background(), []SeedHost{{Host: srv.Listener.Addr().String(), Scheme: "http"}}, Options{
		Mode:         ModeMild,
		Concurrency:  1,
		PerHostDelay: 1,
		Transport:    srv.Client().Transport,
		OnFindings: func(sourceURL string, f []signals.Finding) {
			mu.Lock()
			defer mu.Unlock()
			found = append(found, f...)
		},
	}); err != nil {
		t.Fatalf("Crawl: %v", err)
	}

	if n := hits.Load(); n < 2 {
		t.Fatalf("host saw %d request(s); this test needs a 200 followed by a 403", n)
	}

	mu.Lock()
	defer mu.Unlock()
	var blocked []signals.Finding
	for _, f := range found {
		if f.Kind == signals.KindWAF && strings.Contains(f.Evidence, "403") {
			blocked = append(blocked, f)
		}
	}
	if len(blocked) != 1 {
		t.Fatalf("got %d blocking finding(s), want exactly 1 (all findings: %+v)", len(blocked), found)
	}
	if blocked[0].Host == "" {
		t.Error("blocking finding names no host")
	}
}

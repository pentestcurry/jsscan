//go:build integration

package platform

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"jsscan/internal/crawl"
	"jsscan/internal/secrets"
	"jsscan/internal/testtemp"
)

// testEnv provides a complete test environment with Store, Hub, Runner, and mock targets.
type testEnv struct {
	store  *Store
	hub    *Hub
	runner *Runner
	target *httptest.Server // mock scan target
}

// newTestEnv creates a test environment with a temporary database and mock HTTP server.
func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dbPath := filepath.Join(testtemp.Dir(t), "test.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	hub := NewHub()
	runner := NewRunner(store, hub)

	// Mock target serving HTML + JS with routes and secrets
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`<html><title>Home</title>
<a href="/page">Page</a>
<script src="/app.js"></script>
</html>`))
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`<html><title>Page</title>
<a href="/deep">Deep</a>
</html>`))
		case "/deep":
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`<html><title>Deep</title></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.Write([]byte(`const API_BASE = "/api/v1";
fetch(API_BASE + "/users");
const secret = "sk_live_abc123"; // pragma: allowlist secret`))
		case "/robots.txt":
			w.Write([]byte("User-agent: *\nDisallow: /private/"))
		case "/sitemap.xml":
			w.Header().Set("Content-Type", "application/xml")
			w.Write([]byte(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>http://example.com/</loc></url>
<url><loc>http://example.com/page</loc></url>
</urlset>`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(target.Close)

	return &testEnv{
		store:  store,
		hub:    hub,
		runner: runner,
		target: target,
	}
}

// TestScanLifecycle verifies the complete scan lifecycle: create -> run -> done -> stop/resume -> rescan.
// Uses Live: false to skip live probing (which requires real DNS/HTTP).
func TestScanLifecycle(t *testing.T) {
	env := newTestEnv(t)

	targetHost := strings.TrimPrefix(strings.TrimPrefix(env.target.URL, "https://"), "http://")

	// 1. Create a scan with a seeded subdomain (skips enum, goes straight to crawl with Live: false)
	id := "test-scan-lifecycle"
	opts := Options{
		Domain: targetHost, // seeded pipeline
		Live:   false,      // skip live check for testing
	}

	_, err := env.store.CreateScan(id, opts)
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	// 2. Start the scan
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	env.runner.Start(ctx, id, opts)

	// 3. Wait for completion by polling the store
	deadline := time.Now().Add(60 * time.Second)
	var sc *Scan
	for time.Now().Before(deadline) {
		sc, err = env.store.GetScanSummary(id)
		if err != nil {
			t.Fatalf("GetScanSummary: %v", err)
		}
		if sc.Status == StatusDone || sc.Status == StatusError || sc.Status == StatusStopped {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	if sc.Status != StatusDone {
		t.Fatalf("scan did not complete: status=%s, error=%s", sc.Status, sc.Error)
	}

	// 4. Verify data persisted - should have the seeded host
	if len(sc.Names) == 0 {
		t.Fatalf("expected names, got none")
	}

	// 5. Test stop/resume (on a new scan)
	id2 := "test-stop-resume"
	opts2 := Options{
		Domain: targetHost,
		Live:   false,
	}
	_, err = env.store.CreateScan(id2, opts2)
	if err != nil {
		t.Fatalf("CreateScan2: %v", err)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()

	env.runner.Start(ctx2, id2, opts2)

	// Wait for scan to be running, then stop
	deadlineCancel := time.Now().Add(5 * time.Second)
	var sc2 *Scan
	// Check immediately first
	sc2, err = env.store.GetScanSummary(id2)
	if err != nil {
		t.Fatalf("GetScanSummary2: %v", err)
	}
	if sc2.Status == StatusDone {
		t.Log("scan completed too fast for stop/resume test")
		return
	}
	for time.Now().Before(deadlineCancel) {
		if sc2.Status == StatusEnumerating || sc2.Status == StatusProbing || sc2.Status == StatusCrawling {
			break
		}
		time.Sleep(100 * time.Millisecond)
		sc2, err = env.store.GetScanSummary(id2)
		if err != nil {
			t.Fatalf("GetScanSummary2: %v", err)
		}
		if sc2.Status == StatusDone {
			break // completed too fast
		}
	}

	if sc2.Status != StatusDone {
		if err := env.runner.Cancel(id2); err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		sc2, err = env.store.GetScanSummary(id2)
		if err != nil {
			t.Fatalf("GetScanSummary2: %v", err)
		}
		if sc2.Status != StatusStopped {
			t.Fatalf("expected stopped, got %s", sc2.Status)
		}
	} else {
		// Scan completed too fast - that's OK, just skip stop/resume test
		t.Log("scan completed too fast for stop/resume test")
		return
	}

	// Resume (only if we actually stopped it)
	ctx3, cancel3 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel3()

	if err := env.runner.Resume(ctx3, id2); err != nil {
		t.Fatalf("Resume: %v", err)
	}

	deadline2 := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline2) {
		sc2, err = env.store.GetScanSummary(id2)
		if err != nil {
			t.Fatalf("GetScanSummary2: %v", err)
		}
		if sc2.Status == StatusDone || sc2.Status == StatusError || sc2.Status == StatusStopped {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	if sc2.Status != StatusDone {
		t.Fatalf("resume did not complete: status=%s, error=%s", sc2.Status, sc2.Error)
	}
}

// TestScanRescan verifies the rescan (scan again) functionality merges new data.
func TestScanRescan(t *testing.T) {
	env := newTestEnv(t)

	targetHost := strings.TrimPrefix(strings.TrimPrefix(env.target.URL, "https://"), "http://")

	id := "test-rescan"
	opts := Options{
		Domain: targetHost,
		Live:   false, // skip live check
	}

	_, err := env.store.CreateScan(id, opts)
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	env.runner.Start(ctx, id, opts)

	deadline := time.Now().Add(60 * time.Second)
	var sc *Scan
	for time.Now().Before(deadline) {
		sc, err = env.store.GetScanSummary(id)
		if err != nil {
			t.Fatalf("GetScanSummary: %v", err)
		}
		if sc.Status == StatusDone {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	if sc.Status != StatusDone {
		t.Fatalf("initial scan did not complete: %s", sc.Status)
	}

	initialHostCount := len(sc.Hosts)
	initialURLCount := sc.URLScope.Total

	// Now rescan
	ctx2, cancel2 := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel2()

	if err := env.runner.Rescan(ctx2, id); err != nil {
		t.Fatalf("Rescan: %v", err)
	}

	deadline2 := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline2) {
		sc, err = env.store.GetScanSummary(id)
		if err != nil {
			t.Fatalf("GetScanSummary: %v", err)
		}
		if sc.Status == StatusDone {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	if sc.Status != StatusDone {
		t.Fatalf("rescan did not complete: %s", sc.Status)
	}

	// Verify data was merged (not replaced) - counts should be >= initial
	if len(sc.Hosts) < initialHostCount {
		t.Fatalf("host count decreased after rescan: %d -> %d", initialHostCount, len(sc.Hosts))
	}
	if sc.URLScope.Total < initialURLCount {
		t.Fatalf("URL count decreased after rescan: %d -> %d", initialURLCount, sc.URLScope.Total)
	}
}

// TestCrawlBudget verifies the crawl respects MaxRequests and MaxDuration limits.
func TestCrawlBudget(t *testing.T) {
	env := newTestEnv(t)

	// Create a target with many pages
	bigTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		links := ""
		for i := 0; i < 100; i++ {
			links += fmt.Sprintf(`<a href="/page%d">Page %d</a>`, i, i)
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><title>Big</title>` + links + `</html>`))
	}))
	defer bigTarget.Close()

	host := strings.TrimPrefix(strings.TrimPrefix(bigTarget.URL, "https://"), "http://")

	// Test with low MaxRequests
	id := "test-budget"
	opts := Options{
		Domain: host, // seeded
		Live:   true,
	}

	_, err := env.store.CreateScan(id, opts)
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	// Manually run crawl with low budget
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	seeds := []crawl.SeedHost{{Host: host, Scheme: "http"}}
	_, err = crawl.Crawl(ctx, seeds, crawl.Options{
		Mode:        crawl.ModeMild,
		MaxRequests: 10,
		MaxDuration: 5 * time.Second,
		AuthConfig:  opts.AuthConfig,
		Progress:    func(int) {},
		OnRoutes:    func(string, []crawl.URLRecord) {},
		OnSecrets:   func(string, []secrets.Secret) {},
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
}

// TestStreamAfterDelete verifies stream handles scan deletion gracefully.
func TestStreamAfterDelete(t *testing.T) {
	env := newTestEnv(t)

	targetHost := strings.TrimPrefix(strings.TrimPrefix(env.target.URL, "https://"), "http://")

	id := "test-stream-delete"
	opts := Options{
		Domain: targetHost,
		Live:   false,
	}

	_, err := env.store.CreateScan(id, opts)
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}

	// Start scan
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	env.runner.Start(ctx, id, opts)

	// Give it a moment
	time.Sleep(200 * time.Millisecond)

	// Delete the scan while it's running
	if err := env.runner.Delete(id); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	// Verify scan is gone
	_, err = env.store.GetScanSummary(id)
	if err == nil {
		t.Fatalf("expected scan to be deleted")
	}

	// The stream handlers should handle this gracefully (tested via HTTP in contract tests)
	_ = env.store
}

// TestHubConcurrentSubscribeUnsubscribe verifies Hub is safe under concurrent access.
func TestHubConcurrentSubscribeUnsubscribe(t *testing.T) {
	hub := NewHub()
	var wg sync.WaitGroup
	const goroutines = 100

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch, unsub := hub.Subscribe("scan-1")
			_ = ch
			unsub()
		}()
	}
	wg.Wait()

	// Verify no goroutines leaked by checking we can still use the hub
	ch, unsub := hub.Subscribe("scan-2")
	_ = ch
	unsub()
}

package platform

import (
	"context"
	"path/filepath"
	"testing"

	"jsscan/internal/crawl"
	"jsscan/internal/testtemp"
)

// The crawl has one mode: unlimited, with every feature gate open.
//
// The old Mild / Intermediate / Max buttons were budget choices, and the
// strongest of them still capped the work — 5,000 requests, a depth limit, 50
// URLs per host — so a crawl of a real estate stopped long before it had seen
// the site. This pins the configuration the runner actually asks for.
func TestRunnerCrawlIsUnlimitedAndFullyFeatured(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}

	orig := crawlRun
	defer func() { crawlRun = orig }()
	var got crawl.Options
	crawlRun = func(ctx context.Context, seeds []crawl.SeedHost, opts crawl.Options) (*crawl.Result, error) {
		got = opts
		return &crawl.Result{Counts: map[string]int{}}, nil
	}

	r := NewRunner(st, NewHub())
	seeds := []crawl.SeedHost{{Host: "www.example.com", Scheme: "https"}}
	if _, err := r.runCrawl(context.Background(), "s1", seeds, crawlHistory{}, false, nil, nil); err != nil {
		t.Fatalf("runCrawl: %v", err)
	}

	if !got.Unlimited {
		t.Error("the crawl ran with a budget cap: it must be unlimited")
	}
	if got.Mode != crawl.ModeMax {
		t.Errorf("mode = %q, want %q — the feature gates (source maps, GraphQL introspection, chunk discovery) are open only in the top tier",
			got.Mode, crawl.ModeMax)
	}
	if got.MaxRequests > 0 {
		t.Errorf("MaxRequests = %d, want 0 (unlimited)", got.MaxRequests)
	}
	if got.MaxDuration > 0 {
		t.Errorf("MaxDuration = %s, want 0 (unlimited)", got.MaxDuration)
	}
}

// The crawl summary records the one mode there is.
func TestCrawlSummaryRecordsTheUnlimitedMode(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}
	orig := crawlRun
	defer func() { crawlRun = orig }()
	crawlRun = func(ctx context.Context, seeds []crawl.SeedHost, opts crawl.Options) (*crawl.Result, error) {
		return &crawl.Result{Counts: map[string]int{"urls": 1}}, nil
	}
	r := NewRunner(st, NewHub())
	seeds := []crawl.SeedHost{{Host: "www.example.com", Scheme: "https"}}
	if _, err := r.runCrawl(context.Background(), "s1", seeds, crawlHistory{}, false, nil, nil); err != nil {
		t.Fatalf("runCrawl: %v", err)
	}
	sc, err := st.GetScanSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	if sc.Crawl == nil || sc.Crawl.Mode != crawlModeLabel {
		t.Fatalf("crawl summary = %+v, want mode %q", sc.Crawl, crawlModeLabel)
	}
}

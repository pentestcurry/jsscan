package platform

import (
	"context"
	"testing"

	"jsscan/internal/crawl"
	"jsscan/internal/testtemp"
)

// TestRunCrawlSavesFrontierOnStop pins the runner half of the resume contract:
// a cancelled crawl stores the pending queue it captured, and a run that
// finishes clears it so stale work is not replayed.
func TestRunCrawlSavesFrontierOnStop(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}

	orig := crawlRun
	defer func() { crawlRun = orig }()

	seeds := []crawl.SeedHost{{Host: "example.com", Scheme: "https"}}

	// The real crawl returns its partial result even after cancellation; the
	// pending queue travels on Result.Frontier.
	crawlRun = func(ctx context.Context, gotSeeds []crawl.SeedHost, opts crawl.Options) (*crawl.Result, error) {
		return &crawl.Result{
			Counts:   map[string]int{},
			Frontier: []crawl.FrontierItem{{URL: "https://example.com/pending", Host: "example.com", Scheme: "https", Source: "link", Depth: 1}},
		}, nil
	}
	stopped, err := func() (bool, error) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r := NewRunner(st, nil)
		return r.runCrawl(ctx, "s1", seeds, crawlHistory{}, false, nil, nil)
	}()
	if err != nil {
		t.Fatalf("runCrawl: %v", err)
	}
	if !stopped {
		t.Fatal("a cancelled run must report stopped")
	}
	got, err := st.GetCrawlFrontier("s1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].URL != "https://example.com/pending" {
		t.Fatalf("frontier not saved on stop: %+v", got)
	}

	// A run that finishes clears the saved frontier.
	crawlRun = func(ctx context.Context, gotSeeds []crawl.SeedHost, opts crawl.Options) (*crawl.Result, error) {
		return &crawl.Result{Counts: map[string]int{}}, nil
	}
	r := NewRunner(st, nil)
	if _, err := r.runCrawl(context.Background(), "s1", seeds, crawlHistory{}, false, nil, nil); err != nil {
		t.Fatalf("runCrawl (finish): %v", err)
	}
	got, err = st.GetCrawlFrontier("s1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("a finished run must clear the frontier: %+v", got)
	}
}

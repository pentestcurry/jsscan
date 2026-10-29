package platform

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"jsscan/internal/crawl"
	"jsscan/internal/testtemp"
)

// TestProgressPersistenceThrottlesNonTerminalFrames pins the coalescing that
// keeps a crawl's progress writes off the store's single connection.
//
// Every emit() used to be an UPDATE, and a crawl emits once per few scripts;
// the writer held the connection and the dashboard's reads queued behind it
// ("everything is slow while a crawl runs"). A non-terminal frame is written at
// most once per progressPersistInterval, a terminal frame always writes.
func TestProgressPersistenceThrottlesNonTerminalFrames(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	r := NewRunner(st, nil)
	t0 := time.Now()

	if !r.shouldPersistProgress("s1", Event{Stage: "crawling", Pct: 10}, t0) {
		t.Fatal("the first frame must persist")
	}
	if r.shouldPersistProgress("s1", Event{Stage: "crawling", Pct: 20}, t0.Add(100*time.Millisecond)) {
		t.Fatal("a frame inside the window must be coalesced")
	}
	if !r.shouldPersistProgress("s1", Event{Stage: "crawling", Pct: 30}, t0.Add(2*time.Second)) {
		t.Fatal("a frame after the window must persist")
	}
	// A terminal frame always writes and clears the window, so the next scan
	// (or a resume of this one) starts fresh.
	if !r.shouldPersistProgress("s1", Event{Stage: "done", Pct: 100, Done: true}, t0.Add(2100*time.Millisecond)) {
		t.Fatal("a terminal frame must persist")
	}
	if !r.shouldPersistProgress("s1", Event{Stage: "crawling", Pct: 5}, t0.Add(2200*time.Millisecond)) {
		t.Fatal("the first frame after a terminal one must persist")
	}
}

// TestPublishThrottlesProgressWrites is the integration half: a second emit in
// the same window must not overwrite the stored snapshot, and the terminal
// frame must land.
func TestPublishThrottlesProgressWrites(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	r := NewRunner(st, nil)
	r.publish("s1", Event{Stage: "crawling", Pct: 10, Message: "first"})
	r.publish("s1", Event{Stage: "crawling", Pct: 20, Message: "second"})

	sc, err := st.GetScanShell("s1")
	if err != nil {
		t.Fatal(err)
	}
	if sc.Progress == nil || sc.Progress.Message != "first" {
		t.Fatalf("second frame in the same window was persisted: %+v", sc.Progress)
	}
	r.publish("s1", Event{Stage: "done", Pct: 100, Message: "finished", Done: true})
	sc, err = st.GetScanShell("s1")
	if err != nil {
		t.Fatal(err)
	}
	if sc.Progress == nil || !sc.Progress.Done {
		t.Fatalf("terminal frame was not persisted: %+v", sc.Progress)
	}
}

// TestScanProgressReadsSnapshot pins the stream-connect read: progress and
// status come back from the two columns the event handler actually uses, and
// an unknown id is an error rather than a silently empty snapshot.
func TestScanProgressReadsSnapshot(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetProgress("s1", Event{Stage: "crawling", Pct: 42, Message: "halfway"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetStatus("s1", StatusError, "boom"); err != nil {
		t.Fatal(err)
	}
	ev, status, errMsg, err := st.ScanProgress("s1")
	if err != nil {
		t.Fatal(err)
	}
	if ev == nil || ev.Pct != 42 || ev.Message != "halfway" {
		t.Fatalf("progress = %+v", ev)
	}
	if status != StatusError || errMsg != "boom" {
		t.Fatalf("status = %q, error = %q", status, errMsg)
	}
	if _, _, _, err := st.ScanProgress("missing"); err == nil {
		t.Fatal("unknown id must be an error")
	}
}

// TestProgressTimestampIsRecorded pins the liveness signal the dashboard uses
// to tell a busy scan from a wedged one: every persisted progress frame carries
// the time it was written, in the list row and in the scan shell.
func TestProgressTimestampIsRecorded(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetProgress("s1", Event{Stage: "crawling", Pct: 5, Message: "working"}); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListScans()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ProgressAt == "" {
		t.Fatalf("list row lost progress_at: %+v", list)
	}
	shell, err := st.GetScanShell("s1")
	if err != nil {
		t.Fatal(err)
	}
	if shell.ProgressAt == "" {
		t.Fatal("scan shell lost progress_at")
	}
}

// TestCrawlFrontierRoundTrip pins the frontier a stopped crawl leaves for
// Resume: the pending URLs survive a store round-trip, and a finished run
// clears them so stale work is not replayed.
func TestCrawlFrontierRoundTrip(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	items := []crawl.FrontierItem{
		{URL: "https://example.com/a", Host: "example.com", Scheme: "https", Source: "link", Depth: 1, Priority: 4},
		{URL: "https://example.com/b", Host: "example.com", Scheme: "https", Source: "script", Depth: 2},
	}
	if err := st.SetCrawlFrontier("s1", items); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCrawlFrontier("s1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].URL != items[0].URL || got[1].Priority != 0 {
		t.Fatalf("frontier round-trip: %+v", got)
	}
	if err := st.SetCrawlFrontier("s1", nil); err != nil {
		t.Fatal(err)
	}
	got, err = st.GetCrawlFrontier("s1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("cleared frontier returned %d item(s)", len(got))
	}
}

// TestMigrateCreatesURLLowerKindIndex pins the expression index the URL
// aggregates and URI-page kind filters need. lower(kind) cannot be served by
// (scan_id, host, url), so without this index the scan-open summary and the
// route-endpoint count scan every URL row of the scan.
func TestMigrateCreatesURLLowerKindIndex(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var got string
	if err := st.db.QueryRow(
		`SELECT name FROM sqlite_master WHERE type='index' AND name=?`,
		"idx_scan_urls_scan_lowerkind_url",
	).Scan(&got); err != nil {
		t.Fatalf("index missing after migrate: %v", err)
	}

	rows, err := st.db.Query(`EXPLAIN QUERY PLAN
SELECT COUNT(DISTINCT url) FROM scan_urls
WHERE scan_id=? AND lower(kind)='route'`, "s1")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail)
		plan.WriteString("\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "idx_scan_urls_scan_lowerkind_url") {
		t.Fatalf("route-endpoint count does not use the covering index:\n%s", plan.String())
	}
}

// TestListScansByDomainFilters pins the compare-picker read: one domain's runs
// only, with the same counts the full list reports.
func TestListScansByDomainFilters(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	for i, d := range []string{"a.example", "b.example", "a.example"} {
		id := fmt.Sprintf("s%d", i)
		if _, err := st.CreateScan(id, Options{Domain: d}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveEnum(id, EnumSummary{Counts: map[string]int{"unique": 1}}, []NameRow{{Name: "www." + d, Sources: []string{"ct"}}}); err != nil {
			t.Fatal(err)
		}
	}

	all, err := st.ListScans()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("all scans = %d, want 3", len(all))
	}

	a, err := st.ListScansByDomain("a.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 2 {
		t.Fatalf("a.example scans = %d, want 2", len(a))
	}
	for _, it := range a {
		if it.Domain != "a.example" {
			t.Fatalf("domain filter leaked %q", it.Domain)
		}
		if it.NameCount != 1 {
			t.Fatalf("domain-filtered row lost its name count: %+v", it)
		}
	}

	none, err := st.ListScansByDomain("missing.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(none) != 0 {
		t.Fatalf("unknown domain returned %d rows", len(none))
	}
}

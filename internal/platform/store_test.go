package platform

import (
	"strings"
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

func TestStoreRoundTrip(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	opts := Options{Domain: "example.com", Sources: []string{"ct"}, Live: true}
	sc, err := st.CreateScan("scan1", opts)
	if err != nil {
		t.Fatal(err)
	}
	if sc.Status != StatusQueued {
		t.Fatalf("status=%s", sc.Status)
	}

	_ = st.SetStatus("scan1", StatusEnumerating, "")
	if err := st.SaveEnum("scan1", EnumSummary{
		Counts: map[string]int{"unique": 1},
	}, []NameRow{{Name: "www.example.com", Sources: []string{"ct"}}}); err != nil {
		t.Fatal(err)
	}
	tv := true
	if err := st.SaveLive("scan1", LiveSummary{Counts: map[string]int{"alive": 1, "dangling": 1}}, []HostRow{{
		Host:               "www.example.com",
		Status:             "alive",
		Code:               200,
		TLSValid:           &tv,
		ElapsedMS:          12,
		CNAME:              "d123.cloudfront.net",
		DNSRecords:         map[string][]string{"CNAME": {"d123.cloudfront.net"}},
		OpenPorts:          []int{8443},
		TechHints:          []string{"nginx"},
		TakeoverProvider:   "AWS CloudFront",
		TakeoverVulnerable: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCrawl("scan1", CrawlSummary{Mode: "mild", Counts: map[string]int{"urls": 1, "page": 1}}, []URLRow{{
		Host: "www.example.com", URL: "https://www.example.com/", StatusCode: 200, Kind: "page", Source: "seed", Title: "Home",
	}}); err != nil {
		t.Fatal(err)
	}
	_ = st.SetStatus("scan1", StatusDone, "")

	got, err := st.GetScan("scan1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusDone || len(got.Names) != 1 || len(got.Hosts) != 1 {
		t.Fatalf("got %+v", got)
	}
	if got.Hosts[0].TLSValid == nil || !*got.Hosts[0].TLSValid {
		t.Fatal("tls_valid lost")
	}
	// Every live-stage field the stage boundary used to drop must survive the store.
	if got.Hosts[0].CNAME != "d123.cloudfront.net" {
		t.Errorf("cname lost: %q", got.Hosts[0].CNAME)
	}
	if got.Hosts[0].DNSRecords["CNAME"] == nil {
		t.Errorf("dns_records lost: %v", got.Hosts[0].DNSRecords)
	}
	if len(got.Hosts[0].OpenPorts) != 1 || got.Hosts[0].OpenPorts[0] != 8443 {
		t.Errorf("open_ports lost: %v", got.Hosts[0].OpenPorts)
	}
	if len(got.Hosts[0].TechHints) != 1 || got.Hosts[0].TechHints[0] != "nginx" {
		t.Errorf("tech_hints lost: %v", got.Hosts[0].TechHints)
	}
	if got.Hosts[0].TakeoverProvider != "AWS CloudFront" {
		t.Errorf("takeover_provider lost: %q", got.Hosts[0].TakeoverProvider)
	}
	if !got.Hosts[0].TakeoverVulnerable {
		t.Errorf("takeover_vulnerable lost")
	}
	if got.Crawl == nil || got.Crawl.Mode != "mild" || len(got.URLs) != 1 {
		t.Fatalf("crawl=%+v urls=%+v", got.Crawl, got.URLs)
	}

	if err := st.MergeCrawl("scan1", "mild", []URLRow{{
		Host: "www.example.com", URL: "https://www.example.com/app.js", StatusCode: 200, Kind: "js", Source: "script",
	}}); err != nil {
		t.Fatal(err)
	}
	got2, err := st.GetScan("scan1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got2.URLs) != 2 {
		t.Fatalf("merge urls=%d", len(got2.URLs))
	}
	_ = st.SetStoppedStage("scan1", StageCrawling)
	_ = st.SetStatus("scan1", StatusStopped, "stopped — partial crawl kept")
	got3, err := st.GetScan("scan1")
	if err != nil {
		t.Fatal(err)
	}
	if got3.Status != StatusStopped || got3.StoppedStage != StageCrawling {
		t.Fatalf("stopped state=%+v stage=%q", got3.Status, got3.StoppedStage)
	}

	list, err := st.ListScans()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].AliveCount != 1 || list[0].NameCount != 1 {
		t.Fatalf("list=%+v", list)
	}
}

func TestHubSubscribe(t *testing.T) {
	h := NewHub()
	ch, unsub := h.Subscribe("s1")
	defer unsub()
	h.Publish("s1", Event{Stage: "enumerating", Pct: 10, Message: "hi"})
	select {
	case ev := <-ch:
		if ev.Message != "hi" {
			t.Fatalf("%+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestOpenStoreNoFatalOnJournalMode(t *testing.T) {
	// applyPragmas must never return a fatal error even if journal_mode
	// fails (e.g. on WSL /mnt/d/ DrvFS mounts).
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Exercise the DrvFS branch directly with a /mnt/ path.
	drvfs := &Store{db: st.db, path: "/mnt/d/fake_path_scans.db"}
	if err := drvfs.applyPragmas(); err != nil {
		t.Fatalf("applyPragmas on /mnt/ path returned fatal error: %v", err)
	}
}

// TestMigrateCreatesScopePredicateIndexes pins the fix for the 2026-10-19 history-page
// starvation: the URL scope predicates compare lower(host) on both sides, which SQLite
// cannot index without expression indexes, so every URL row re-scanned the scan's whole
// host table (summarizeURLs: 12s+ on a 45k-URL scan; the scheduler used to run it for
// every terminal scan each minute and held the single DB connection hostage).
func TestMigrateCreatesScopePredicateIndexes(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	for _, name := range []string{
		"idx_scan_hosts_scan_lowerhost",
		"idx_scan_exclusions_scan_lowerhost",
	} {
		var got string
		if err := st.db.QueryRow(
			`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, name,
		).Scan(&got); err != nil {
			t.Fatalf("index %s missing after migrate: %v", name, err)
		}
	}

	// Pin the plan shape too: dropping the indexes or rewriting the predicates back
	// to an unseekable form would silently reintroduce the scan-per-row pathology.
	rows, err := st.db.Query(`EXPLAIN QUERY PLAN
SELECT 1 FROM scan_hosts h
WHERE h.scan_id=? AND lower(h.host)=lower('x') AND h.status='alive'
  AND NOT EXISTS (SELECT 1 FROM scan_exclusions e
                  WHERE e.scan_id=h.scan_id AND lower(e.host)=lower(h.host))`, "s1")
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
	for _, want := range []string{
		"idx_scan_hosts_scan_lowerhost",
		"idx_scan_exclusions_scan_lowerhost",
	} {
		if !strings.Contains(plan.String(), want) {
			t.Fatalf("scope predicate plan does not use %s:\n%s", want, plan.String())
		}
	}
}

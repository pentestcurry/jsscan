package platform

import (
	"path/filepath"
	"testing"

	"jsscan/internal/testtemp"
)

// A host excluded on the Hosts tab must take its URLs out of scope on the URI crawl
// listing — the behaviour the dashboard summarises as "hidden by scope".
func TestURLScopeHonoursHostExclusions(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s1", Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveLive("s1", LiveSummary{Counts: map[string]int{"alive": 2}}, []HostRow{
		{Host: "keep.example.com", Status: "alive", Code: 200},
		{Host: "drop.example.com", Status: "alive", Code: 200},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCrawl("s1", CrawlSummary{Mode: "mild", Counts: map[string]int{"urls": 2}}, []URLRow{
		{Host: "keep.example.com", URL: "https://keep.example.com/app.js", StatusCode: 200, Kind: "js", Source: "script"},
		{Host: "drop.example.com", URL: "https://drop.example.com/app.js", StatusCode: 200, Kind: "js", Source: "script"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetExclusions("s1", []string{"drop.example.com"}); err != nil {
		t.Fatal(err)
	}

	inScope, err := st.GetURLPageByID("s1", 0, 50, "in_scope", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(inScope.Items) != 1 {
		t.Errorf("in_scope returned %d url(s), want 1", len(inScope.Items))
	}
	for _, u := range inScope.Items {
		if u.Host == "drop.example.com" {
			t.Errorf("excluded host's URL still in scope: %s", u.URL)
		}
	}

	outOfScope, err := st.GetURLPageByID("s1", 0, 50, "out_of_scope", "", "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range outOfScope.Items {
		if u.Host == "drop.example.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("excluded host's URL missing from out_of_scope")
	}
}

// auto_crawl has to survive the store because the runner reads it back from the scan
// record rather than from the request that created it.
func TestOptionsAutoCrawlRoundTrip(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	off := false
	if _, err := st.CreateScan("s2", Options{Domain: "app.example.com", Live: true, AutoCrawl: &off}); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetScan("s2")
	if err != nil {
		t.Fatal(err)
	}
	if got.Options.AutoCrawl == nil {
		t.Fatal("auto_crawl lost in store round-trip")
	}
	if *got.Options.AutoCrawl {
		t.Errorf("auto_crawl = true, want false")
	}

	on := true
	if _, err := st.CreateScan("s3", Options{Domain: "example.com", AutoCrawl: &on}); err != nil {
		t.Fatal(err)
	}
	got3, err := st.GetScan("s3")
	if err != nil {
		t.Fatal(err)
	}
	if got3.Options.AutoCrawl == nil || !*got3.Options.AutoCrawl {
		t.Errorf("auto_crawl true not preserved: %+v", got3.Options.AutoCrawl)
	}
}

// The dashboard offers page sizes up to 1000, so the store must not clamp them back down
// to something smaller without the UI knowing.
func TestURLPageAllowsLargePageSize(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s4", Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveLive("s4", LiveSummary{Counts: map[string]int{"alive": 1}}, []HostRow{
		{Host: "a.example.com", Status: "alive", Code: 200},
	}); err != nil {
		t.Fatal(err)
	}

	urls := make([]URLRow, 0, 500)
	for i := 0; i < 500; i++ {
		// Distinct paths without pulling in a number formatter.
		name := string([]byte{byte('a' + i/676%26), byte('a' + i/26%26), byte('a' + i%26)})
		urls = append(urls, URLRow{
			Host: "a.example.com", URL: "https://a.example.com/" + name,
			StatusCode: 200, Kind: "page", Source: "seed",
		})
	}
	if err := st.SaveCrawl("s4", CrawlSummary{Mode: "mild", Counts: map[string]int{"urls": 500}}, urls); err != nil {
		t.Fatal(err)
	}

	page, err := st.GetURLPageByID("s4", 0, 500, "in_scope", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 500 {
		t.Errorf("page returned %d rows, want 500 — the limit must not be clamped below the UI maximum", len(page.Items))
	}
}

// Paging in host units: limit counts subdomains and every URL of the selected hosts comes
// back with them, so a "2 per page" control shows two subdomains, not two URLs.
func TestURLPageByHostPagesSubdomains(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s5", Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}
	hostNames := []string{"a.example.com", "b.example.com", "c.example.com"}
	live := make([]HostRow, 0, len(hostNames))
	for _, h := range hostNames {
		live = append(live, HostRow{Host: h, Status: "alive", Code: 200})
	}
	if err := st.SaveLive("s5", LiveSummary{Counts: map[string]int{"alive": len(hostNames)}}, live); err != nil {
		t.Fatal(err)
	}
	urls := make([]URLRow, 0, 9)
	for _, h := range hostNames {
		for _, p := range []string{"1", "2", "3"} {
			urls = append(urls, URLRow{Host: h, URL: "https://" + h + "/" + p + ".js", StatusCode: 200, Kind: "js", Source: "script"})
		}
	}
	if err := st.SaveCrawl("s5", CrawlSummary{Mode: "mild", Counts: map[string]int{"urls": len(urls)}}, urls); err != nil {
		t.Fatal(err)
	}

	first, err := st.GetURLPageByHostByID("s5", 0, 2, "in_scope", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if first.GroupBy != "host" {
		t.Errorf("group_by = %q, want host", first.GroupBy)
	}
	if first.Total != 3 {
		t.Errorf("total = %d, want 3 subdomains", first.Total)
	}
	if first.TotalURLs != 9 {
		t.Errorf("total_urls = %d, want 9", first.TotalURLs)
	}
	if len(first.Items) != 6 {
		t.Errorf("page returned %d rows, want 6 (2 subdomains x 3 URLs)", len(first.Items))
	}
	seen := map[string]bool{}
	for _, u := range first.Items {
		seen[u.Host] = true
	}
	if seen["c.example.com"] {
		t.Errorf("third host leaked into the first host page")
	}

	second, err := st.GetURLPageByHostByID("s5", 2, 2, "in_scope", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Items) != 3 {
		t.Errorf("second page returned %d rows, want 3", len(second.Items))
	}
	for _, u := range second.Items {
		if u.Host != "c.example.com" {
			t.Errorf("second page host = %s, want c.example.com", u.Host)
		}
	}
}

// Sorting is applied in SQL so it orders the whole result set, not just the visible page.
// Without a count sort the hosts come back in name order, and a sort mode that is no
// longer offered falls back to it rather than to something else.
func TestURLPageSortModes(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s6", Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveLive("s6", LiveSummary{Counts: map[string]int{"alive": 2}}, []HostRow{
		{Host: "a.example.com", Status: "alive", Code: 200},
		{Host: "b.example.com", Status: "alive", Code: 200},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCrawl("s6", CrawlSummary{Mode: "mild", Counts: map[string]int{"urls": 3}}, []URLRow{
		{Host: "a.example.com", URL: "https://a.example.com/a.js", StatusCode: 200, Kind: "js", Source: "script"},
		{Host: "a.example.com", URL: "https://a.example.com/z.js", StatusCode: 200, Kind: "js", Source: "script"},
		{Host: "b.example.com", URL: "https://b.example.com/m.js", StatusCode: 200, Kind: "js", Source: "script"},
	}); err != nil {
		t.Fatal(err)
	}

	page, err := st.GetURLPageByHostByID("s6", 0, 10, "in_scope", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) == 0 {
		t.Fatal("the listing returned no rows")
	}
	if page.Items[0].Host != "a.example.com" {
		t.Errorf("the first host = %s, want a.example.com", page.Items[0].Host)
	}

	// A sort mode that is no longer offered falls back to the name order.
	fallback, err := st.GetURLPageByHostByID("s6", 0, 10, "in_scope", "", "url_asc")
	if err != nil {
		t.Fatal(err)
	}
	if len(fallback.Items) == 0 || fallback.Items[0].Host != "a.example.com" {
		t.Errorf("an unknown sort mode changed the order: %v", fallback.Items)
	}
}

// Ranking subdomains by how many URLs they hold: b leads on count while a leads
// alphabetically, so this cannot pass by accident.
func TestURLPageSortByCount(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s7", Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveLive("s7", LiveSummary{Counts: map[string]int{"alive": 2}}, []HostRow{
		{Host: "a.example.com", Status: "alive", Code: 200},
		{Host: "b.example.com", Status: "alive", Code: 200},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCrawl("s7", CrawlSummary{Mode: "mild", Counts: map[string]int{"urls": 4}}, []URLRow{
		{Host: "a.example.com", URL: "https://a.example.com/1.js", StatusCode: 200, Kind: "js", Source: "script"},
		{Host: "b.example.com", URL: "https://b.example.com/1.js", StatusCode: 200, Kind: "js", Source: "script"},
		{Host: "b.example.com", URL: "https://b.example.com/2.js", StatusCode: 200, Kind: "js", Source: "script"},
		{Host: "b.example.com", URL: "https://b.example.com/3.js", StatusCode: 200, Kind: "js", Source: "script"},
	}); err != nil {
		t.Fatal(err)
	}

	most, err := st.GetURLPageByHostByID("s7", 0, 10, "in_scope", "", "count_desc")
	if err != nil {
		t.Fatal(err)
	}
	if len(most.Items) == 0 {
		t.Fatal("count_desc returned no rows")
	}
	if most.Items[0].Host != "b.example.com" {
		t.Errorf("count_desc first host = %s, want b.example.com (3 URLs vs 1)", most.Items[0].Host)
	}
	if len(most.Items) != 4 {
		t.Errorf("count_desc returned %d rows, want 4", len(most.Items))
	}
	// The whole block for the leading host has to come first, since the UI groups rows by
	// first appearance.
	for i := 0; i < 3 && i < len(most.Items); i++ {
		if most.Items[i].Host != "b.example.com" {
			t.Errorf("count_desc row %d host = %s, want the b.example.com block", i, most.Items[i].Host)
		}
	}

	fewest, err := st.GetURLPageByHostByID("s7", 0, 10, "in_scope", "", "count_asc")
	if err != nil {
		t.Fatal(err)
	}
	if len(fewest.Items) == 0 {
		t.Fatal("count_asc returned no rows")
	}
	if fewest.Items[0].Host != "a.example.com" {
		t.Errorf("count_asc first host = %s, want a.example.com", fewest.Items[0].Host)
	}
}

// TestURLPageFiltersBySourceAndVerifiedState covers the filters the dashboard's URI chips
// send: the two crawl-generated sources (config-probe / ws-discovery) and the route
// verification state. Each must narrow in SQL, so the page total counts every match rather
// than the rows of whichever page happened to be loaded.
func TestURLPageFiltersBySourceAndVerifiedState(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s6", Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveLive("s6", LiveSummary{Counts: map[string]int{"alive": 1}},
		[]HostRow{{Host: "app.example.com", Status: "alive", Code: 200}}); err != nil {
		t.Fatal(err)
	}
	urls := []URLRow{
		{Host: "app.example.com", URL: "https://app.example.com/.env", Kind: "page", Source: "config-probe", StatusCode: 200},
		{Host: "app.example.com", URL: "https://app.example.com/.git/config", Kind: "page", Source: "config-probe", StatusCode: 403},
		{Host: "app.example.com", URL: "https://app.example.com/realtime", Kind: "other", Source: "ws-discovery", StatusCode: 101},
		{Host: "app.example.com", URL: "https://app.example.com/api/orders", Kind: "route", Source: "script", Method: "POST", StatusCode: 200},
		{Host: "app.example.com", URL: "https://app.example.com/api/ghost", Kind: "route", Source: "script", Unverified: true},
		{Host: "app.example.com", URL: "https://app.example.com/app.js", Kind: "js", Source: "script", StatusCode: 200},
	}
	if err := st.SaveCrawl("s6", CrawlSummary{Mode: "mild", Counts: map[string]int{"urls": len(urls)}}, urls); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		filter string
		want   int
	}{
		{"config-probe", 2},
		{"ws-discovery", 1},
		{"verified", 1},
		{"unverified", 1},
		{"route", 2},
	} {
		page, err := st.GetURLPageByID("s6", 0, 100, tc.filter, "", "")
		if err != nil {
			t.Fatalf("filter %s: %v", tc.filter, err)
		}
		if page.Total != tc.want {
			t.Errorf("filter %s: total = %d, want %d", tc.filter, page.Total, tc.want)
		}
		if len(page.Items) != tc.want {
			t.Errorf("filter %s: items = %d, want %d", tc.filter, len(page.Items), tc.want)
		}
	}

	// A source filter is not a kind filter: the ws-discovery row is kind "other" and the
	// config-probe rows are kind "page", so matching on kind alone would return nothing.
	page, err := st.GetURLPageByID("s6", 0, 100, "config-probe", "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range page.Items {
		if row.Source != "config-probe" {
			t.Errorf("config-probe filter returned a %q row", row.Source)
		}
	}
}

package platform

import (
	"context"
	"path/filepath"
	"testing"

	"jsscan/internal/testtemp"
)

// The source column held two vocabularies: how a URL was discovered, and the
// file a route candidate was read out of. The split puts each in its own
// column, so a reader can filter on either.
func TestSourceSplitsIntoTwoVocabularies(t *testing.T) {
	cases := []struct {
		source string
		from   string
		in     string
	}{
		{"seed", "seed", ""},
		{"script", "script", ""},
		{"link", "link", ""},
		{"sitemap", "sitemap", ""},
		{"robots", "robots", ""},
		{"config-probe", "config-probe", ""},
		{"ws-discovery", "ws-discovery", ""},
		{"external-script", "external-script", ""},
		// A route candidate's source is the file it was read out of.
		{"https://cdn.example.com/app.js", "route-candidate", "https://cdn.example.com/app.js"},
		{"http://example.com/bundle.js", "route-candidate", "http://example.com/bundle.js"},
		// A relative-looking value is not a file.
		{"/app.js", "/app.js", ""},
		{"", "", ""},
	}
	for _, tc := range cases {
		from, in := splitSource(tc.source)
		if from != tc.from || in != tc.in {
			t.Errorf("splitSource(%q) = (%q, %q), want (%q, %q)", tc.source, from, in, tc.from, tc.in)
		}
	}
}

// A row that already carries the two columns keeps them: the crawl knows the
// difference, and the shape of the source is only the fallback.
func TestSplitSourceOfPrefersTheExplicitColumns(t *testing.T) {
	u := URLRow{Source: "https://cdn.example.com/app.js", DiscoveredFrom: "route-candidate", FoundIn: "https://cdn.example.com/app.js"}
	from, in := splitSourceOf(u)
	if from != "route-candidate" || in != "https://cdn.example.com/app.js" {
		t.Errorf("splitSourceOf = (%q, %q), want the row's own columns", from, in)
	}
}

// A route is counted as an endpoint, not as a row. A route row's url column
// holds the path, and the same path seen in three bundles — or on three
// hosts — is one endpoint.
func TestRouteCountIsEndpointsNotRows(t *testing.T) {
	all := []URLRow{
		{Host: "a.example.com", URL: "/api/v1/orders", Kind: "route"},
		{Host: "a.example.com", URL: "/api/v1/orders", Kind: "route"},
		{Host: "a.example.com", URL: "/api/v1/orders", Kind: "route"},
		{Host: "a.example.com", URL: "/api/v1/users", Kind: "route"},
		{Host: "b.example.com", URL: "/api/v1/orders", Kind: "route"},
		{Host: "a.example.com", URL: "https://a.example.com/", Kind: "page"},
	}
	counts := countURLs(all)
	if counts["route"] != 2 {
		t.Errorf("route endpoints = %d, want 2 — the same path is one endpoint", counts["route"])
	}
	if counts["route_rows"] != 5 {
		t.Errorf("route rows = %d, want 5 — the rows are the evidence", counts["route_rows"])
	}
	if counts["urls"] != 1 {
		t.Errorf("urls = %d, want 1", counts["urls"])
	}
}

// The store writes the two columns, and the discovery-label filter reads the
// column that holds labels.
func TestStoreSplitsSourceOnWrite(t *testing.T) {
	dir := testtemp.Dir(t)
	path := filepath.Join(dir, "scan.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()

	id := "scan-split"
	if _, err := s.CreateScan(id, Options{Domain: "example.com"}); err != nil {
		t.Fatalf("create scan: %v", err)
	}
	rows := []URLRow{
		{Host: "example.com", URL: "https://example.com/app.js", Kind: "js", Source: "script"},
		{Host: "example.com", URL: "https://example.com/api/v1/orders", Kind: "route",
			Source: "https://example.com/app.js", DiscoveredFrom: "route-candidate", FoundIn: "https://example.com/app.js"},
		{Host: "example.com", URL: "https://example.com/.env", Kind: "other", Source: "config-probe"},
	}
	if err := s.SaveCrawl(id, CrawlSummary{Mode: "unlimited"}, rows); err != nil {
		t.Fatalf("save crawl: %v", err)
	}

	all, err := s.loadURLs(context.Background(), id)
	if err != nil {
		t.Fatalf("load urls: %v", err)
	}
	byURL := map[string]URLRow{}
	for _, u := range all {
		byURL[u.URL] = u
	}
	if got := byURL["https://example.com/app.js"]; got.DiscoveredFrom != "script" || got.FoundIn != "" {
		t.Errorf("the script row = (from %q, in %q), want (script, \"\")", got.DiscoveredFrom, got.FoundIn)
	}
	if got := byURL["https://example.com/api/v1/orders"]; got.FoundIn != "https://example.com/app.js" {
		t.Errorf("the route row's found_in = %q, want the file it was read out of", got.FoundIn)
	}

	// The discovery-label filter reads the label column.
	probed, err := s.GetURLsBySource(id, "config-probe")
	if err != nil {
		t.Fatalf("get by source: %v", err)
	}
	if len(probed) != 1 || probed[0].URL != "https://example.com/.env" {
		t.Errorf("config-probe rows = %+v, want the one probed URL", probed)
	}
}

// The scope summary counts the endpoints, and keeps the row count beside it.
func TestScopeSummaryCountsEndpointsNotRows(t *testing.T) {
	dir := testtemp.Dir(t)
	path := filepath.Join(dir, "scan.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()

	id := "scan-endpoints"
	if _, err := s.CreateScan(id, Options{Domain: "example.com"}); err != nil {
		t.Fatalf("create scan: %v", err)
	}
	// The scope predicate needs the hosts to be alive, or every URL row
	// reads as out of scope.
	hosts := []HostRow{
		{Host: "a.example.com", Status: "alive"},
		{Host: "b.example.com", Status: "alive"},
		{Host: "c.example.com", Status: "alive"},
	}
	if err := s.SaveLive(id, LiveSummary{}, hosts); err != nil {
		t.Fatalf("save live: %v", err)
	}
	rows := []URLRow{
		{Host: "a.example.com", URL: "/api/v1/orders", Kind: "route"},
		{Host: "a.example.com", URL: "/api/v1/users", Kind: "route"},
		{Host: "b.example.com", URL: "/api/v1/orders", Kind: "route"},
		{Host: "c.example.com", URL: "/api/v1/orders", Kind: "route"},
		{Host: "a.example.com", URL: "https://a.example.com/app.js", Kind: "js"},
	}
	if err := s.SaveCrawl(id, CrawlSummary{Mode: "unlimited"}, rows); err != nil {
		t.Fatalf("save crawl: %v", err)
	}
	sc, err := s.GetScan(id)
	if err != nil {
		t.Fatalf("get scan: %v", err)
	}
	stats, err := s.summarizeURLs(context.Background(), sc)
	if err != nil {
		t.Fatalf("summarize urls: %v", err)
	}
	if stats.RouteCandidates != 2 {
		t.Errorf("route candidates = %d, want 2 — the same path on three hosts is one endpoint", stats.RouteCandidates)
	}
	if stats.RouteCandidateRows != 4 {
		t.Errorf("route candidate rows = %d, want 4", stats.RouteCandidateRows)
	}
}

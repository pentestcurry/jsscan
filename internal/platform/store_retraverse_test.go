package platform

import (
	"testing"

	"jsscan/internal/testtemp"
)

// A re-crawl decides what to re-analyse from these hashes, so they have to survive save → load.
// The crawl records a hash for every body it fetches; if the store path drops it, the re-crawl
// still runs but loses the ability to tell a changed body from an unchanged one — it would
// re-analyse everything, forever.
func TestCrawlURLHashesRoundTrip(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCrawl("s1", CrawlSummary{Mode: "mild", Counts: map[string]int{"urls": 3}}, []URLRow{
		{Host: "a.example.com", URL: "https://a.example.com/app.js", StatusCode: 200, Kind: "js", Source: "script", BodyHash: "hash-app"},
		{Host: "a.example.com", URL: "https://a.example.com/", StatusCode: 200, Kind: "page", Source: "seed", BodyHash: "hash-root"},
		{Host: "a.example.com", URL: "https://a.example.com/no-hash.js", StatusCode: 200, Kind: "js", Source: "script"},
	}); err != nil {
		t.Fatal(err)
	}

	hashes, err := st.GetCrawlURLHashes("s1")
	if err != nil {
		t.Fatal(err)
	}
	if hashes["https://a.example.com/app.js"] != "hash-app" || hashes["https://a.example.com/"] != "hash-root" {
		t.Errorf("hashes did not round-trip: %v", hashes)
	}
	if _, ok := hashes["https://a.example.com/no-hash.js"]; ok {
		t.Error("a row recorded without a hash must be absent, so that URL is treated as new and analysed in full")
	}
	if len(hashes) != 2 {
		t.Errorf("len(hashes) = %d, want 2: %v", len(hashes), hashes)
	}
}

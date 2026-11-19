package platform

import "testing"

// Alive hosts outside the scanned domain must never become crawl seeds,
// whatever enumeration source produced them.
func TestSeedsExcludeOutOfZoneHosts(t *testing.T) {
	hosts := []HostRow{
		{Host: "api.example.com", Status: "alive"},
		{Host: "example.com", Status: "alive"},
		{Host: "api.other.com", Status: "alive"},
		{Host: "dead.example.com", Status: "dead"},
		{Host: "excluded.example.com", Status: "alive", OutOfScope: true},
	}
	seeds := inScopeAliveSeeds(hosts, "example.com")
	if len(seeds) != 2 {
		t.Fatalf("got %d seeds, want 2: %+v", len(seeds), seeds)
	}
	got := map[string]bool{seeds[0].Host: true, seeds[1].Host: true}
	if !got["api.example.com"] || !got["example.com"] {
		t.Fatalf("unexpected seeds: %+v", seeds)
	}
}

// The Rust queue keeps stall_pages=0 when the scan opted into unlimited;
// Go must tell the same story or the same stored options crawl differently.
func TestStallPagesDefault(t *testing.T) {
	if got := stallPagesOrDefault(0, true); got != 0 {
		t.Fatalf("unlimited + 0 = %d, want 0 (gate off)", got)
	}
	if got := stallPagesOrDefault(0, false); got != 10 {
		t.Fatalf("non-unlimited + 0 = %d, want 10", got)
	}
	if got := stallPagesOrDefault(25, true); got != 25 {
		t.Fatalf("explicit 25 under unlimited = %d, want 25", got)
	}
	if got := stallPagesOrDefault(25, false); got != 25 {
		t.Fatalf("explicit 25 = %d, want 25", got)
	}
}

// A JS-app host crawls ahead of its peers; a 401/403 host crawls last but is
// still seeded — restricted is a priority, not an exclusion.
func TestHostCrawlBoostPrioritizesAppHosts(t *testing.T) {
	if got := hostCrawlBoost("alive", []string{"nginx", "react"}); got != -10 {
		t.Fatalf("app host boost = %d, want -10", got)
	}
	if got := hostCrawlBoost("alive_restricted", nil); got != 15 {
		t.Fatalf("restricted boost = %d, want 15", got)
	}
	if got := hostCrawlBoost("alive_restricted", []string{"nextjs"}); got != 5 {
		t.Fatalf("restricted app host boost = %d, want 5", got)
	}
	if got := hostCrawlBoost("alive", []string{"nginx", "cloudflare"}); got != 0 {
		t.Fatalf("plain host boost = %d, want 0", got)
	}

	hosts := []HostRow{
		{Host: "auth.example.com", Status: "alive_restricted"},
		{Host: "app.example.com", Status: "alive", TechHints: []string{"react"}},
		{Host: "plain.example.com", Status: "alive"},
	}
	seeds := inScopeAliveSeeds(hosts, "example.com")
	boost := map[string]int{}
	for _, seed := range seeds {
		boost[seed.Host] = seed.Boost
	}
	if boost["app.example.com"] != -10 || boost["auth.example.com"] != 15 || boost["plain.example.com"] != 0 {
		t.Fatalf("seed boosts = %v", boost)
	}
}

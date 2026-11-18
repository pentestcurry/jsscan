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

func TestStallPagesDefault(t *testing.T) {
	if got := stallPagesOrDefault(0); got != 10 {
		t.Fatalf("stallPagesOrDefault(0) = %d, want 10", got)
	}
	if got := stallPagesOrDefault(25); got != 25 {
		t.Fatalf("stallPagesOrDefault(25) = %d, want 25", got)
	}
}

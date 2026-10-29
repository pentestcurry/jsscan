package crawl

import (
	"fmt"
	"testing"
)

// The replay cap takes the highest-priority routes, not the first ones verification
// reached. With 70 routes where only #61 is an /admin path, the arbitrary first-60
// slice would drop it; the priority sort must keep it.
func TestAuthDiffPrioritisesAdminRoutes(t *testing.T) {
	routes := make([]URLRecord, 0, 70)
	for i := 1; i <= 70; i++ {
		url := fmt.Sprintf("https://app.example.com/thing/%d", i)
		if i == 61 {
			url = "https://app.example.com/admin/users"
		}
		routes = append(routes, URLRecord{
			Host:       "app.example.com",
			URL:        url,
			StatusCode: 200,
			Method:     "GET",
		})
	}

	got, replayable := prioritiseAuthDiffTargets(routes, maxAuthDiffTargets)

	if len(got) != maxAuthDiffTargets {
		t.Fatalf("kept %d targets, want %d", len(got), maxAuthDiffTargets)
	}
	if replayable != 70 {
		t.Errorf("replayable = %d, want 70 — the coverage report must know what was left out", replayable)
	}
	found := false
	for _, r := range got {
		if r.URL == "https://app.example.com/admin/users" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("/admin/users was dropped by the replay cap")
	}
}

// An unlimited crawl replays every verified route: the point of the pass is
// the whole set, and a sample of sixty says nothing about the rest.
func TestAuthDiffUnlimitedReplaysEveryRoute(t *testing.T) {
	routes := make([]URLRecord, 0, 200)
	for i := 1; i <= 200; i++ {
		routes = append(routes, URLRecord{
			Host:       "app.example.com",
			URL:        fmt.Sprintf("https://app.example.com/thing/%d", i),
			StatusCode: 200,
			Method:     "GET",
		})
	}
	got, replayable := prioritiseAuthDiffTargets(routes, authDiffLimit(true))
	if len(got) != 200 {
		t.Fatalf("kept %d targets, want all 200 — an unlimited crawl has no replay cap", len(got))
	}
	if replayable != 200 {
		t.Errorf("replayable = %d, want 200", replayable)
	}
}

// Unverified, out-of-2xx and duplicate routes never become replay targets.
func TestAuthDiffTargetsFilterUnreplayable(t *testing.T) {
	routes := []URLRecord{
		{Host: "h", URL: "https://h/unverified", StatusCode: 200, Unverified: true},
		{Host: "h", URL: "https://h/missing", StatusCode: 404},
		{Host: "h", URL: "https://h/dup", StatusCode: 200},
		{Host: "h", URL: "https://h/dup", StatusCode: 200},
		{Host: "h", URL: "", StatusCode: 200},
		{Host: "h", URL: "https://h/ok", StatusCode: 200},
	}
	got, replayable := prioritiseAuthDiffTargets(routes, maxAuthDiffTargets)
	if len(got) != 2 {
		t.Fatalf("kept %d targets, want 2 (%+v)", len(got), got)
	}
	if replayable != 2 {
		t.Errorf("replayable = %d, want 2", replayable)
	}
}

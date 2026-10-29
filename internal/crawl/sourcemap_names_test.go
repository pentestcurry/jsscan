package crawl

import (
	"strings"
	"testing"
)

// TestReachableSourceURLFromWebpack pins the reachability rule: a bundler
// scheme names a project-relative path, so it is attempted at the map's host
// rather than skipped outright.
func TestReachableSourceURLFromWebpack(t *testing.T) {
	got := reachableSourceURL("https://app.example.com/static/js/app.js.map", "webpack://app/./src/api/client.ts")
	want := "https://app.example.com/src/api/client.ts"
	if got != want {
		t.Errorf("reachableSourceURL(webpack) = %q, want %q", got, want)
	}
	if got := reachableSourceURL("https://app.example.com/a.map", "webpack://app"); got != "" {
		t.Errorf("a namespace-only webpack source produced %q, want no fetch", got)
	}
	// A relative source keeps the attribution path.
	rel := reachableSourceURL("https://app.example.com/static/js/app.js.map", "../src/api.ts")
	if rel != "https://app.example.com/static/src/api.ts" {
		t.Errorf("reachableSourceURL(relative) = %q", rel)
	}
}

func TestCapSourceNames(t *testing.T) {
	in := []string{"apiKey", "", "apiKey", strings.Repeat("x", 300), "clientSecret"}
	got := capSourceNames(in)
	want := []string{"apiKey", "clientSecret"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("capSourceNames = %v, want %v", got, want)
	}
	big := make([]string, 0, maxSourceNames+1)
	for i := 0; i <= maxSourceNames; i++ {
		big = append(big, "n"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+strings.Repeat("0", i/26))
	}
	if len(capSourceNames(big)) > maxSourceNames {
		t.Errorf("capSourceNames exceeded %d", maxSourceNames)
	}
}

func TestParseSourceMapNames(t *testing.T) {
	payload, err := parseSourceMap([]byte(`{"version":3,"sources":["a.js"],"names":["apiKey","clientSecret"]}`))
	if err != nil || payload == nil {
		t.Fatalf("parseSourceMap: %v", err)
	}
	if len(payload.Names) != 2 || payload.Names[0] != "apiKey" {
		t.Errorf("names = %v, want [apiKey clientSecret]", payload.Names)
	}
}

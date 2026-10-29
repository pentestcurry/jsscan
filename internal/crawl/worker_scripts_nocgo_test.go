//go:build !cgo

package crawl

import "testing"

// TestNoCgoExtractFindsWorkerScripts is the wiring pin for the portable route
// engine: a worker script becomes a route candidate the crawl will fetch.
func TestNoCgoExtractFindsWorkerScripts(t *testing.T) {
	got := extractJSRoutes(newJSFile([]byte(`navigator.serviceWorker.register("/sw.js"); importScripts("/vendor/a.js"); new Worker("/workers/parse.js");`)),
		"https://app.example.com/main.js", map[string]*hostState{}, false)
	urls := make(map[string]bool, len(got))
	for _, u := range got {
		urls[u.URL] = true
	}
	for _, want := range []string{"/sw.js", "/vendor/a.js", "/workers/parse.js"} {
		if !urls[want] {
			t.Errorf("worker script %q not extracted as a route: %v", want, urls)
		}
	}
}

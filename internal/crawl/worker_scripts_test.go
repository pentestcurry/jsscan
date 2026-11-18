package crawl

import (
	"strings"
	"testing"
)

func TestWorkerScriptURLs(t *testing.T) {
	body := []byte(`
		navigator.serviceWorker.register("/sw.js");
		importScripts("/vendor/a.js", "/vendor/b.js");
		const w = new Worker("/workers/parse.js");
		const s = new SharedWorker('/workers/shared.js');
		const n = new Worker(new URL("/workers/url.js", import.meta.url));
		navigator.serviceWorker.register(` + "`/tpl/${id}.js`" + `);
	`)
	got := workerScriptURLs(body)
	want := []string{"/sw.js", "/vendor/a.js", "/vendor/b.js", "/workers/parse.js", "/workers/shared.js", "/workers/url.js"}
	for _, w := range want {
		found := false
		for _, g := range got {
			if g == w {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing worker script %q in %v", w, got)
		}
	}
	for _, g := range got {
		if strings.Contains(g, "${") {
			t.Errorf("template expression kept as a URL: %q", g)
		}
	}
}

func TestWorkerScriptURLsSkipsNonLiterals(t *testing.T) {
	// Only string literals name a script: a variable, a call result or a
	// template expression has no URL until the page runs.
	body := []byte(`
		const w = new Worker(workerPath);
		const s = new Worker(getWorkerUrl());
		const i = importScripts(config.scripts);
		serviceWorker.register("/real-sw.js");
	`)
	got := workerScriptURLs(body)
	if len(got) != 1 || got[0] != "/real-sw.js" {
		t.Errorf("got %v, want only /real-sw.js", got)
	}
}

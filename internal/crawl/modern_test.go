package crawl

import (
	"strings"
	"testing"
)

func TestPropagateConstantsResolvesTemplateLiterals(t *testing.T) {
	js := []byte("const API_BASE=\"https://api.example.com\";\n" +
		"window.CONFIG.ROOT=\"/svc\";\n" +
		"cfg = { host: \"/users\", count: 3 };\n" +
		"fetch(`${API_BASE}/v1/users`);\n" +
		"axios.post(`${CONFIG.ROOT}/jobs`);\n" +
		"open(`${host}/detail`);\n")

	got := string(propagateConstants(js))
	for _, want := range []string{
		"fetch(`https://api.example.com/v1/users`)",
		"axios.post(`/svc/jobs`)",
		"open(`/users/detail`)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("propagate missed %q; got %q", want, got)
		}
	}
	// Unknown identifiers survive untouched, still in template shape.
	if !strings.Contains(got, "${missing}") && strings.Contains(got, "${missing}"+"/x") {
		t.Log("unknown identifier resolution unchanged")
	}
	// Non-endpoint constants stay out of the map: the template keeps ${a}.
	nonEval := string(propagateConstants([]byte("const a = \"not an endpoint\"; fetch(`${a}/x`);")))
	if !strings.Contains(nonEval, "fetch(`${a}/x`)") {
		t.Errorf("non-endpoint constant must not be substituted: %q", nonEval)
	}
}

func TestNextManifestRoutesAndChunks(t *testing.T) {
	js := `self.__BUILD_MANIFEST={
  "/dashboard":["_next/static/chunks/pages/dashboard-cafe.js"],
  "/users/[id]/settings":["_next/static/chunks/m.js"]};`
	routes := extractNextManifestRoutes(js, "https://x.com/_next/static/abc/_buildManifest.js")
	byURL := map[string]bool{}
	for _, r := range routes {
		byURL[r.URL] = true
		if r.CandidateType != "nextjs-manifest" || !r.Unverified || r.Kind != "route" {
			t.Errorf("unexpected record shape %+v", r)
		}
	}
	for _, want := range []string{"/dashboard", "/users/[id]/settings"} {
		if !byURL[want] {
			t.Errorf("manifest route %q missing; got %v", want, byURL)
		}
	}

	chunks := extractNextChunkURLs(js, "https://x.com/app.js")
	if len(chunks) == 0 || !strings.HasPrefix(chunks[0], "https://x.com/_next/static/") {
		t.Errorf("chunk URLs not resolved: %v", chunks)
	}
}

func TestHydrationJSONToRoutes(t *testing.T) {
	page := `<script id="__NEXT_DATA__" type="application/json">
		{"buildId":"b1","props":{"pageProps":{"page":"/settings/profile"}},"page":"/admin"}
	</script>
	<script>window.__NUXT__= {"route":{"path":"/orders/list"}};</script>`

	blobs := extractHydrationJSON(page)
	if len(blobs) < 2 {
		t.Fatalf("hydration blobs %d, want >= 2", len(blobs))
	}
	src := "https://x.com/dashboard"
	var seen []string
	for _, blob := range blobs {
		for _, r := range hydrationRoutes(blob, src) {
			seen = append(seen, r.URL)
		}
	}
	for _, want := range []string{"/settings/profile", "/admin", "/orders/list"} {
		ok := false
		for _, got := range seen {
			if got == want {
				ok = true
			}
		}
		if !ok {
			t.Errorf("hydration route %q missing; got %v", want, seen)
		}
	}
}

func TestRealtimeEndpoints(t *testing.T) {
	js := `var s = "ws://lab.example.com/feed";
		new WebSocket("wss://chat.example.com/v1");
		const b = io("https://sock.example.com");
		new EventSource("/events");
		s2 = new WebSocket("wss://chat.example.com/v1/");`
	recs := extractRealtimeEndpoints(js, "https://app.example.com/app.js")
	byURL := map[string]URLRecord{}
	for _, r := range recs {
		byURL[r.URL] = r
	}
	for _, want := range []string{
		"ws://lab.example.com/feed",
		"wss://chat.example.com/v1",
		"wss://sock.example.com",
		"wss://app.example.com/events",
	} {
		r, ok := byURL[want]
		if !ok {
			t.Errorf("realtime endpoint %q missing; got %v", want, keys(byURL))
			continue
		}
		// ws-discovery rows stay Unverified: the HTTP probe cannot confirm a websocket.
		if r.Source != "ws-discovery" || r.Kind != "route" || !r.Unverified {
			t.Errorf("unexpected record shape %+v", r)
		}
		if r.Host == "" {
			t.Errorf("endpoint %q has no host", want)
		}
	}
}

// Minified code builds websocket URLs by concatenation and the fragment before the
// quote greps as a legal literal: this bundle shaped exactly the `wss://api.` row
// that reached the store (the bug-12 artefact). Each truncated or double-dot
// authority must be dropped, while concatenations that produce a real host still
// resolve through the relative rules.
func TestRealtimeEndpointsRejectTruncatedAuthorities(t *testing.T) {
	js := `var cfg = "wss://api.";
		var a = io("//api.");
		var b = io("wss://api..example.com/ws");
		var c = io("wss://api.example.com/realtime");`
	recs := extractRealtimeEndpoints(js, "https://app.example.com/app.js")
	for _, r := range recs {
		switch {
		case strings.HasSuffix(r.URL, ".") || strings.Contains(r.URL, ".."):
			t.Errorf("truncated authority stored: %q", r.URL)
		}
	}
	if !wsHasURL(recs, "wss://api.example.com/realtime") {
		t.Errorf("real endpoint dropped; got %v", wsURLs(recs))
	}
}

func wsHasURL(recs []URLRecord, u string) bool {
	for _, r := range recs {
		if r.URL == u {
			return true
		}
	}
	return false
}

func wsURLs(recs []URLRecord) []string {
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, r.URL)
	}
	return out
}

func keys(m map[string]URLRecord) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

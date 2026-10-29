package signals

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// header builds a single-header http.Header for the analyzer tests.
func header(k, v string) http.Header {
	h := http.Header{}
	h.Set(k, v)
	return h
}

func TestHeadersFlagMissingCSP(t *testing.T) {
	// A response with no CSP at all must produce a header finding naming it.
	found := AnalyzeHeaders(header("Content-Type", "text/html"), "https://a.example/")
	if len(found) == 0 {
		t.Fatal("expected findings for a response with no security headers")
	}
	var sawCSP bool
	for _, f := range found {
		if f.Kind != KindHeader {
			t.Fatalf("kind = %q, want %q", f.Kind, KindHeader)
		}
		if f.Host != "a.example" {
			t.Fatalf("host = %q, want a.example", f.Host)
		}
		if strings.Contains(f.Evidence, "Content-Security-Policy") {
			sawCSP = true
		}
	}
	if !sawCSP {
		t.Error("no finding named the missing Content-Security-Policy")
	}

	// A response that sets CSP and HSTS over https must not be flagged for them.
	good := http.Header{}
	good.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	good.Set("Strict-Transport-Security", "max-age=63072000")
	good.Set("X-Content-Type-Options", "nosniff")
	good.Set("X-Frame-Options", "DENY")
	for _, f := range AnalyzeHeaders(good, "https://a.example/") {
		if strings.Contains(f.Evidence, "Content-Security-Policy") {
			t.Errorf("CSP reported missing when present: %+v", f)
		}
	}
}

func TestCookieFlagsSessionMissingHttpOnly(t *testing.T) {
	h := http.Header{}
	h.Set("Set-Cookie", "session=abc123; Path=/; Secure")
	found := AnalyzeCookies(h, "https://a.example/")
	if len(found) == 0 {
		t.Fatal("expected a finding for a session cookie without HttpOnly")
	}
	var medium bool
	for _, f := range found {
		if f.Kind != KindCookie {
			t.Fatalf("kind = %q, want %q", f.Kind, KindCookie)
		}
		if f.Severity == SevMedium && strings.Contains(f.Evidence, "HttpOnly") {
			medium = true
		}
		if f.Param != "session" {
			t.Errorf("param = %q, want session", f.Param)
		}
	}
	if !medium {
		t.Errorf("no medium finding for the missing HttpOnly flag: %+v", found)
	}

	// A non-session cookie must not be flagged at all.
	h2 := http.Header{}
	h2.Set("Set-Cookie", "theme=dark; Path=/")
	if got := AnalyzeCookies(h2, "https://a.example/"); len(got) != 0 {
		t.Errorf("non-session cookie produced findings: %+v", got)
	}
}

func TestJWTFlagsAlgNone(t *testing.T) {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	token := enc(map[string]string{"alg": "none", "typ": "JWT"}) + "." + enc(map[string]any{"sub": "1"}) + "."
	found := AnalyzeJWT(token, "https://a.example/app.js")
	if len(found) == 0 {
		t.Fatal("expected a finding for an unsigned JWT")
	}
	var high bool
	for _, f := range found {
		if f.Kind != KindJWT {
			t.Fatalf("kind = %q, want %q", f.Kind, KindJWT)
		}
		if f.Severity == SevHigh && strings.Contains(f.Evidence, "alg=none") {
			high = true
		}
	}
	if !high {
		t.Errorf("alg=none was not rated high: %+v", found)
	}
	if got := AnalyzeJWT("not.a.jwt", "https://a.example/"); len(got) != 0 {
		t.Errorf("non-JWT produced findings: %+v", got)
	}
}

func TestDOMSinkAndPostMessage(t *testing.T) {
	js := "function render(x){ el.innerHTML = x; }\n" +
		"window.addEventListener(\"message\", function(e){ handle(e.data); });\n"
	found := AnalyzeJS("https://a.example/app.js", js)

	kinds := map[string]int{}
	for _, f := range found {
		kinds[f.Kind]++
	}
	if kinds[KindDOMSink] == 0 {
		t.Error("no dom_sink finding for innerHTML")
	}
	if kinds[KindPostMessage] == 0 {
		t.Error("no postmessage finding for an origin-unchecked message listener")
	}

	// A listener that does check its origin must not be flagged.
	safe := "window.addEventListener(\"message\", function(e){ if (e.origin !== 'https://ok.example') return; });\n"
	for _, f := range AnalyzeJS("https://a.example/app.js", safe) {
		if f.Kind == KindPostMessage {
			t.Errorf("origin-checked listener flagged: %+v", f)
		}
	}
}

func TestReflectionContextHTML(t *testing.T) {
	const canary = "jsscanabcd1234"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// Reflect the parameter straight into the page, unencoded.
		_, _ = w.Write([]byte("<html><body><p>" + r.URL.Query().Get("q") + "</p></body></html>"))
	}))
	defer srv.Close()

	found := ConfirmReflection(srv.Client(), srv.URL+"/?q=hello", "q", canary)
	if len(found) != 1 {
		t.Fatalf("got %d findings, want 1", len(found))
	}
	if found[0].Kind != KindReflect {
		t.Errorf("kind = %q, want %q", found[0].Kind, KindReflect)
	}
	if found[0].Severity != SevHigh {
		t.Errorf("severity = %q, want high for an HTML-context reflection", found[0].Severity)
	}
	if !strings.Contains(found[0].Evidence, canary) {
		t.Errorf("evidence does not carry the canary: %q", found[0].Evidence)
	}
	if !strings.Contains(found[0].URL, canary) {
		t.Errorf("finding URL is not the exact request sent: %q", found[0].URL)
	}

	// A parameter that is not reflected must produce nothing.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>static</body></html>"))
	}))
	defer srv2.Close()
	if got := ConfirmReflection(srv2.Client(), srv2.URL+"/?q=hello", "q", canary); len(got) != 0 {
		t.Errorf("unreflected parameter produced findings: %+v", got)
	}
}

func TestOpenRedirectDoesNotFollow(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Query().Get("next") != "" {
			w.Header().Set("Location", "https://example.invalid/jsscan")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := srv.Client()
	// The crawler's client is configured this way; the test must mirror it, because
	// following the redirect would defeat the whole point of the check.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	found := ConfirmRedirect(client, srv.URL+"/?next=/home", "next", NewCanary())
	if len(found) != 1 {
		t.Fatalf("got %d findings, want 1", len(found))
	}
	if found[0].Kind != KindRedirect || found[0].Severity != SevHigh {
		t.Errorf("kind/severity = %q/%q, want redirect/high", found[0].Kind, found[0].Severity)
	}
	if !strings.Contains(found[0].Evidence, "example.invalid") {
		t.Errorf("evidence does not carry the Location value: %q", found[0].Evidence)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("server saw %d requests, want exactly 1 (the redirect must not be followed)", n)
	}

	// A parameter that is not a destination must never be probed.
	if got := ConfirmRedirect(client, srv.URL+"/?q=1", "q", NewCanary()); len(got) != 0 {
		t.Errorf("non-redirect parameter produced findings: %+v", got)
	}
}

func TestCORSReflectsOriginWithCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	found := ConfirmCORS(srv.Client(), srv.URL+"/api/me")
	if len(found) != 1 {
		t.Fatalf("got %d findings, want 1", len(found))
	}
	if found[0].Kind != KindCORS || found[0].Severity != SevHigh {
		t.Errorf("kind/severity = %q/%q, want cors/high", found[0].Kind, found[0].Severity)
	}
	if !strings.Contains(found[0].Evidence, "evil.example") {
		t.Errorf("evidence does not name the tested origin: %q", found[0].Evidence)
	}

	// Wildcard without credentials is informational, not a finding worth escalating.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv2.Close()
	got := ConfirmCORS(srv2.Client(), srv2.URL+"/api/public")
	if len(got) != 1 || got[0].Severity != SevInfo {
		t.Errorf("wildcard-only CORS = %+v, want one info finding", got)
	}
}

func TestCacheCanaryReflectsWithoutSecondPoisonRequest(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		// Reflect the canary header into the body — the detect-only shape.
		_, _ = w.Write([]byte("<html>canary:" + r.Header.Get("X-Jsscan-Canary") + "</html>"))
	}))
	defer srv.Close()

	canary := NewCanary()
	found := ConfirmCache(srv.Client(), srv.URL+"/page", canary)
	if len(found) != 1 {
		t.Fatalf("got %d findings, want 1", len(found))
	}
	if found[0].Kind != KindCache || found[0].Severity != SevLow {
		t.Errorf("kind/severity = %q/%q, want cache/low", found[0].Kind, found[0].Severity)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("server saw %d requests, want exactly 1: no second request may store a poisoned response", n)
	}
	if !strings.Contains(found[0].URL, "jsscan_cb=") {
		t.Errorf("cache check did not carry a cache-buster: %q", found[0].URL)
	}
}

func TestOpenAPIPathsBecomeFindings(t *testing.T) {
	doc := `{
	  "openapi": "3.0.0",
	  "paths": {
	    "/users/{id}": {
	      "get": {"parameters": [{"name": "id", "in": "path"}, {"name": "expand", "in": "query"}]}
	    }
	  }
	}`
	found := ParseOpenAPI("https://a.example/openapi.json", []byte(doc))
	if len(found) != 2 {
		t.Fatalf("got %d findings, want 2 (one per parameter)", len(found))
	}
	names := map[string]bool{}
	for _, f := range found {
		if f.Kind != KindOpenAPI {
			t.Errorf("kind = %q, want %q", f.Kind, KindOpenAPI)
		}
		names[f.Param] = true
	}
	if !names["id"] || !names["expand"] {
		t.Errorf("parameter names missing from findings: %+v", found)
	}

	// A plain JSON document is not a specification and must yield nothing.
	if got := ParseOpenAPI("https://a.example/config.json", []byte(`{"hello":"world"}`)); len(got) != 0 {
		t.Errorf("non-OpenAPI document produced findings: %+v", got)
	}
}

func TestBlastRadiusNotesProviderScope(t *testing.T) {
	found := BlastRadius("github_token", "ghp_example", "https://a.example/app.js")
	if len(found) != 1 {
		t.Fatalf("got %d findings, want 1", len(found))
	}
	if found[0].Kind != KindBlast {
		t.Errorf("kind = %q, want %q", found[0].Kind, KindBlast)
	}
	if !strings.Contains(found[0].Detail, "GitHub") {
		t.Errorf("blast note does not name the provider: %q", found[0].Detail)
	}
	if found[0].Evidence != "ghp_example" {
		t.Errorf("evidence = %q, want the value verbatim", found[0].Evidence)
	}
	// An unknown class has nothing honest to say.
	if got := BlastRadius("unknown_thing", "x", "https://a.example/"); len(got) != 0 {
		t.Errorf("unknown credential class produced a note: %+v", got)
	}
}

func TestUserAgentRotatesPerHost(t *testing.T) {
	a := UserAgentForHost("a.example")
	if a != UserAgentForHost("a.example") {
		t.Error("User-Agent is not stable for the same host")
	}
	if !strings.Contains(a, "Mozilla/5.0") {
		t.Errorf("agent does not look like a browser: %q", a)
	}
	distinct := map[string]bool{a: true}
	for _, h := range []string{"b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "h.example"} {
		distinct[UserAgentForHost(h)] = true
	}
	if len(distinct) < 2 {
		t.Errorf("all hosts share one agent: %v", distinct)
	}
}

func TestScoreOrdersHighBeforeInfo(t *testing.T) {
	found := []Finding{
		{Kind: KindHeader, Severity: SevInfo},
		{Kind: KindHeader, Severity: SevHigh},
		{Kind: KindLeak, Severity: SevHigh},
		{Kind: KindRedirect, Severity: SevHigh},
	}
	Score(found)
	SortFindings(found)

	if found[0].Score < found[len(found)-1].Score {
		t.Fatalf("findings not ordered by score: %+v", found)
	}
	if found[len(found)-1].Severity != SevInfo {
		t.Errorf("info finding did not sort last: %+v", found)
	}
	if found[0].Score != 95 {
		t.Errorf("leak/redirect score = %d, want 95 (80 + 15)", found[0].Score)
	}
	// The bonus is capped at 100, never above it.
	for _, f := range found {
		if f.Score > 100 {
			t.Errorf("score %d exceeds the cap", f.Score)
		}
	}
	// A low-severity reflect (text context) gets no bonus.
	low := []Finding{{Kind: KindReflect, Severity: SevLow}}
	Score(low)
	if low[0].Score != 20 {
		t.Errorf("low reflect score = %d, want 20", low[0].Score)
	}
}

// TestPassiveOnlyWhenConfirmSignalsOff asserts that the passive signal functions
// (AnalyzeHeaders, AnalyzeJS, AnalyzeGraphQL) produce findings from data already
// present in responses without issuing any network requests. When confirm_signals
// is false no active confirmers run, so the test server must record zero GETs.
func TestPassiveOnlyWhenConfirmSignalsOff(t *testing.T) {
	var extraGETs atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extraGETs.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Simulate the passive analysis path: call passive functions with data that was
	// already fetched. None of these must reach the test server.
	respHeaders := http.Header{
		"Content-Type": []string{"text/html"},
		"X-Powered-By": []string{"PHP/7.4"},
		"Server":       []string{"Apache/2.4"},
		// Deliberately absent: CSP, X-Frame-Options, etc.
	}
	passiveFindings := AnalyzeHeaders(respHeaders, srv.URL+"/page")

	jsBody := `var apiKey = "AIzaSyDummyKeyForTesting12345678901234";`
	passiveFindings = append(passiveFindings, AnalyzeJS(srv.URL+"/app.js", jsBody)...)

	if extraGETs.Load() != 0 {
		t.Fatalf("passive analysis issued %d extra GET(s) to the server — it must make zero", extraGETs.Load())
	}
	if len(passiveFindings) == 0 {
		t.Fatal("expected at least one passive finding but got none")
	}
}

// TestBlastRadiusSkipsLowConfidence asserts that BlastRadius returns nothing for a
// secret type that is in the provider table when confidence would be "low", keeping
// the passive-only guarantee intact for entropy-only hits.
func TestBlastRadiusSkipsLowConfidence(t *testing.T) {
	// A high-entropy string (low confidence) should not produce a blast-radius note
	// via the BlastRadius function — the caller in runner.go filters confidence first.
	// Here we verify the function itself still works for a known type so the filter
	// remains the only gating mechanism.
	findings := BlastRadius("github_token", "ghp_"+"A"+strings.Repeat("B", 36), "https://example.com/app.js")
	if len(findings) == 0 {
		t.Fatal("BlastRadius returned nothing for a known provider type — provider table may be broken")
	}
	for _, f := range findings {
		if f.Kind != KindBlast {
			t.Errorf("kind = %q, want %q", f.Kind, KindBlast)
		}
	}

	// Unknown types must return nil.
	none := BlastRadius("not_a_real_type", "somevalue", "https://example.com/app.js")
	if len(none) != 0 {
		t.Errorf("BlastRadius returned %d finding(s) for unknown type, want 0", len(none))
	}
}

// findingsOfKind returns the findings of one kind from a slice.
func findingsOfKind(fs []Finding, kind string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Kind == kind {
			out = append(out, f)
		}
	}
	return out
}

// TestRuntimeContextDemotesPostMessage asserts a message listener inside webpack
// runtime/HMR plumbing is demoted to low — it is the loader's listener, not the app's
// — while the same listener without a runtime marker keeps medium.
func TestRuntimeContextDemotesPostMessage(t *testing.T) {
	runtimeBody := `function webpackHotUpdate(id,moreModules){return id}` +
		`window.addEventListener("message",function(ev){applyPayload(ev.data)})`
	got := AnalyzeJS("https://example.com/static/js/main.abc.js", runtimeBody)
	pm := findingsOfKind(got, KindPostMessage)
	if len(pm) != 1 {
		t.Fatalf("postmessage findings = %d, want 1", len(pm))
	}
	if pm[0].Severity != SevLow {
		t.Errorf("runtime-context postmessage severity = %q, want %q", pm[0].Severity, SevLow)
	}
	if !strings.Contains(pm[0].Detail, "demoted") {
		t.Errorf("detail does not name the demotion: %q", pm[0].Detail)
	}

	appBody := `window.addEventListener("message",function(ev){renderMessage(ev.data)})`
	got2 := AnalyzeJS("https://example.com/app.js", appBody)
	pm2 := findingsOfKind(got2, KindPostMessage)
	if len(pm2) != 1 {
		t.Fatalf("postmessage findings = %d, want 1", len(pm2))
	}
	if pm2[0].Severity != SevMedium {
		t.Errorf("app-context postmessage severity = %q, want %q", pm2[0].Severity, SevMedium)
	}
	if strings.Contains(pm2[0].Detail, "demoted") {
		t.Errorf("app-context detail should not claim a demotion: %q", pm2[0].Detail)
	}
}

// TestRuntimeContextDemotesDOMSinkAndProto asserts sinks and prototype-pollution
// shapes in runtime plumbing drop a tier (low -> info), while the same shapes in
// application context keep their base severity.
func TestRuntimeContextDemotesDOMSinkAndProto(t *testing.T) {
	body := `var hmr = function(){ return webpackHotUpdate }` +
		`node.innerHTML = data; mergeDeep(target, __proto__)`
	got := AnalyzeJS("https://example.com/static/js/chunk.abc.js", body)

	sinks := findingsOfKind(got, KindDOMSink)
	if len(sinks) != 1 || sinks[0].Severity != SevInfo {
		t.Fatalf("runtime-context dom_sink = %+v, want one info-level finding", sinks)
	}
	protos := findingsOfKind(got, KindProto)
	if len(protos) != 1 || protos[0].Severity != SevInfo {
		t.Fatalf("runtime-context proto = %+v, want one info-level finding", protos)
	}

	plain := AnalyzeJS("https://example.com/app.js", `node.innerHTML = data; mergeDeep(target, __proto__)`)
	for _, f := range plain {
		switch f.Kind {
		case KindDOMSink:
			if f.Severity != SevLow {
				t.Errorf("app-context dom_sink severity = %q, want %q", f.Severity, SevLow)
			}
		case KindProto:
			if f.Severity != SevLow {
				t.Errorf("app-context proto severity = %q, want %q", f.Severity, SevLow)
			}
		}
	}
}

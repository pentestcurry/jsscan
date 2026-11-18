//go:build cgo

package crawl

import (
	"strings"
	"testing"
)

func testScope() map[string]*hostState {
	return map[string]*hostState{
		"app.example.com": {},
		"api.example.com": {},
	}
}

func routesOf(t *testing.T, js string) []string {
	t.Helper()
	got := extractJSRoutes(newJSFile([]byte(js)), "https://app.example.com/main.js", testScope(), false)
	out := make([]string, 0, len(got))
	for _, r := range got {
		out = append(out, r.URL)
	}
	return out
}

func TestExtractJSRoutesQuotedStrings(t *testing.T) {
	got := routesOf(t, `fetch("/api/v1/user"); fetch('/api/v1/order');`)
	for _, want := range []string{"/api/v1/user", "/api/v1/order"} {
		if !routeListHas(got, want) {
			t.Errorf("missing %q in %v", want, got)
		}
	}
}

func TestExtractJSRoutesTemplateLiterals(t *testing.T) {
	// jsluice's URL matchers ignore backticks entirely; these are the routes a
	// modern SPA actually uses, so losing them means losing most findings.
	cases := []struct {
		name string
		js   string
		want string
	}{
		{"plain backtick", "fetch(`/api/v1/plain`);", "/api/v1/plain"},
		{"one substitution", "fetch(`/api/v1/${id}/detail`);", "/api/v1/{}/detail"},
		{"trailing substitution", "fetch(`/api/v1/orders/${id}`);", "/api/v1/orders/{}"},
		{"nested braces", "fetch(`/api/${a.id}/x`);", "/api/{}/x"},
		{"assigned, not called", "const p = `/api/v1/const`;", "/api/v1/const"},
		{"in object literal", "const o = { url: `/api/v1/obj` };", "/api/v1/obj"},
		{"leading substitution", "const c = `${API}/api/v4/portfolio`;", "/api/v4/portfolio"},
	}
	for _, c := range cases {
		got := routesOf(t, c.js)
		if !routeListHas(got, c.want) {
			t.Errorf("%s: missing %q in %v", c.name, c.want, got)
		}
	}
}

func TestExtractJSRoutesFindsWorkerScripts(t *testing.T) {
	got := routesOf(t, `navigator.serviceWorker.register("/sw.js"); importScripts("/vendor/a.js"); new Worker("/workers/parse.js");`)
	for _, want := range []string{"/sw.js", "/vendor/a.js", "/workers/parse.js"} {
		found := false
		for _, u := range got {
			if u == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("worker script %q not extracted as a route: %v", want, got)
		}
	}
}

func TestExtractJSRoutesKeepsExprTemplates(t *testing.T) {
	// jsluice rewrites a concatenation operand to the literal token EXPR. The
	// shape is kept as a {}-placeholder the verifier can hydrate — the old rule
	// discarded it, which left the verifier's hydration branch dead code and
	// lost "/api/v1/EXPR/orders" as a fuzzing target.
	for _, js := range []string{
		`fetch("/api/v1/" + id);`,
		`fetch("/api/v1/" + id + "/items");`,
		`fetch("/api/v1/search?q=" + term);`,
	} {
		got := routesOf(t, js)
		hasTemplate := false
		for _, u := range got {
			if routeContainsAny(u, "EXPR") {
				t.Errorf("raw EXPR placeholder survived: %q from %s", u, js)
			}
			if strings.Contains(u, "{}") {
				hasTemplate = true
			}
		}
		if !hasTemplate {
			t.Errorf("%s: no template route kept in %v", js, got)
		}
	}
	// A leading operand still must not become a route that starts with {}.
	for _, u := range routesOf(t, `fetch(prefix + "/api/v1/x");`) {
		if strings.Contains(u, "EXPR") {
			t.Errorf("raw EXPR placeholder survived: %q", u)
		}
	}
}

func TestExtractJSRoutesRejectsOutOfScope(t *testing.T) {
	for _, js := range []string{
		`fetch("https://evil.example.net/x");`,
		`fetch("//evil.example.net/x");`,
		`const junk = "fn";`,
		"const t = `not a path`;",
	} {
		got := routesOf(t, js)
		for _, u := range got {
			if routeContainsAny(u, "evil.example.net") || u == "not a path" {
				t.Errorf("out-of-scope or junk route accepted: %q from %s", u, js)
			}
		}
	}
}

func TestExtractJSRoutesSkipsComments(t *testing.T) {
	got := routesOf(t, "// fetch(\"/api/commented\")\n/* fetch(\"/api/blocked\") */")
	for _, u := range got {
		if routeContainsAny(u, "commented", "blocked") {
			t.Errorf("comment route accepted: %q", u)
		}
	}
}

func TestExtractJSRoutesInScopeAbsolute(t *testing.T) {
	got := routesOf(t, `fetch("https://api.example.com/v2/quote");`)
	if !routeListHas(got, "https://api.example.com/v2/quote") {
		t.Errorf("in-scope absolute URL dropped: %v", got)
	}
}

func TestTemplateLiteralPathUnit(t *testing.T) {
	cases := []struct{ in, want string }{
		{"`/api/plain`", "/api/plain"},
		{"`/api/${id}`", "/api/{}"},
		{"`/a/${x}/b/${y}/c`", "/a/{}/b/{}/c"},
		{"`/api/${a.b.c}`", "/api/{}"},
		{"`/api/${ {k:v}.k }`", "/api/{}"},
		{"no backticks", ""},
		{"`/api/${unterminated", ""},
		{"``", ""},
	}
	for _, c := range cases {
		if got := templateLiteralPath(c.in); got != c.want {
			t.Errorf("templateLiteralPath(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestPlausibleRouteUnit(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"/api/v1/real", true},
		{"/api/v1/EXPR", false},
		{"/api/EXPREXPR/x", false},
		{"", false},
	}
	for _, c := range cases {
		if got := plausibleRoute(c.in); got != c.want {
			t.Errorf("plausibleRoute(%q)=%v want %v", c.in, got, c.want)
		}
	}
}

func TestExtractJSRoutesKeepsFetchMethod(t *testing.T) {
	// jsluice reads fetch's init object: the verb is part of the route record,
	// and the auth-diff replay sends it instead of defaulting to GET.
	got := extractJSRoutes(newJSFile([]byte(`fetch("/api/users", {method: "DELETE"}); fetch("/api/ping");`)), "https://app.example.com/main.js", testScope(), false)
	methods := map[string]string{}
	for _, r := range got {
		methods[r.URL] = r.Method
	}
	if methods["/api/users"] != "DELETE" {
		t.Errorf("/api/users method = %q, want DELETE (all: %v)", methods["/api/users"], methods)
	}
	if methods["/api/ping"] != "GET" {
		t.Errorf("/api/ping method = %q, want GET", methods["/api/ping"])
	}
}

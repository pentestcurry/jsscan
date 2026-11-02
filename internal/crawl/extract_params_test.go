//go:build cgo

package crawl

import (
	"strings"
	"testing"
)

// regexp.MustCompile panics at first use, so every branch of the extraction path has
// to actually run in a test. This one previously took the whole server down: `\1` is
// an invalid escape in RE2 (no backreferences), and the pattern was compiled for the
// first time the moment a fetch/axios body was parsed.
func TestExtractParamsFromJSRunsEveryPattern(t *testing.T) {
	js := []byte(`
		new URLSearchParams("page=1&limit=2");
		fetch("/api/v1/orders?status=open&page=2", { method: "POST", body: JSON.stringify({ orderId: 1, "customer_ref": 2, 'note': "hi" }) });
		axios.post("/api/v1/items", { "item_name": "widget", 'item_sku': "w1" });
		query GetUser { user { id } }
		mutation UpdateUser { update { id } }
	`)

	query, body, graphql := paramsFromAST(newJSFile(js), "https://example.com/app.js")

	if len(query) == 0 {
		t.Errorf("query params not extracted")
	}
	names := map[string]bool{}
	for _, p := range body {
		names[p.Name] = true
	}
	for _, want := range []string{"customer_ref", "note", "item_name", "item_sku"} {
		if !names[want] {
			t.Errorf("body param %q missed; got %v", want, names)
		}
	}
	if len(graphql) == 0 {
		t.Errorf("graphql operations not extracted")
	}
}

// Skeleton context capture: fetch with options.method override, axios.<verb>
// defaulting, endpoint literal, and a nested key shape. Query params stay
// endpoint-less because their runtime URL is not visible in JS strings.
func TestExtractParamsCapturesSkeletonContext(t *testing.T) {
	js := []byte(`
		fetch("/api/v1/orders?status=open&page=2", { method: "POST", body: JSON.stringify({ orderId: 1, "customer_ref": 2, profile: { name: "n", email: "e@x" }, 'note': "hi" }) });
		axios.put("/svc/api/v2/market/{pair}/{}/ohlc", { marketId: 7 });
		axios({ url: "/api/v3/admin/x", method: 'get', data: { verbose: true } });
		fetch("/api/health");
	`)

	_, body, _ := paramsFromAST(newJSFile(js), "https://example.com/app.js")
	byName := map[string]ParamRecord{}
	for _, p := range body {
		byName[p.Name] = p
	}
	if len(byName) == 0 {
		t.Fatalf("no body params: %v", body)
	}

	if p, ok := byName["customer_ref"]; ok {
		if p.Method != "POST" {
			t.Errorf("customer_ref method %q, want POST (options.method wins)", p.Method)
		}
		want := "/api/v1/orders"
		if !strings.HasPrefix(p.Endpoint, want) {
			t.Errorf("customer_ref endpoint %q, want it to start %q", p.Endpoint, want)
		}
		if !strings.Contains(p.BodyShape, "customer_ref") || !strings.Contains(p.BodyShape, "profile:{name,email}") {
			t.Errorf("customer_ref shape %q missing nested keys", p.BodyShape)
		}
	} else {
		t.Errorf("customer_ref not captured; body %v", byName)
	}
	if p, ok := byName["marketId"]; ok {
		if p.Method != "PUT" {
			t.Errorf("marketId method %q, want PUT (axios.put)", p.Method)
		}
		if !strings.HasPrefix(p.Endpoint, "/svc/api/v2/market") {
			t.Errorf("marketId endpoint %q", p.Endpoint)
		}
		if !strings.Contains(p.BodyShape, "marketId") {
			t.Errorf("marketId shape %q empty", p.BodyShape)
		}
	} else {
		t.Errorf("marketId not captured")
	}
	if p, ok := byName["verbose"]; ok && p.Method != "GET" {
		t.Errorf("verbose method %q, want GET (options.method get)", p.Method)
	}
	for _, q := range []string{"status", "page"} {
		found := false
		query, _, _ := paramsFromAST(newJSFile(js), "https://example.com/app.js")
		for _, qq := range query {
			if qq.Name == q && strings.HasPrefix(qq.Endpoint, "/api/v1/orders") && qq.Method == "POST" {
				found = true
			}
		}
		if !found {
			t.Errorf("query param %q missing or not bound to its enclosing call (want POST /api/v1/orders)", q)
		}
	}
	// Query keys the extraction cannot tie to a call keep the context-less row.
	freeJs := []byte(`var u = "https://example.com/search?q=dsf&offset=1";`)
	freeQuery, _, _ := paramsFromAST(newJSFile(freeJs), "https://example.com/other.js")
	for _, q := range []string{"q", "offset"} {
		found := false
		for _, qq := range freeQuery {
			if qq.Name == q && qq.Endpoint == "" && qq.Method == "" {
				found = true
			}
		}
		if !found {
			t.Errorf("unbound query param %q should stay context-less", q)
		}
	}
}

// Path params carry the containing route template verbatim, and their verb is
// bound from a router-style declaration naming the same template. A template
// nothing declares stays verb-less.
func TestExtractPathParamsRouteTemplates(t *testing.T) {
	js := []byte(`router.get("/users/:id/orders/{oid}", handler);
	const p = "/users/{id}/orders/{oid}";`)
	params := extractPathParams(string(js), "https://example.com/routes.js")
	// The key includes the endpoint, so the same name in two templates is two
	// rows. Select the declared template's rows rather than the last one seen.
	byName := map[string]ParamRecord{}
	for _, p := range params {
		if p.Endpoint == "/users/:id/orders/{oid}" {
			byName[p.Name] = p
		}
	}
	if p, ok := byName["id"]; !ok || p.Endpoint != "/users/:id/orders/{oid}" {
		t.Errorf("path param id endpoint %q, want the declared route template", p.Endpoint)
	}
	if p, ok := byName["oid"]; !ok || p.Method != "GET" {
		t.Errorf("path param method %q, want GET (router.get declares the template)", p.Method)
	}
	// The undeclared `{id}` template is still kept as its own fact.
	undeclared := false
	for _, p := range params {
		if p.Name == "id" && p.Endpoint == "/users/{id}/orders/{oid}" {
			undeclared = true
		}
	}
	if !undeclared {
		t.Errorf("the second template's id row was lost: %+v", params)
	}
}

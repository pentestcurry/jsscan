package main

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"jsscan/internal/platform"
)

func route(url, method string, unverified bool) platform.URLRow {
	return platform.URLRow{Host: "api.example.com", URL: url, Kind: "route", Method: method, Unverified: unverified, Source: "verify_routes"}
}

func TestShapeBodyPlaceholder(t *testing.T) {
	got := shapeBodyPlaceholder(`{orderId,profile:{name,email}}`, "body_json")
	var m map[string]any
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatalf("not JSON: %s", got)
	}
	prof, _ := m["profile"].(map[string]any)
	if m["orderId"] != "" || prof == nil || prof["name"] != "" || prof["email"] != "" {
		t.Fatalf("placeholder shape wrong: %s", got)
	}
	if shapeBodyPlaceholder("", "graphql") != `{"query":"","variables":{}}` {
		t.Fatal("graphql placeholder")
	}
}

func TestBuildOpenAPI(t *testing.T) {
	sc := &platform.Scan{
		Domain:  "example.com",
		Options: platform.Options{Domain: "example.com"},
		URLs: []platform.URLRow{
			route("https://api.example.com/v1/users/:id/orders", "POST", false),
			route("https://api.example.com/v1/users", "GET", false),
			route("https://api.example.com/v1/queue", "GET", true), // unverified must not appear
		},
		Params: []platform.ParamRow{
			{Host: "api.example.com", ParamName: "id", ParamType: "path", HTTPMethod: "GET", Endpoint: "https://api.example.com/v1/users"},
			{Host: "api.example.com", ParamName: "limit", ParamType: "query", HTTPMethod: "POST", Endpoint: "https://api.example.com/v1/users"},
			{Host: "api.example.com", ParamName: "name", ParamType: "body_json", HTTPMethod: "POST", Endpoint: "https://api.example.com/v1/users", BodyShape: `{name}`},
		},
	}
	doc := buildOpenAPI(sc)
	if doc["openapi"] != "3.0.3" {
		t.Fatalf("openapi version %v", doc["openapi"])
	}
	paths := doc["paths"].(map[string]any)

	item, ok := paths["/v1/users"].(map[string]any)
	if !ok {
		t.Fatalf("missing /v1/users: %v", paths)
	}
	getOp, ok := item["get"].(map[string]any)
	if !ok {
		t.Fatalf("missing get op: %v", item)
	}
	if !hasParamNamed(getOp, "id", "path") {
		t.Fatal("user id path param missing")
	}

	// limit is bound to the POST call; name adds the body schema.
	postUsers, ok := item["post"].(map[string]any)
	if !ok {
		t.Fatalf("missing post op: %v", item)
	}
	if !hasParamNamed(postUsers, "limit", "query") {
		t.Fatal("limit query param missing from POST")
	}
	body, _ := postUsers["requestBody"].(map[string]any)
	if body == nil {
		t.Fatal("body_json param did not become requestBody")
	}

	// /v1/users/{id}/orders comes from verified routes with converted placeholders.
	ordersItem, ok := paths["/v1/users/{id}/orders"].(map[string]any)
	if !ok {
		t.Fatalf("missing post route path: %v", paths)
	}
	postOp, ok := ordersItem["post"].(map[string]any)
	if !ok {
		t.Fatalf("missing post op: %v", ordersItem)
	}
	if !hasParamNamed(postOp, "id", "path") {
		t.Fatal(":id path param not converted")
	}

	if _, exists := paths["/v1/queue"]; exists {
		t.Fatal("unverified route leaked into OpenAPI")
	}
}

func hasParamNamed(op map[string]any, name, in string) bool {
	ps, _ := op["parameters"].([]any)
	for _, p := range ps {
		if m, ok := p.(map[string]any); ok && m["name"] == name && m["in"] == in {
			return true
		}
	}
	return false
}

func TestBuildPostman(t *testing.T) {
	sc := &platform.Scan{
		Domain: "example.com",
		URLs: []platform.URLRow{
			route("https://api.example.com/v1/users", "GET", false),
		},
		Params: []platform.ParamRow{
			{Host: "auth.example.com", ParamName: "token", ParamType: "body_json", HTTPMethod: "POST", Endpoint: "https://auth.example.com/api/login", BodyShape: `{token}`},
		},
	}
	col := buildPostman(sc)
	if col["info"].(map[string]any)["name"] == "" {
		t.Fatal("collection info missing")
	}
	items := col["item"].([]any)
	if len(items) != 2 {
		t.Fatalf("expected 2 host folders, got %d", len(items))
	}
	names := map[string]bool{}
	for _, it := range items {
		names[it.(map[string]any)["name"].(string)] = true
	}
	if !names["api.example.com"] || !names["auth.example.com"] {
		t.Fatalf("folders grouped wrong: %v", names)
	}
}

func TestIsLoopbackURL(t *testing.T) {
	srv := httptest.NewServer(nil)
	defer srv.Close()

	if _, err := isLoopbackURL("http://127.0.0.1:8081"); err != nil {
		t.Fatalf("loopback rejected: %v", err)
	}
	if _, err := isLoopbackURL("http://[::1]:8081"); err != nil {
		t.Fatalf("ipv6 loopback rejected: %v", err)
	}
	if _, err := isLoopbackURL(srv.URL); err != nil {
		t.Fatalf("127.0.0.1 httptest addr should pass: %v", err)
	}
	if _, err := isLoopbackURL("ftp://127.0.0.1:8081"); err == nil {
		t.Fatal("non-http scheme must be rejected")
	}
	if _, err := isLoopbackURL("http://192.0.2.1:1080"); err == nil {
		t.Fatal("non-loopback IP must be rejected")
	}
	if _, err := isLoopbackURL("http://"); err == nil {
		t.Fatal("empty host must be rejected")
	}
}

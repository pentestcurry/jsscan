//go:build cgo

package crawl

import (
	"strings"
	"testing"
)

// The options object of a request is not its body. The regex extraction could
// not tell them apart, so every fetch(url, {headers, method, body}) contributed
// "headers", "method" and "body" as body parameters, and a parameter that the
// tree can bind to a call had nowhere to record the binding.
func TestASTParamsTellTheOptionsFromTheBody(t *testing.T) {
	js := []byte(`
		fetch("/api/v1/orders?status=open&page=2", {
			method: "POST",
			headers: { "X-Auth": "x", "Content-Type": "application/json" },
			credentials: "include",
			body: JSON.stringify({ orderId: 1, customer_ref: 2, profile: { name: "n" } })
		});
		axios.post("/api/v1/items", { item_name: "widget" }, { headers: { "X-Auth": "x" } });
	`)
	query, body, _ := paramsFromAST(newJSFile(js), "https://example.com/app.js")

	bodyNames := map[string]ParamRecord{}
	for _, p := range body {
		bodyNames[p.Name] = p
	}
	for _, unwanted := range []string{"headers", "method", "credentials", "body"} {
		if _, ok := bodyNames[unwanted]; ok {
			t.Errorf("%q is a request option, not a body parameter; body = %v", unwanted, bodyNames)
		}
	}
	for _, want := range []string{"orderId", "customer_ref", "profile", "item_name"} {
		if _, ok := bodyNames[want]; !ok {
			t.Errorf("body parameter %q missed; got %v", want, bodyNames)
		}
	}
	// The body parameter carries the verb and the endpoint it belongs to.
	if p := bodyNames["customer_ref"]; p.Method != "POST" {
		t.Errorf("customer_ref method %q, want POST (the options say so)", p.Method)
	} else if !strings.HasPrefix(p.Endpoint, "/api/v1/orders") {
		t.Errorf("customer_ref endpoint %q, want the fetch's URL", p.Endpoint)
	}
	if p := bodyNames["item_name"]; p.Method != "POST" {
		t.Errorf("item_name method %q, want POST (the callee says so)", p.Method)
	} else if !strings.HasPrefix(p.Endpoint, "/api/v1/items") {
		t.Errorf("item_name endpoint %q, want the axios URL", p.Endpoint)
	}
	// The query keys are bound to the call that names them.
	bound := map[string]ParamRecord{}
	for _, p := range query {
		bound[p.Name] = p
	}
	for _, name := range []string{"status", "page"} {
		p, ok := bound[name]
		if !ok {
			t.Errorf("query parameter %q missed; got %v", name, bound)
			continue
		}
		if p.Method != "POST" || !strings.HasPrefix(p.Endpoint, "/api/v1/orders") {
			t.Errorf("query parameter %q not bound to its call: %+v", name, p)
		}
	}
}

func TestASTUnboundQueryPassIsGated(t *testing.T) {
	qs, _, _ := paramsFromAST(newJSFile([]byte(
		`fetch("/api?bound=1"); const noise = "?noise=2";`)), "https://app.example.com/app.js")
	names := map[string]bool{}
	for _, p := range qs {
		names[p.Name] = true
	}
	if !names["bound"] {
		t.Fatalf("the bound query was lost: %+v", qs)
	}
	if names["noise"] {
		t.Errorf("the global pass ran although a bound query existed: %v", names)
	}
	only, _, _ := paramsFromAST(newJSFile([]byte(`const u = "?filter=2&r=3";`)),
		"https://app.example.com/app.js")
	got := map[string]bool{}
	for _, p := range only {
		got[p.Name] = true
	}
	if !got["filter"] || !got["r"] {
		t.Errorf("literal one-character query names are real parameters: %v", got)
	}
	concat, _, _ := paramsFromAST(newJSFile([]byte(`const u = "?r="+e;`)),
		"https://app.example.com/app.js")
	for _, p := range concat {
		if p.Name == "r" {
			t.Errorf("a concatenated one-character name became a parameter: %+v", concat)
		}
	}
}

func TestASTParamOccurrences(t *testing.T) {
	qs, _, _ := paramsFromAST(newJSFile([]byte(
		`fetch("/api/v1/orders?status=open"); fetch("/api/v1/orders?status=closed");`)),
		"https://app.example.com/app.js")
	for _, p := range qs {
		if p.Name == "status" {
			if p.Occurrences != 2 {
				t.Errorf("status occurrences = %d, want 2", p.Occurrences)
			}
			if !p.Bound || p.ValueKind == "" {
				t.Errorf("status row = %+v, want bound with a value kind", p)
			}
			return
		}
	}
	t.Errorf("status not extracted: %+v", qs)
}

func TestASTBodyParamsCarryContentType(t *testing.T) {
	_, body, _ := paramsFromAST(newJSFile([]byte(
		`fetch("/api/v1/items", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({customer_ref: x})});`)),
		"https://app.example.com/app.js")
	if len(body) == 0 {
		t.Fatal("no body params extracted")
	}
	for _, p := range body {
		if p.ContentType != "application/json" {
			t.Errorf("body param %q content type %q, want application/json", p.Name, p.ContentType)
		}
		if !p.Bound {
			t.Errorf("body param %q is unbound: %+v", p.Name, p)
		}
	}
}

// TestASTIgnoresNonRequestCalls pins the gate: JSON.stringify({...}) is not a
// GET with a body. Without the gate the endpoint-aware key stored the same
// customer_ref twice, once as an unbound GET.
func TestASTIgnoresNonRequestCalls(t *testing.T) {
	_, body, _ := paramsFromAST(newJSFile([]byte(
		`const s = JSON.stringify({customer_ref: x}); format({page: 1});`)),
		"https://app.example.com/app.js")
	if len(body) != 0 {
		t.Errorf("non-request calls produced body params: %+v", body)
	}
}

// The binding rate is the metric the AST pass exists to move: a parameter with
// no verb and no endpoint cannot be replayed. This pins the shape of the
// improvement on a bundle that looks like a real one.
func TestASTParamsBindMostOfWhatTheBundleAsks(t *testing.T) {
	js := []byte(`
		fetch("/api/v1/orders?status=open&page=2", { method: "POST", body: JSON.stringify({ orderId: 1 }) });
		axios.get("/api/v1/users?role=admin", { params: { include: "profile" } });
		fetch("/api/health");
		axios.post("/api/v1/session", { refresh_token: "x" });
	`)
	query, body, _ := paramsFromAST(newJSFile(js), "https://example.com/app.js")
	all := append(append([]ParamRecord{}, query...), body...)
	bound := 0
	for _, p := range all {
		if p.Method != "" && p.Endpoint != "" {
			bound++
		}
	}
	if len(all) == 0 {
		t.Fatal("no parameters extracted")
	}
	if bound*100/len(all) < 70 {
		t.Errorf("only %d of %d parameters are bound to a request; the AST pass exists to move this number",
			bound, len(all))
	}
}

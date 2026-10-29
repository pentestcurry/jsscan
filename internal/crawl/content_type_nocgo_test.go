//go:build !cgo

package crawl

import "testing"

// TestNoCgoParamsCarryContentType pins the portable binder's wiring: the call's
// own headers object supplies the content type the replay will send.
func TestNoCgoParamsCarryContentType(t *testing.T) {
	_, body, _ := paramsFromAST(newJSFile([]byte(
		`fetch("/api/v1/items", {method:"POST", headers:{"Content-Type":"application/x-www-form-urlencoded"}, body: {a:1, b:2}});`)),
		"https://app.example.com/app.js")
	if len(body) == 0 {
		t.Fatal("no body params extracted")
	}
	for _, p := range body {
		if p.ContentType != "application/x-www-form-urlencoded" {
			t.Errorf("body param %q content type %q, want application/x-www-form-urlencoded", p.Name, p.ContentType)
		}
	}
}

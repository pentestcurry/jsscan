//go:build !cgo

package crawl

import "testing"

// TestNoCgoUnboundQueryPassIsGated pins the 3.4 rule: the whole-bundle `?name=`
// pass is a fallback, not the default. A file with a bound call must not gain
// its minified names, and one-character names never become parameters.
func TestNoCgoUnboundQueryPassIsGated(t *testing.T) {
	bound, _, _ := paramsFromAST(newJSFile([]byte(
		`fetch("/api/v1/orders?status=open"); const noise = "?r=1&noise=2";`)),
		"https://app.example.com/app.js")
	names := map[string]bool{}
	for _, p := range bound {
		names[p.Name] = true
	}
	if !names["status"] {
		t.Fatalf("the bound query parameter was lost: %+v", bound)
	}
	if names["noise"] || names["r"] {
		t.Errorf("the global pass ran although the file had a bound query: %v", names)
	}

	unbound, _, _ := paramsFromAST(newJSFile([]byte(`const u = "?filter=2&r=3";`)),
		"https://app.example.com/app.js")
	got := map[string]bool{}
	for _, p := range unbound {
		got[p.Name] = true
	}
	if !got["filter"] {
		t.Errorf("a context-less name was dropped although nothing was bound: %v", got)
	}
	if got["r"] {
		t.Errorf("a one-character name became a parameter: %v", got)
	}
}

func TestNoCgoParamOccurrences(t *testing.T) {
	params, _, _ := paramsFromAST(newJSFile([]byte(
		`fetch("/api/v1/orders?status=open"); fetch("/api/v1/orders?status=closed");`)),
		"https://app.example.com/app.js")
	for _, p := range params {
		if p.Name == "status" {
			if p.Occurrences != 2 {
				t.Errorf("status occurrences = %d, want 2 (two call sites)", p.Occurrences)
			}
			if !p.Bound {
				t.Error("a query parameter tied to a URL is unbound")
			}
			return
		}
	}
	t.Errorf("status not extracted: %+v", params)
}

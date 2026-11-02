package crawl

import (
	"strings"
	"testing"
)

func TestAnalyzeJSBodyExtractsRoutesParamsAndSecrets(t *testing.T) {
	body := []byte(`
fetch("/api/users?id=1");
const key = "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd";
el.innerHTML = location.hash;
fetch("https://out.example.net/api/leak");
`)
	got := AnalyzeJSBody("https://example.com/app.js", body, []string{"example.com"}, true)
	if len(got.Routes) == 0 {
		t.Errorf("no routes: %+v", got.Routes)
	}
	for _, r := range got.Routes {
		if strings.Contains(r.URL, "out.example.net") {
			t.Errorf("out-of-scope route was kept: %+v", r)
		}
	}
	if len(got.Params) == 0 {
		t.Errorf("no params")
	}
	if len(got.Secrets) == 0 {
		t.Errorf("no secrets")
	}
	foundSink := false
	for _, f := range got.Findings {
		if f.Kind == "dom_sink" {
			foundSink = true
		}
	}
	if !foundSink {
		t.Errorf("no dom_sink finding: %+v", got.Findings)
	}

	// An empty in-scope list drops host-qualified routes.
	empty := AnalyzeJSBody("https://example.com/app.js", body, nil, true)
	for _, r := range empty.Routes {
		if strings.Contains(r.URL, "example.com") {
			t.Errorf("a host route survived an empty scope: %+v", r)
		}
	}
}

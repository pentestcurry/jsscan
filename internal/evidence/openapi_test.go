package evidence

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCollectOpenAPIDiscoversSpecUnderSwaggerUI(t *testing.T) {
	spec := `{
	  "openapi": "3.1.0",
	  "info": {"title": "Example API", "version": "1.0"},
	  "paths": {
	    "/v2/user/profile": {
	      "get": {"summary": "Profile", "operationId": "getProfile"},
	      "post": {"summary": "Update profile", "operationId": "updateProfile"}
	    },
	    "/v2/market/timings/{date}": {
	      "get": {"summary": "Market timings", "operationId": "getTimings"}
	    }
	  }
	}`
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/v2/swagger-ui/index.html", http.StatusFound)
	})
	mux.HandleFunc("/v2/swagger-ui/index.html", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<!doctype html><html><body><div id="swagger-ui"></div><script src="./swagger-initializer.js"></script></body></html>`)
	})
	mux.HandleFunc("/v2/swagger-ui/swagger-initializer.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `window.ui = SwaggerUIBundle({url: "/v2/api-docs"});`)
	})
	mux.HandleFunc("/v2/api-docs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, spec)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := CollectOpenAPI(context.Background(), srv.Client(), srv.URL)
	if len(res.Rows) != 4 {
		t.Fatalf("rows = %d, want 4 (1 spec + 3 operations): %+v", len(res.Rows), res.Rows)
	}
	if res.Rows[0].Kind != "spec" || res.Rows[0].Source != SourceOpenAPI {
		t.Fatalf("first row = %+v, want spec row", res.Rows[0])
	}
	if !strings.Contains(res.Rows[0].Detail, `"openapi"`) {
		t.Fatalf("spec detail is not the raw document: %q", res.Rows[0].Detail)
	}
	got := map[string]bool{}
	for _, row := range res.Rows[1:] {
		got[row.Method+" "+row.Path] = true
	}
	for _, want := range []string{"GET /v2/user/profile", "POST /v2/user/profile", "GET /v2/market/timings/{date}"} {
		if !got[want] {
			t.Errorf("missing %s; got %v", want, got)
		}
	}
	if len(res.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", res.Warnings)
	}
}

func TestCollectOpenAPICollectsMultipleDistinctSpecs(t *testing.T) {
	spec := func(version, path string) string {
		return fmt.Sprintf(`{
		  "openapi": "3.1.0",
		  "info": {"title": "Example %s", "version": "%s"},
		  "paths": {"%s": {"get": {"summary": "op"}}}
		}`, version, version, path)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `<html><script src="/swagger-initializer.js"></script></html>`)
	})
	mux.HandleFunc("/swagger-initializer.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `url: "/v2/api-docs"`)
	})
	mux.HandleFunc("/v2/api-docs", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, spec("v2", "/v2/a"))
	})
	mux.HandleFunc("/v3/api-docs", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, spec("v3", "/v3/b"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := CollectOpenAPI(context.Background(), srv.Client(), srv.URL)
	var specCount, pathCount int
	for _, row := range res.Rows {
		switch row.Kind {
		case "spec":
			specCount++
		case "path":
			pathCount++
		}
	}
	if specCount != 2 || pathCount != 2 {
		t.Fatalf("specs=%d paths=%d, want 2/2: %+v", specCount, pathCount, res.Rows)
	}
}

func TestCollectOpenAPINoSpecIsAWarning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()
	res := CollectOpenAPI(context.Background(), srv.Client(), srv.URL)
	if len(res.Rows) != 0 {
		t.Fatalf("rows = %d, want 0", len(res.Rows))
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "no spec found") {
		t.Fatalf("warnings = %v, want no-spec warning", res.Warnings)
	}
}

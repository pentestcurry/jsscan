package evidence

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCollectWaybackFiltersStaticAndDedupesPaths(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("url"); got != "api.example.com/*" {
			t.Errorf("url query = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[
		  ["original","statuscode","mimetype"],
		  ["https://api.example.com/app.js","200","application/javascript"],
		  ["https://api.example.com/v2/user","200","application/json"],
		  ["https://api.example.com/v2/user?x=1","200","application/json"],
		  ["https://api.example.com/v2/order","401","application/json"],
		  ["https://api.example.com/static/logo.png","200","image/png"]
		]`)
	}))
	defer srv.Close()

	old := waybackCDXURL
	waybackCDXURL = srv.URL
	defer func() { waybackCDXURL = old }()

	res := CollectWayback(context.Background(), srv.Client(), []string{"api.example.com"}, WaybackOptions{
		Limit: 100,
		Delay: time.Millisecond,
	})
	if len(res.Rows) != 2 {
		t.Fatalf("rows = %d, want 2: %+v", len(res.Rows), res.Rows)
	}
	got := map[string]int{}
	for _, row := range res.Rows {
		got[row.Path] = row.StatusCode
	}
	if got["/v2/user"] != 200 || got["/v2/order"] != 401 {
		t.Fatalf("paths = %+v, want /v2/user=200 and /v2/order=401", got)
	}
	for _, row := range res.Rows {
		if row.Source != SourceWayback || row.Kind != "url" {
			t.Errorf("row = %+v", row)
		}
	}
}

func TestWaybackPathRejectsArchiveNoise(t *testing.T) {
	bad := []string{
		"https://api.example.com/v2/order/details%20API%20throws%20error",
		"https://api.example.com/v2/portfolio/short-term-positions%27;",
		"https://api.example.com/index/login%5C",
		"https://api.example.com/app.js",
		"https://api.example.com/",
	}
	for _, raw := range bad {
		if path, ok := waybackPath(raw); ok {
			t.Errorf("waybackPath(%q) = %q, true; want rejected", raw, path)
		}
	}
	good := map[string]string{
		"https://api.example.com/v2/user/":                     "/v2/user",
		"https://api.example.com/v2/market/timings/2026-02-01": "/v2/market/timings/2026-02-01",
		"https://api.example.com/v3/api-docs":                  "/v3/api-docs",
	}
	for raw, want := range good {
		got, ok := waybackPath(raw)
		if !ok || got != want {
			t.Errorf("waybackPath(%q) = %q, %v; want %q, true", raw, got, ok, want)
		}
	}
}

func TestStaticPath(t *testing.T) {
	for _, p := range []string{"/app.js", "/main~abc.js", "/static/x.css", "/img/a.png", "/assets/x.woff2"} {
		if !staticPath(p) {
			t.Errorf("staticPath(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"/v2/user", "/api/orders", "/historical/NSE_EQ/X/15", "/v2/api-docs"} {
		if staticPath(p) {
			t.Errorf("staticPath(%q) = true, want false", p)
		}
	}
}

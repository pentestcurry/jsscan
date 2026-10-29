package crawl

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizeURLStripsTrackingAndFragment(t *testing.T) {
	got := NormalizeURL("https://Example.COM/path?utm_source=x&id=1&fbclid=abc#frag")
	if got != "https://example.com/path?id=1" {
		t.Fatalf("got %q", got)
	}
	a := NormalizeURL("http://example.com/a")
	b := NormalizeURL("https://example.com/a")
	if a != b {
		t.Fatalf("scheme-normalized keys differ: %q vs %q", a, b)
	}
}

func TestIsJunkAndPriority(t *testing.T) {
	if !isJunkPath("/static/logo.png") {
		t.Fatal("png should be junk")
	}
	if !isJunkPath("/auth/logout") {
		t.Fatal("logout should be junk")
	}
	if isJunkPath("/app/main.js") {
		t.Fatal("js should not be junk")
	}
	if priorityOf("https://x/robots.txt") >= priorityOf("https://x/page") {
		t.Fatal("robots should outrank page")
	}
	if priorityOf("https://x/api/v1") >= priorityOf("https://x/about") {
		t.Fatal("api should outrank about")
	}
}

func TestExtractHTMLLinksAndScripts(t *testing.T) {
	base, _ := http.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	html := `<html><title>Hi</title>
<a href="/about">About</a>
<a href="https://cdn.example.com/x.js">ext</a>
<form action="/search"></form>
<script src="/static/app.js"></script>
<img src="/logo.png">
</html>`
	ex := extractHTML(base.URL, html)
	if ex.Title != "Hi" {
		t.Fatalf("title=%q", ex.Title)
	}
	joined := strings.Join(ex.Links, " ")
	if !strings.Contains(joined, "https://app.example.com/about") {
		t.Fatalf("links=%v", ex.Links)
	}
	if !strings.Contains(joined, "https://app.example.com/search") {
		t.Fatalf("form missing: %v", ex.Links)
	}
	if len(ex.Scripts) < 1 || !strings.Contains(ex.Scripts[0], "app.js") {
		t.Fatalf("scripts=%v", ex.Scripts)
	}
}

func TestCrawlMildCapsDepth(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><title>Home</title>
<a href="/a">A</a><script src="/app.js"></script></html>`))
	})
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><a href="/b">B</a></html>`))
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html>deep</html>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`console.log(1)`))
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	u := srv.URL
	host := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	scheme := "http"
	if strings.HasPrefix(u, "https://") {
		scheme = "https"
	}

	res, err := Crawl(t.Context(), []SeedHost{{Host: host, Scheme: scheme}}, Options{
		Mode:         ModeMild,
		Concurrency:  4,
		PerHostDelay: 1,
		Transport:    srv.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]bool{}
	for _, r := range res.URLs {
		paths[r.URL] = true
	}
	home := scheme + "://" + host + "/"
	a := scheme + "://" + host + "/a"
	b := scheme + "://" + host + "/b"
	js := scheme + "://" + host + "/app.js"
	if !paths[home] && !hasSuffixPath(res.URLs, "/") {
		t.Fatalf("missing home: %+v", res.URLs)
	}
	if !hasSuffixPath(res.URLs, "/a") {
		t.Fatalf("mild should reach /a: %+v", urlsOf(res))
	}
	if hasSuffixPath(res.URLs, "/b") {
		t.Fatalf("mild must not reach /b: %+v", urlsOf(res))
	}
	if !hasSuffixPath(res.URLs, "/app.js") {
		t.Fatalf("should fetch js: %+v", urlsOf(res))
	}
	_ = a
	_ = b
	_ = js
	if res.Counts["js"] < 1 {
		t.Fatalf("counts=%v", res.Counts)
	}
}

func TestCrawlMaxFollowsDeep(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><a href="/a">A</a></html>`))
	})
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><a href="/b">B</a></html>`))
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html>ok</html>`))
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	res, err := Crawl(t.Context(), []SeedHost{{Host: host, Scheme: "http"}}, Options{
		Mode:         ModeMax,
		Concurrency:  4,
		PerHostDelay: 1,
		Transport:    srv.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasSuffixPath(res.URLs, "/b") {
		t.Fatalf("max should reach /b: %+v", urlsOf(res))
	}
}

func hasSuffixPath(recs []URLRecord, suffix string) bool {
	for _, r := range recs {
		if strings.HasSuffix(r.URL, suffix) {
			return true
		}
	}
	return false
}

func urlsOf(res *Result) []string {
	out := make([]string, 0, len(res.URLs))
	for _, r := range res.URLs {
		out = append(out, r.URL)
	}
	return out
}

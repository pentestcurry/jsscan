package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"jsscan/internal/secrets"
)

func TestCrawlScansDataFilesAndInlineScripts(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><title>Home</title>
<a href="/config.json">cfg</a>
<script>const k="sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUAA";</script>
</html>`))
	})
	mux.HandleFunc("/config.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"token":"sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	host := srv.Listener.Addr().String()
	var mu sync.Mutex
	types := map[string]bool{}
	res, err := Crawl(context.Background(), []SeedHost{{Host: host, Scheme: "http"}}, Options{
		Mode:         ModeMax,
		Concurrency:  2,
		PerHostDelay: 1,
		Transport:    srv.Client().Transport,
		OnSecrets: func(src string, found []secrets.Secret) {
			mu.Lock()
			defer mu.Unlock()
			for _, s := range found {
				types[s.Type] = true
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !types["anthropic_api_key"] {
		t.Errorf("inline-script secret not found; got %v (urls=%d)", types, len(res.URLs))
	}
	if !types["openai_api_key"] {
		t.Errorf("data-file secret not found; got %v", types)
	}
}

func TestVerifyRoutesRejectsSoft404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>not found</body></html>"))
	}))
	defer srv.Close()

	host := srv.Listener.Addr().String()
	rv := NewRouteVerifier(Options{AllowedHosts: []string{host}}, srv.Client())
	routes := []URLRecord{{
		Host:       host,
		URL:        "http://" + host + "/api/secret",
		Kind:       "route",
		Source:     "http://" + host + "/",
		Unverified: true,
	}}
	verified, _ := rv.VerifyRoutes(context.Background(), routes)
	if len(verified) != 0 {
		t.Fatalf("soft-404 shell should not verify, got %+v", verified)
	}
}

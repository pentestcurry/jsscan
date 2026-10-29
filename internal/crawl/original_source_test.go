package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"jsscan/internal/secrets"
)

// originalSourceURL maps a source name to the file it came from.
func TestOriginalSourceURL(t *testing.T) {
	cases := []struct {
		mapURL string
		name   string
		want   string
	}{
		// a path relative to the map
		{"https://app.test/assets/app.js.map", "../src/api/client.ts",
			"https://app.test/src/api/client.ts"},
		// an absolute path
		{"https://app.test/assets/app.js.map", "/src/main.ts",
			"https://app.test/src/main.ts"},
		// a bundler's own scheme: the namespace is the bundle's, not a host
		{"https://app.test/assets/app.js.map", "webpack://app/./src/api/client.ts",
			"https://app.test/assets/src/api/client.ts"},
		// a name that points off the host is not used: a finding must never
		// point at another host
		{"https://app.test/assets/app.js.map", "https://cdn.elsewhere/x.js",
			"https://app.test/assets/app.js.map"},
		// no name at all
		{"https://app.test/assets/app.js.map", "",
			"https://app.test/assets/app.js.map"},
	}
	for _, tc := range cases {
		got := originalSourceURL(tc.mapURL, tc.name)
		if got != tc.want {
			t.Errorf("originalSourceURL(%q, %q) = %q, want %q", tc.mapURL, tc.name, got, tc.want)
		}
	}
}

// The embedded original source is scanned, and the finding carries the file
// the code came from — not the map the bytes travelled in.
func TestSourceMapFindingsCarryTheOriginalFile(t *testing.T) {
	const pat = "CFPAT-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("//# sourceMappingURL=app.js.map\n"))
	})
	mux.HandleFunc("/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":3,"file":"app.js",` +
			`"sources":["webpack://app/./src/api/client.ts"],` +
			`"sourcesContent":["const API_KEY = \"` + pat + `\";"]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	host := srv.Listener.Addr().String()
	var mu sync.Mutex
	var sources []string
	_, err := Crawl(context.Background(), []SeedHost{{Host: host, Scheme: "http"}}, Options{
		Mode:         ModeMax,
		Concurrency:  2,
		PerHostDelay: 1,
		Transport:    srv.Client().Transport,
		OnSecrets: func(src string, found []secrets.Secret) {
			mu.Lock()
			defer mu.Unlock()
			for _, s := range found {
				if s.Value == pat {
					sources = append(sources, src)
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sources) == 0 {
		t.Fatal("the embedded source's secret was never found")
	}
	for _, src := range sources {
		if strings.HasSuffix(src, ".map") {
			t.Errorf("the finding is attributed to the map: %s", src)
		}
		if !strings.Contains(src, "src/api/client.ts") {
			t.Errorf("the finding is not attributed to the original file: %s", src)
		}
	}
}

package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestFingerprintHost(t *testing.T) {
	cases := []struct {
		name    string
		headers http.Header
		body    string
		want    []string
	}{
		{"plain", nil, "<html><body>hello</body></html>", nil},
		{"spring body", nil, "<html>Whitelabel Error Page</html>", []string{"spring"}},
		{"spring header", http.Header{"X-Application-Context": {"app:prod"}}, "", []string{"spring"}},
		{"next", nil, `<script id="__NEXT_DATA__"></script>`, []string{"frontend"}},
		{"vite", nil, `<script src="/@vite/client"></script>`, []string{"frontend", "devserver"}},
		{"nuxt", nil, `<script>window.__NUXT__={}</script>`, []string{"frontend"}},
		{"angular", nil, `<app-root ng-version="17.0.0"></app-root>`, []string{"frontend"}},
		{"github", http.Header{"Server": {"GitHub.com"}}, "", []string{"git"}},
		{"directory listing", nil, "<title>Index of /</title>", []string{"devserver"}},
		{"graphql mention", nil, `<script>const gql = "/graphql"</script>`, []string{"graphql"}},
		{"ci header", http.Header{"X-Github-Actions": {"run"}}, "", []string{"ci"}},
		{"nextjs manifest", nil, `/_next/static/chunks/main.js`, []string{"frontend", "nextjs"}},
	}
	for _, tc := range cases {
		got := fingerprintHost(tc.headers, tc.body)
		for _, want := range tc.want {
			if !got[want] {
				t.Errorf("%s: missing fingerprint %q in %v", tc.name, want, got)
			}
		}
		if len(tc.want) == 0 && len(got) != 0 {
			t.Errorf("%s: unexpected fingerprints %v", tc.name, got)
		}
	}
}

func TestConfigProbeExtraPaths(t *testing.T) {
	if got := configProbeExtraPaths(nil, "<html>plain</html>"); len(got) != 0 {
		t.Errorf("a plain host got conditional paths: %v", got)
	}
	spring := configProbeExtraPaths(nil, "Whitelabel Error Page")
	if !containsPath(spring, "/actuator/env") {
		t.Errorf("spring host did not get /actuator/env: %v", spring)
	}
	if containsPath(spring, "/.git/config") {
		t.Errorf("spring host got git paths: %v", spring)
	}
	frontend := configProbeExtraPaths(nil, "__NEXT_DATA__")
	if !containsPath(frontend, "/.env.bak") || !containsPath(frontend, "/vite.config.js") {
		t.Errorf("next host did not get the frontend backup set: %v", frontend)
	}
	git := configProbeExtraPaths(http.Header{"Server": {"GitHub.com"}}, "")
	if !containsPath(git, "/.git/config") {
		t.Errorf("github host did not get the git set: %v", git)
	}
	gql := configProbeExtraPaths(nil, "graphql")
	if !containsPath(gql, "/api/graphql") {
		t.Errorf("graphql host did not get the graphw00f set: %v", gql)
	}
	if containsPath(gql, "/graphql") {
		t.Errorf("a base path was repeated in the extra set: %v", gql)
	}
	// The CI set is gated on a CI fingerprint: a plain host must not pay for
	// pipeline files, and a GitHub-Actions host must get them.
	plain := configProbeExtraPaths(nil, "<html>plain</html>")
	for _, p := range []string{"/Jenkinsfile", "/.gitlab-ci.yml", "/Makefile"} {
		if containsPath(plain, p) {
			t.Errorf("plain host got CI path %q: %v", p, plain)
		}
	}
	ci := configProbeExtraPaths(http.Header{"X-Github-Actions": {"run"}}, "")
	for _, p := range []string{"/Jenkinsfile", "/.gitlab-ci.yml", "/Makefile", "/.github/workflows/deploy.yml"} {
		if !containsPath(ci, p) {
			t.Errorf("CI host did not get %q: %v", p, ci)
		}
	}
	// The Next.js set is gated on the framework fingerprint.
	next := configProbeExtraPaths(nil, "__NEXT_DATA__")
	for _, p := range []string{"/.next/BUILD_ID", "/.next/server/app-paths-manifest.json"} {
		if !containsPath(next, p) {
			t.Errorf("next host did not get %q: %v", p, next)
		}
	}
	if containsPath(plain, "/.next/BUILD_ID") {
		t.Error("a non-next host got nextjs paths")
	}
	// The devserver set carries the credential-bearing dotfiles and dumps.
	dev := configProbeExtraPaths(nil, "index of /")
	for _, p := range []string{"/.env.backup", "/.git-credentials", "/backup.sql", "/.aws/config", "/docker-compose.override.yml"} {
		if !containsPath(dev, p) {
			t.Errorf("devserver host did not get %q: %v", p, dev)
		}
	}
	// The agentic files are static base paths: nothing links to them, so no
	// fingerprint can select them.
	for _, p := range []string{
		"/.well-known/ai-catalog.json", "/mcp/server-cards.json", "/agent-card.json",
		"/oauth-protected-resource", "/llms.txt", "/.well-known/ai-plugin.json",
	} {
		if !containsPath(configProbePaths, p) {
			t.Errorf("agentic path %q missing from the base list", p)
		}
	}
	// No base path is repeated in the extras.
	for _, p := range spring {
		for _, b := range configProbePaths {
			if p == b {
				t.Errorf("extra path %q duplicates the base list", p)
			}
		}
	}
}

func containsPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

// TestConfigProbeFingerprintSchedulesExtras pins the integration: a Spring root
// adds the actuator set after the root response, while a plain host stays on the
// base list.
func TestConfigProbeFingerprintSchedulesExtras(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = true
		mu.Unlock()
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><body>Whitelabel Error Page</body></html>"))
		case "/actuator/env":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"a":"b"}`))
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := Crawl(context.Background(), []SeedHost{{Host: srv.Listener.Addr().String(), Scheme: "http"}}, Options{
		Mode:         ModeMild,
		Concurrency:  2,
		PerHostDelay: time.Nanosecond,
		Transport:    srv.Client().Transport,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	mu.Lock()
	hit := seen["/actuator/env"]
	mu.Unlock()
	if !hit {
		t.Fatalf("the spring fingerprint did not schedule /actuator/env (counts=%v)", res.Counts)
	}
	springCount := 0
	for _, s := range configProbeSets {
		if s.name == "spring" {
			springCount = len(s.paths)
		}
	}
	want := len(configProbePaths) + springCount
	if got := res.Counts["config_probe"]; got != want {
		t.Errorf("config_probe = %d, want %d (base + spring)", got, want)
	}
	if got := res.Counts["config_hit"]; got < 1 {
		t.Errorf("config_hit = %d, want at least 1 (the actuator response)", got)
	}
}

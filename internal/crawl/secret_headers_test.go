package crawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"jsscan/internal/secrets"
)

// A credential in a response header is a credential: an API key echoed back, a
// token in a header, a service account id. The header block is scanned with
// the typed detectors only — the entropy family would turn every session id
// into a finding.
func TestResponseHeadersAreScannedForSecrets(t *testing.T) {
	const planted = "AKIATN7ZQ4RD8VXP1KMB"
	// A key-shaped value in a cookie. When the crawl carries the operator's
	// own credentials the session that comes back is the operator's, and the
	// operator's credentials do not travel into the store.
	const inCookie = "AKIA2ZQ8KQ1MNBXPTJ45"

	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, "User-agent: *\nAllow: /\n")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Api-Key", planted)
		w.Header().Set("Set-Cookie", "session="+inCookie+"; Path=/")
		_, _ = fmt.Fprint(w, `<html><body>ok</body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	host := srv.Listener.Addr().String()
	var mu sync.Mutex
	found := map[string]bool{}
	_, err := Crawl(context.Background(), []SeedHost{{Host: host, Scheme: "http"}}, Options{
		Mode:         ModeMild,
		Concurrency:  2,
		PerHostDelay: 1,
		Transport:    srv.Client().Transport,
		OnSecrets: func(src string, got []secrets.Secret) {
			mu.Lock()
			defer mu.Unlock()
			for _, s := range got {
				found[s.Value] = true
			}
		},
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !found[planted] {
		t.Errorf("the key in the response header was not reported")
	}
	if found[inCookie] {
		t.Errorf("the key in a Set-Cookie was reported; the operator's own session does not travel into the store")
	}
}

// The header block leaves the cookies out and keeps everything else.
func TestHeaderBlockExcludesCookies(t *testing.T) {
	h := http.Header{}
	h.Set("X-Api-Key", "AKIATN7ZQ4RD8VXP1KMB")
	h.Set("Cookie", "session=abc")
	h.Set("Set-Cookie", "session=def")

	block := string(headerBlock(h))
	if indexOfStr(block, "X-Api-Key") < 0 {
		t.Errorf("the header block lost a header: %q", block)
	}
	if indexOfStr(block, "session=") >= 0 {
		t.Errorf("the header block kept a cookie: %q", block)
	}
}

func indexOfStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

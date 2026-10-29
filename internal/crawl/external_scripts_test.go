package crawl

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"jsscan/internal/secrets"
)

const offHostKey = "Zq7Wm3Rt9Yp2Ld6Nv4Hx8Bs1"

// The two names the routing transport serves. sameHost compares hostnames only, so two httptest
// servers on 127.0.0.1 with different ports count as ONE host — the off-host path would never be
// exercised, and the script would simply be crawled as a same-host script.
const (
	targetHost = "target.test"
	cdnHost    = "cdn.test"
)

// routingTransport sends targetHost to the page server and cdnHost to the CDN.
func routingTransport(page, cdn *httptest.Server) *http.Transport {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if host == cdnHost {
				return dialer.DialContext(ctx, network, cdn.Listener.Addr().String())
			}
			return dialer.DialContext(ctx, network, page.Listener.Addr().String())
		},
	}
}

// externalScriptServers returns a page host whose markup references a script on another host,
// that other host, and a transport that can reach both. Discovery records the off-host URL as a
// candidate but never fetches it, because a page-controlled URL must not be able to send the
// crawler to a host of the page's choosing.
func externalScriptServers(t *testing.T) (*httptest.Server, *httptest.Server, *http.Transport) {
	t.Helper()
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = fmt.Fprint(w, `var vendorKey="`+offHostKey+`";`)
	}))
	t.Cleanup(cdn.Close)
	cdnURL := "http://" + cdnHost + ":" + strconv.Itoa(cdn.Listener.Addr().(*net.TCPAddr).Port)

	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprint(w, "User-agent: *\nAllow: /\n")
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, `<html><body><script src="%s/vendor.js"></script></body></html>`, cdnURL)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(page.Close)
	return page, cdn, routingTransport(page, cdn)
}

func crawlForExternalScripts(t *testing.T, page *httptest.Server, transport *http.Transport, fetch bool) (map[string]bool, *Result) {
	t.Helper()
	seed := targetHost + ":" + strconv.Itoa(page.Listener.Addr().(*net.TCPAddr).Port)
	var mu sync.Mutex
	found := map[string]bool{}
	res, err := Crawl(context.Background(), []SeedHost{{Host: seed, Scheme: "http"}}, Options{
		Mode:                 ModeMild,
		Concurrency:          2,
		PerHostDelay:         1,
		Transport:            transport,
		FetchExternalScripts: fetch,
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
	return found, res
}

// Off by default: the candidate is recorded, and the other host is left alone.
func TestExternalScriptsAreNotFetchedByDefault(t *testing.T) {
	page, _, transport := externalScriptServers(t)

	found, res := crawlForExternalScripts(t, page, transport, false)
	if found[offHostKey] {
		t.Fatal("off-host script was fetched without FetchExternalScripts")
	}
	var candidates int
	for _, u := range res.URLs {
		if u.Source == "external-script" {
			candidates++
		}
	}
	if candidates != 1 {
		t.Errorf("external-script candidates = %d, want the one recorded URL", candidates)
	}
}

// Enabled, the same crawl reaches the off-host vendor bundle — which is where third-party keys
// actually live, since nobody vendors a CDN script into their own repo.
func TestExternalScriptsAreFetchedWhenEnabled(t *testing.T) {
	page, _, transport := externalScriptServers(t)

	found, res := crawlForExternalScripts(t, page, transport, true)
	if !found[offHostKey] {
		t.Fatalf("key inside the off-host script not reported (counts=%v warnings=%v)", res.Counts, res.Warnings)
	}
	if got := res.Counts["external_script"]; got != 1 {
		t.Errorf("external_script = %d, want 1", got)
	}
}

// The pass is bounded: a page referencing hundreds of third-party scripts cannot turn into
// hundreds of extra requests.
func TestExternalScriptPassIsBounded(t *testing.T) {
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = fmt.Fprint(w, `var a=1;`)
	}))
	defer cdn.Close()
	cdnURL := "http://" + cdnHost + ":" + strconv.Itoa(cdn.Listener.Addr().(*net.TCPAddr).Port)

	var tags strings.Builder
	for i := 0; i < maxExternalScripts+10; i++ {
		fmt.Fprintf(&tags, `<script src="%s/v%d.js"></script>`, cdnURL, i)
	}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprint(w, "User-agent: *\nAllow: /\n")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body>%s</body></html>`, tags.String())
	}))
	defer page.Close()

	_, res := crawlForExternalScripts(t, page, routingTransport(page, cdn), true)

	var candidates int
	for _, u := range res.URLs {
		if u.Source == "external-script" {
			candidates++
		}
	}
	if got := res.Counts["external_script"]; got != maxExternalScripts {
		t.Errorf("external_script = %d, want the cap of %d (candidates recorded=%d, counts=%v, warnings=%v)",
			got, maxExternalScripts, candidates, res.Counts, res.Warnings)
	}
}

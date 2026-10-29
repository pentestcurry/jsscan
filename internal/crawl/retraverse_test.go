package crawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"

	"jsscan/internal/secrets"
)

const (
	deployedKeyA = "aB3xK9mQ7pR2wT8zL4vN6sY1"
	deployedKeyB = "Qm8Zr2Vt5Xc9Np3Ld7Hb4Ky6"
)

// deployableTarget is a host whose files can be replaced between crawls, which is the only way to
// test a re-crawl: the whole question is whether a second run notices what a deploy changed.
type deployableTarget struct {
	mu    sync.Mutex
	files map[string]deployedFile
	srv   *httptest.Server
}

type deployedFile struct{ ct, body string }

func newDeployableTarget(t *testing.T) *deployableTarget {
	t.Helper()
	d := &deployableTarget{files: map[string]deployedFile{}}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		f, ok := d.files[r.URL.Path]
		d.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", f.ct)
		_, _ = fmt.Fprint(w, f.body)
	}))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *deployableTarget) deploy(path, ct, body string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.files[path] = deployedFile{ct: ct, body: body}
}

type crawlRun struct {
	values  map[string]bool
	sources map[string]bool
	history map[string]string
	res     *Result
}

// targetHistory is how a run is told what the scan already crawled: as hashes (a re-crawl) or as
// a refusal list (a resume).
type targetHistory struct {
	seen map[string]string
	skip []string
}

// runTarget crawls the target once and returns what was reported plus the history a following run
// would be given.
func runTarget(t *testing.T, target *deployableTarget, hist targetHistory) crawlRun {
	t.Helper()
	var mu sync.Mutex
	run := crawlRun{values: map[string]bool{}, sources: map[string]bool{}, history: map[string]string{}}
	res, err := Crawl(context.Background(), []SeedHost{{Host: target.srv.Listener.Addr().String(), Scheme: "http"}}, Options{
		Mode:         ModeMild,
		Concurrency:  2,
		PerHostDelay: 1,
		Transport:    target.srv.Client().Transport,
		SeenHashes:   hist.seen,
		SkipURLs:     hist.skip,
		OnSecrets: func(src string, got []secrets.Secret) {
			mu.Lock()
			defer mu.Unlock()
			run.sources[src] = true
			for _, s := range got {
				run.values[s.Value] = true
			}
		},
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	run.res = res
	for _, u := range res.URLs {
		if u.BodyHash != "" {
			run.history[NormalizeURL(u.URL)] = u.BodyHash
		}
	}
	return run
}

// skipList turns a history into the refusal list a resume is given.
func skipList(history map[string]string) []string {
	out := make([]string, 0, len(history))
	for u := range history {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// The bug this stage exists for: a re-crawl refused its own entry points, so the root page was
// never re-read, so a newly deployed script was never discovered. The scan reported success with
// nothing new in it.
func TestReCrawlDiscoversNewlyDeployedScript(t *testing.T) {
	target := newDeployableTarget(t)
	target.deploy("/", "text/html", `<html><body><script src="/app.js"></script></body></html>`)
	target.deploy("/app.js", "application/javascript", `var a=1;var k="`+deployedKeyA+`";`)

	first := runTarget(t, target, targetHistory{})
	if !first.values[deployedKeyA] {
		t.Fatalf("the first crawl never found the key in its own script: counts=%v", first.res.Counts)
	}

	// A deploy: the page references an extra bundle. The old bundle is untouched.
	target.deploy("/", "text/html", `<html><body><script src="/app.js"></script><script src="/app2.js"></script></body></html>`)
	target.deploy("/app2.js", "application/javascript", `var b=2;var k="`+deployedKeyB+`";`)

	second := runTarget(t, target, targetHistory{seen: first.history})
	if !second.values[deployedKeyB] {
		t.Fatalf("newly deployed script not discovered or not analysed on a re-crawl: counts=%v warnings=%v",
			second.res.Counts, second.res.Warnings)
	}
	if got := second.res.Counts["re_traversed"]; got < 2 {
		t.Errorf("re_traversed = %d, want the root and the unchanged script re-fetched", got)
	}
	if second.res.Counts["rescanned"] == 0 {
		t.Errorf("the changed root page should count as rescanned: counts=%v", second.res.Counts)
	}
	// The unchanged bundle was re-fetched but must not have been analysed a second time.
	if second.sources[normalizedURL(target, "/app.js")] {
		t.Errorf("an unchanged body was analysed again: sources=%v", second.sources)
	}
}

// A body can change behind a URL that does not. A crawl that decides what to re-read by URL alone
// cannot see this, which is why the decision is made on the hash of what actually came back.
func TestReTraverseReAnalysesChangedBodyAtUnchangedURL(t *testing.T) {
	target := newDeployableTarget(t)
	target.deploy("/", "text/html", `<html><body><script src="/app.js"></script></body></html>`)
	target.deploy("/app.js", "application/javascript", `var k="`+deployedKeyA+`";`)

	first := runTarget(t, target, targetHistory{})
	if !first.values[deployedKeyA] {
		t.Fatal("the first crawl never found the key in its own script")
	}

	// Same URL, same page, new content — a redeploy that did not bust the cache.
	target.deploy("/app.js", "application/javascript", `var k="`+deployedKeyB+`";`)

	second := runTarget(t, target, targetHistory{seen: first.history})
	if !second.values[deployedKeyB] {
		t.Fatalf("a body replaced behind an unchanged URL was not re-analysed: counts=%v", second.res.Counts)
	}
	if got := second.res.Counts["rescanned"]; got < 1 {
		t.Errorf("rescanned = %d, want the changed script counted", got)
	}
}

// The other half of the claim: re-traversal is not re-scanning. An unchanged body is fetched, its
// row refreshed, and its links still followed — but nothing is extracted from it again.
func TestReTraverseDoesNotReAnalyseUnchangedBodies(t *testing.T) {
	target := newDeployableTarget(t)
	target.deploy("/", "text/html", `<html><body><script src="/app.js"></script></body></html>`)
	target.deploy("/app.js", "application/javascript", `var k="`+deployedKeyA+`";`)

	first := runTarget(t, target, targetHistory{})
	if !first.values[deployedKeyA] {
		t.Fatal("the first crawl never found the key in its own script")
	}

	second := runTarget(t, target, targetHistory{seen: first.history})
	if got := second.res.Counts["rescanned"]; got != 0 {
		t.Errorf("rescanned = %d, want 0 when nothing changed: counts=%v", got, second.res.Counts)
	}
	if got := second.res.Counts["re_traversed"]; got < 2 {
		t.Errorf("re_traversed = %d, want the known URLs re-fetched", got)
	}
	if len(second.sources) != 0 {
		t.Errorf("unchanged bodies were analysed again: %v", second.sources)
	}
}

func normalizedURL(target *deployableTarget, path string) string {
	return NormalizeURL("http://" + target.srv.Listener.Addr().String() + path)
}

// The behaviour this stage replaced, pinned so it cannot come back unnoticed: given the same
// history as a refusal list, the crawl refuses its own entry points, fetches nothing at all, and
// still reports success. A resume wants exactly this (those URLs were fetched moments ago in the
// same run); a re-crawl must never be handed its history this way.
func TestResumeSemanticsStillRefuseKnownURLs(t *testing.T) {
	target := newDeployableTarget(t)
	target.deploy("/", "text/html", `<html><body><script src="/app.js"></script></body></html>`)
	target.deploy("/app.js", "application/javascript", `var k="`+deployedKeyA+`";`)

	first := runTarget(t, target, targetHistory{})
	if !first.values[deployedKeyA] {
		t.Fatal("the first crawl never found the key in its own script")
	}

	target.deploy("/", "text/html", `<html><body><script src="/app.js"></script><script src="/app2.js"></script></body></html>`)
	target.deploy("/app2.js", "application/javascript", `var k="`+deployedKeyB+`";`)

	resumed := runTarget(t, target, targetHistory{skip: skipList(first.history)})
	if resumed.values[deployedKeyB] {
		t.Error("a resume re-fetched what it was told to skip")
	}
	if got := resumed.res.Counts["urls"]; got != 0 {
		t.Errorf("urls = %d, want 0 when every known URL is refused", got)
	}
	if resumed.res.Counts["re_traversed"] != 0 {
		t.Errorf("a resume must not report re-traversal: counts=%v", resumed.res.Counts)
	}
}

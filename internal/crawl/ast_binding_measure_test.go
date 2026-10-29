//go:build cgo

package crawl

import (
	"os"
	"path/filepath"
	"testing"
)

// The binding rate on real bundles, when they are there.
//
// This is the measurement the AST pass exists to move: a parameter with no
// verb and no endpoint cannot be replayed and cannot be triaged. The bundles
// it reads are the archived ones fetched during the research; the test skips
// when they are not present, so it never fails a build.
func TestASTBindingRateOnRealBundles(t *testing.T) {
	dir := os.Getenv("JSSCAN_BUNDLE_DIR")
	if dir == "" {
		dir = "/tmp/bundles"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("no bundle sample at %s: %v", dir, err)
	}
	total, bound, files := 0, 0, 0
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".js" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || len(body) == 0 {
			continue
		}
		files++
		query, bodyParams, _ := paramsFromAST(newJSFile(body), "https://example.com/bundle.js")
		for _, p := range append(query, bodyParams...) {
			total++
			if p.Method != "" && p.Endpoint != "" {
				bound++
			}
		}
	}
	if files == 0 {
		t.Skipf("no bundles in %s", dir)
	}
	pct := 0
	if total > 0 {
		pct = bound * 100 / total
	}
	t.Logf("bundles=%d parameters=%d bound=%d (%d%%)", files, total, bound, pct)
}

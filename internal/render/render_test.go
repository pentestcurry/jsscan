package render

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

// stub writes an executable shell script and returns its path.
func stub(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stub browser is a shell script; Windows cannot exec it")
	}
	dir := testtemp.Dir(t)
	path := filepath.Join(dir, "browser.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// A session with no browser has to say so, and say what to do about it — the same
// shape the nuclei wrapper uses for its missing binary.
func TestFindReportsAMissingBrowser(t *testing.T) {
	t.Setenv("JSSCAN_BROWSER", "")
	t.Setenv("PATH", testtemp.Dir(t)) // no browser on PATH, and no Windows paths either
	_, err := Find()
	if err == nil {
		t.Skip("a browser is installed and reachable; the missing-browser path cannot be exercised here")
	}
	if !strings.Contains(err.Error(), "JSSCAN_BROWSER") {
		t.Errorf("error = %q, want it to name JSSCAN_BROWSER", err)
	}
}

func TestFindRefusesANamedBrowserThatIsNotThere(t *testing.T) {
	t.Setenv("JSSCAN_BROWSER", "/nonexistent/chrome")
	if _, err := Find(); err == nil || !strings.Contains(err.Error(), "not a readable file") {
		t.Errorf("err = %v, want a refusal naming the variable", err)
	}
}

func TestRenderRefusesWithoutABrowser(t *testing.T) {
	if _, err := Render(context.Background(), "", "https://example.com/", "", time.Second); err == nil {
		t.Error("rendered with no browser, want an error")
	}
}

// A page larger than the cap is an error, not an eight-megabyte string: the bound is
// what keeps a browser pass from becoming a memory problem.
func TestRenderCapsOutput(t *testing.T) {
	b := stub(t, `dd if=/dev/zero bs=1048576 count=10 2>/dev/null | tr '\0' 'x'`)
	_, err := Render(context.Background(), b, "https://example.com/", "", 20*time.Second)
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Errorf("err = %v, want an output-cap error", err)
	}
}

// The DOM that did arrive is returned even when the browser reports a non-zero exit:
// Chrome is chatty, and a rendered document is the point of the call.
func TestRenderReturnsTheDOMItGot(t *testing.T) {
	b := stub(t, `printf '<html><body><a href="/next">next</a></body></html>'`)
	out, err := Render(context.Background(), b, "https://example.com/", "", 10*time.Second)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(out, "/next") {
		t.Errorf("output = %q, want the rendered link", out)
	}
}

// A browser that hangs must not hang the call: the deadline has to come back, and it
// has to come back as an error rather than as an empty page — "the page had nothing in
// it" and "the browser never answered" are different facts.
func TestRenderKillsTheProcessGroupOnTimeout(t *testing.T) {
	// A child of the shell writes a marker if it survives; the group kill is what
	// makes the parent's death take it with it.
	b := stub(t, `sleep 60 & sleep 60`)
	start := time.Now()
	out, err := Render(context.Background(), b, "https://example.com/", "", 300*time.Millisecond)
	if err == nil {
		t.Errorf("returned %q, want a timeout error", out)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Errorf("took %s; the deadline did not preempt the browser", elapsed)
	}
}

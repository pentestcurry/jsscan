// Package render turns a page into the DOM a browser builds, out of process.
//
// A headless browser is a different attack surface from an HTTP client: it runs the
// target's own code, it fetches the subresources that code asks for, and it cannot be
// given the crawl's netguard dialer. So it runs as a child process, behind an operator
// action, with its own bounded output and its own process-group kill.
package render

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// MaxDOMBytes bounds what one render may return. A page that renders more than this
// is not a page a route listing can use, and holding it in memory is how a browser
// pass becomes a memory problem.
const MaxDOMBytes = 8 << 20

// DefaultTimeout is the per-URL budget. A page that has not settled by then is still
// worth the DOM it produced, so the caller keeps whatever arrived before the deadline.
const DefaultTimeout = 20 * time.Second

// Find locates a headless browser. JSSCAN_BROWSER wins, so an operator names the
// binary explicitly; otherwise the usual names are tried, then the Windows install
// paths a WSL2 session can reach.
func Find() (string, error) {
	if v := strings.TrimSpace(os.Getenv("JSSCAN_BROWSER")); v != "" {
		if _, err := os.Stat(v); err != nil {
			return "", fmt.Errorf("JSSCAN_BROWSER=%q is not a readable file", v)
		}
		return v, nil
	}
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser", "chrome", "microsoft-edge"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	for _, p := range []string{
		"/mnt/c/Program Files/Google/Chrome/Application/chrome.exe",
		"/mnt/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
		"/mnt/c/Program Files/Microsoft/Edge/Application/msedge.exe",
	} {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("no headless browser found: install chromium, or set JSSCAN_BROWSER to a Chrome/Chromium/Edge binary")
}

// chromeArgs builds the browser command line. It is separate from Render so a
// test can assert the flags without a browser.
//
// The host pin and the cookies are both scoped to the target: --host-resolver-rules
// pins the URL's host to the address netguard resolved, so a redirect to another
// host is not followed to a different address, and the cookies are only meaningful
// for the pinned origin — Chrome sends them to the site the URL names, never to a
// host the resolver rules did not map.
func chromeArgs(userDir, rawURL, pinIP string, authCookies []string) []string {
	args := []string{
		"--headless=new",
		"--disable-gpu",
		"--no-sandbox",
		"--disable-dev-shm-usage",
		"--no-first-run",
		"--disable-extensions",
		"--disable-background-networking",
		"--virtual-time-budget=5000",
		"--user-data-dir=" + userDir,
		"--dump-dom",
	}
	if pinIP != "" {
		if u, uerr := url.Parse(rawURL); uerr == nil && u.Hostname() != "" {
			args = append(args, "--host-resolver-rules=MAP "+u.Hostname()+" "+pinIP)
		}
	}
	for _, c := range authCookies {
		if strings.TrimSpace(c) != "" {
			args = append(args, "--cookie="+c)
		}
	}
	args = append(args, rawURL)
	return args
}

// Render loads rawURL and returns the DOM the browser built.
//
// pinIP, when set, pins the URL's host to that address with --host-resolver-rules, so
// the browser resolves the host the way netguard just did instead of asking DNS again
// and making a rebind possible. The caller resolves; this function never does.
func Render(ctx context.Context, browser, rawURL, pinIP string, authCookies []string, timeout time.Duration) (string, error) {
	if strings.TrimSpace(browser) == "" {
		return "", fmt.Errorf("no browser")
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	userDir, err := os.MkdirTemp("", "jsscan-render-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(userDir)

	args := chromeArgs(userDir, rawURL, pinIP, authCookies)

	cmd := exec.CommandContext(ctx, browser, args...)
	configureExecProcGroup(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}

	// One byte past the cap is enough to know the page was too large, and bounded
	// enough that it never grows with the page.
	data, readErr := io.ReadAll(io.LimitReader(stdout, MaxDOMBytes+1))
	if int64(len(data)) > MaxDOMBytes {
		cancel()
		_ = cmd.Wait()
		return "", fmt.Errorf("rendered DOM exceeded %d bytes", MaxDOMBytes)
	}
	waitErr := cmd.Wait()

	if len(data) > 0 && readErr == nil {
		// Chrome is chatty on stderr and still exits well; the DOM is what decides.
		return string(data), nil
	}
	if ctx.Err() != nil {
		if n := len(data); n > 0 {
			return string(data), nil
		}
		return "", fmt.Errorf("render timed out after %s", timeout)
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = waitErr.Error()
		}
		return "", fmt.Errorf("render failed: %s", firstLine(msg))
	}
	if readErr != nil {
		return "", readErr
	}
	return "", fmt.Errorf("render produced no DOM")
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

package vdp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

// blockedTransport simulates a network that refuses every connection (the
// FortiGate-style block), so the layers must record "unchecked", not "none".
type blockedTransport struct{}

func (blockedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("dial blocked by local network policy")
}

func TestLookupSecurityTxtOwnDisclosure(t *testing.T) {
	dir := testtemp.Dir(t)
	writeFixtures(t, dir) // demo.net programmes only — no match for demo.test
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/security.txt":
			w.Write([]byte("Contact: mailto:security@demo.test\nPolicy: https://demo.test/vulnerability-disclosure\nExpires: 2030-01-01T00:00:00Z\n"))
		case "/vulnerability-disclosure":
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`<html><head><link rel="alternate" type="text/markdown" href="/vulnerability-disclosure.md"></head><body>We welcome reports. Scope: *.demo.test</body></html>`))
		case "/vulnerability-disclosure.md":
			w.Header().Set("Content-Type", "text/markdown")
			w.Write([]byte("# Vulnerability Disclosure Policy\n\nScope: *.demo.test\nReport to security@demo.test\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	hc := &http.Client{Transport: hostRewrite{base: srv.URL}}
	rec := Lookup(context.Background(), "https://Demo.TEST/ignored", LookupOptions{HTTP: hc, DumpsDir: dir, Probe: true})

	if rec.Domain != "demo.test" {
		t.Fatalf("domain = %q, want normalized demo.test", rec.Domain)
	}
	if rec.SecurityTxtError != "" {
		t.Fatalf("security.txt must be read, not blocked: %s", rec.SecurityTxtError)
	}
	if rec.SecurityTxt == nil || !strings.Contains(rec.SecurityTxt.Policy, "vulnerability-disclosure") {
		t.Fatalf("security.txt policy missing: %#v", rec.SecurityTxt)
	}
	if len(rec.SecurityTxt.Contacts) != 1 || rec.SecurityTxt.Contacts[0] != "mailto:security@demo.test" {
		t.Fatalf("security.txt contacts = %#v", rec.SecurityTxt.Contacts)
	}
	if len(rec.PolicyPages) != 2 {
		t.Fatalf("policy pages = %d, want html + markdown: %#v", len(rec.PolicyPages), rec.PolicyPages)
	}
	pp := rec.PolicyPages[0]
	if pp.Source != "security.txt" || pp.Status != http.StatusOK || !strings.Contains(pp.Raw, "We welcome reports") {
		t.Fatalf("policy page malformed: src=%q status=%d raw=%q", pp.Source, pp.Status, pp.Raw)
	}
	md := rec.PolicyPages[1]
	if md.Source != "security.txt (markdown)" || md.Status != http.StatusOK || !strings.Contains(md.Raw, "# Vulnerability Disclosure Policy") {
		t.Fatalf("markdown rendition not captured: src=%q status=%d raw=%q", md.Source, md.Status, md.Raw)
	}
	if rec.Verdict() != "own" {
		t.Fatalf("verdict = %q, notes=%v", rec.Verdict(), rec.Notes)
	}
	if len(rec.Probe) != 0 {
		t.Fatalf("probe must not run when a policy document was read: %#v", rec.Probe)
	}
	if len(rec.Datasets) != len(Datasets) {
		t.Fatalf("datasets = %d, want %d", len(rec.Datasets), len(Datasets))
	}
}

func TestLookupProbeFallbackWhenQuiet(t *testing.T) {
	dir := testtemp.Dir(t)
	writeFixtures(t, dir)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			w.Write([]byte("User-agent: *\nDisallow: /vdp\n"))
		case "/responsible-disclosure":
			w.Write([]byte("Please report issues to security@demo.test — we do not run a bounty."))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	hc := &http.Client{Transport: hostRewrite{base: srv.URL}}
	rec := Lookup(context.Background(), "demo.test", LookupOptions{HTTP: hc, DumpsDir: dir, Probe: true})

	if rec.SecurityTxt != nil || rec.SecurityTxtError != "" {
		t.Fatalf("no security.txt is published; got %#v err=%q", rec.SecurityTxt, rec.SecurityTxtError)
	}
	if rec.Verdict() != "own" {
		t.Fatalf("verdict = %q, notes=%v", rec.Verdict(), rec.Notes)
	}
	var served, robots bool
	for _, h := range rec.Probe {
		if h.URL == "https://demo.test/responsible-disclosure" {
			served = h.Status == http.StatusOK && strings.Contains(h.Raw, "security@demo.test")
		}
		if h.URL == "https://demo.test/vdp" {
			robots = h.Status == 0 && strings.Contains(h.Note, "robots.txt disallow") && h.Raw == ""
		}
	}
	if !served {
		t.Fatalf("probe missed the served disclosure page: %#v", rec.Probe)
	}
	if !robots {
		t.Fatalf("probe must record robots skips as notes: %#v", rec.Probe)
	}
	if !strings.Contains(strings.Join(rec.Notes, "\n"), "1 of 18 candidate paths served") {
		t.Fatalf("probe summary note missing: %v", rec.Notes)
	}
}

func TestLookupNoProgram(t *testing.T) {
	dir := testtemp.Dir(t)
	writeFixtures(t, dir)
	srv := httptest.NewServer(http.HandlerFunc(http.NotFound))
	defer srv.Close()

	hc := &http.Client{Transport: hostRewrite{base: srv.URL}}
	rec := Lookup(context.Background(), "demo.test", LookupOptions{HTTP: hc, DumpsDir: dir, Probe: true})

	if rec.Verdict() != "none" {
		t.Fatalf("verdict = %q, want none (notes=%v)", rec.Verdict(), rec.Notes)
	}
	if rec.SecurityTxt != nil || len(rec.Programs) != 0 || len(rec.PolicyPages) != 0 || len(rec.Probe) != 0 {
		t.Fatalf("nothing must be found: st=%#v programs=%d policies=%d probe=%d", rec.SecurityTxt, len(rec.Programs), len(rec.PolicyPages), len(rec.Probe))
	}
}

func TestLookupTransportBlocked(t *testing.T) {
	dir := testtemp.Dir(t)
	writeFixtures(t, dir)

	hc := &http.Client{Transport: blockedTransport{}}
	rec := Lookup(context.Background(), "demo.test", LookupOptions{HTTP: hc, DumpsDir: dir, Probe: true})

	if rec.SecurityTxtError == "" {
		t.Fatal("a fully blocked security.txt fetch must be recorded as an error")
	}
	if rec.Verdict() != "unknown" {
		t.Fatalf("verdict = %q, want unknown — a block must never read as none (notes=%v)", rec.Verdict(), rec.Notes)
	}
}

func TestLookupPlatformPoliciesCapped(t *testing.T) {
	dir := testtemp.Dir(t)
	writeFixtures(t, dir)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("policy for " + r.URL.Path))
	}))
	defer srv.Close()

	hc := &http.Client{Transport: hostRewrite{base: srv.URL}}
	rec := Lookup(context.Background(), "demo.net", LookupOptions{HTTP: hc, DumpsDir: dir, PolicyFetchCap: 3})

	if rec.Verdict() != "platform" {
		t.Fatalf("verdict = %q, notes=%v", rec.Verdict(), rec.Notes)
	}
	if len(rec.PolicyPages) != 3 {
		t.Fatalf("policy pages = %d, want cap 3: %#v", len(rec.PolicyPages), rec.PolicyPages)
	}
	var sources []string
	for _, pp := range rec.PolicyPages {
		sources = append(sources, pp.Source)
	}
	if sources[0] != "disclose.io" || sources[1] != "bugcrowd" || sources[2] != "intigriti" {
		t.Fatalf("fetch order = %v, want [disclose.io bugcrowd intigriti]", sources)
	}
	joined := strings.Join(rec.Notes, "\n")
	for _, want := range []string{"not fetched: https://hackerone.com/demo-inc", "not fetched: https://yeswehack.com/programs/4242"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("cap note %q missing from %v", want, rec.Notes)
		}
	}
	if len(rec.Probe) != 0 {
		t.Fatalf("probe must not run when a platform programme covers the domain: %#v", rec.Probe)
	}
}

func TestAlternateMarkdownURL(t *testing.T) {
	cases := []struct {
		page, body, want string
	}{
		{"https://a.test/policy", `<link rel="alternate" type="text/markdown" href="/policy.md">`, "https://a.test/policy.md"},
		{"https://a.test/x/policy.html", `<link type='text/markdown' rel='alternate' href='policy.md'>`, "https://a.test/x/policy.md"},
		{"https://a.test/", `<link rel="alternate" type="text/markdown" href="https://cdn.test/p.md">`, "https://cdn.test/p.md"},
		{"https://a.test/", `<link rel="alternate" type="text/html" href="/p.md">`, ""},
		{"https://a.test/", `<link rel="stylesheet" href="/p.md">`, ""},
		{"https://a.test/", `<html>no links</html>`, ""},
		{"https://a.test/", `<link rel="alternate" type="text/markdown">`, ""},
	}
	for _, c := range cases {
		if got := alternateMarkdownURL(c.page, c.body); got != c.want {
			t.Fatalf("alternateMarkdownURL(%q, %q) = %q, want %q", c.page, c.body, got, c.want)
		}
	}
}

func TestLookupExpiredSecurityTxt(t *testing.T) {
	dir := testtemp.Dir(t)
	writeFixtures(t, dir)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/security.txt" {
			w.Write([]byte("Contact: mailto:security@demo.test\nExpires: 2020-01-01T00:00:00Z\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	hc := &http.Client{Transport: hostRewrite{base: srv.URL}}
	rec := Lookup(context.Background(), "demo.test", LookupOptions{HTTP: hc, DumpsDir: dir})

	if !strings.Contains(strings.Join(rec.Notes, "\n"), "security.txt expired on 2020-01-01") {
		t.Fatalf("expiry note missing: %v", rec.Notes)
	}
}

func TestLookupEmptyDomain(t *testing.T) {
	rec := Lookup(context.Background(), "   ", LookupOptions{})
	if rec.Verdict() != "unknown" {
		t.Fatalf("verdict = %q, want unknown", rec.Verdict())
	}
	if !strings.Contains(strings.Join(rec.Notes, "\n"), "empty domain") {
		t.Fatalf("note missing: %v", rec.Notes)
	}
}

// TestRealLookup runs the full three-layer discovery against one live domain.
// It is opt-in because it reads the machine-local dump cache and makes a
// bounded number of live GET requests to the domain itself:
//
//	VDP_CACHE=/tmp/opencode/vdp_cache VDP_TEST_DOMAIN=cleric.ai go test ./internal/vdp -run TestRealLookup -v
func TestRealLookup(t *testing.T) {
	dir := os.Getenv("VDP_CACHE")
	domain := os.Getenv("VDP_TEST_DOMAIN")
	if dir == "" || domain == "" {
		t.Skip("set VDP_CACHE and VDP_TEST_DOMAIN to run a live lookup")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	hc := &http.Client{Timeout: 45 * time.Second}

	rec := Lookup(ctx, domain, LookupOptions{HTTP: hc, DumpsDir: dir, Probe: true})
	t.Logf("== lookup %s  verdict %s  at %s", rec.Domain, rec.Verdict(), rec.FetchedAt.Format(time.RFC3339))
	if rec.SecurityTxt != nil {
		t.Logf("security.txt (%s): policy=%q contacts=%v expires=%q canonical=%q",
			rec.SecurityTxt.SourceURL, rec.SecurityTxt.Policy, rec.SecurityTxt.Contacts, rec.SecurityTxt.Expires, rec.SecurityTxt.Canonical)
		t.Logf("security.txt raw:\n%s", rec.SecurityTxt.Raw)
	}
	if rec.SecurityTxtError != "" {
		t.Logf("security.txt error: %s", rec.SecurityTxtError)
	}
	for _, s := range rec.Datasets {
		t.Logf("dump %-10s %9d bytes  age %s  err=%q", s.Platform, s.Bytes, s.ModTime.Format("2006-01-02 15:04"), s.Error)
	}
	for _, p := range rec.Programs {
		flag := "VDP "
		if p.OffersBounties {
			flag = "bounty"
		}
		t.Logf("%s %-10s %-24s matched %d  state=%q  %s", flag, p.Platform, p.Handle, len(p.Matched), p.State, p.URL)
		for _, m := range p.Matched {
			t.Logf("    %-12s %s", m.Kind, m.Identifier)
		}
	}
	for _, pp := range rec.PolicyPages {
		t.Logf("policy [%s] %s status=%d ct=%q bytes=%d note=%q", pp.Source, pp.URL, pp.Status, pp.ContentType, len(pp.Raw), pp.Note)
		if pp.Raw != "" {
			t.Logf("policy body verbatim:\n%s", pp.Raw)
		}
	}
	for _, h := range rec.Probe {
		t.Logf("probe %s status=%d bytes=%d note=%q", h.URL, h.Status, len(h.Raw), h.Note)
		if h.Raw != "" {
			t.Logf("probe body verbatim:\n%s", h.Raw)
		}
	}
	for _, n := range rec.Notes {
		t.Logf("note: %s", n)
	}
}

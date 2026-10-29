package platform

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jsscan/internal/harnesspolicy"
	"jsscan/internal/testtemp"
	"jsscan/internal/vdp"
)

// clericMarkdown is the scope-shaped part of the real cleric.ai markdown
// policy, backticks and all.
const clericMarkdown = "## Scope\n\nThis policy covers:\n\n" +
	"- The Cleric web app (`*.app.cleric.ai`)\n" +
	"- The trial signup flow (cleric.ai/start)\n\n" +
	"The following are out of scope:\n\n" +
	"- Services run by third parties, even when they are served from a cleric.ai subdomain.\n"

func scopeTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func storeMarkdownRecord(t *testing.T, st *Store, domain, markdown string) {
	t.Helper()
	rec := &vdp.Record{
		Domain:    domain,
		FetchedAt: time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC),
		PolicyPages: []*vdp.PolicyPage{{
			URL:         "https://" + domain + "/vulnerability-disclosure.md",
			Source:      "security.txt (markdown)",
			Status:      200,
			ContentType: "text/markdown; charset=utf-8",
			Raw:         markdown,
			FetchedAt:   time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC),
		}},
	}
	body, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveVDPRecord(domain, "own", rec.FetchedAt, body); err != nil {
		t.Fatal(err)
	}
}

// The scan-start behaviour: discovered hosts outside the published in-scope
// set are persisted as exclusions and dropped from the probe list before any
// request, additively to what the operator already excluded.
func TestApplyPublishedScopeExcludesUnlistedHosts(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "cleric.ai"}); err != nil {
		t.Fatal(err)
	}
	names := []NameRow{
		{Name: "cleric.ai"}, {Name: "app.cleric.ai"}, {Name: "www.app.cleric.ai"},
		{Name: "api.cleric.ai"}, {Name: "blog.cleric.ai"},
	}
	if err := st.SaveEnum("s1", EnumSummary{}, names); err != nil {
		t.Fatal(err)
	}
	if err := st.SetExclusions("s1", []string{"manual.cleric.ai"}); err != nil {
		t.Fatal(err)
	}
	storeMarkdownRecord(t, st, "cleric.ai", clericMarkdown)

	r := NewRunner(st, nil)
	hostList := []string{"cleric.ai", "app.cleric.ai", "www.app.cleric.ai", "api.cleric.ai", "blog.cleric.ai"}
	kept := r.applyPublishedScope(context.Background(), "s1", "cleric.ai", hostList, "", false)
	if got, want := strings.Join(kept, ","), "cleric.ai,app.cleric.ai,www.app.cleric.ai"; got != want {
		t.Fatalf("probe list = %q, want %q", got, want)
	}

	ex, err := st.GetExclusions("s1")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(ex, ","), "api.cleric.ai,blog.cleric.ai,manual.cleric.ai"; got != want {
		t.Fatalf("exclusions = %q, want %q", got, want)
	}

	sc, err := st.GetScanSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range sc.Warnings {
		if strings.Contains(w, "published scope") && strings.Contains(w, "excluded 2 of 5") {
			found = true
		}
	}
	if !found {
		t.Fatalf("scan note missing from warnings: %v", sc.Warnings)
	}
}

// A stage that only queues part of the estate (resume) still classifies every
// discovered name, and a second application is idempotent.
func TestApplyPublishedScopeResumeAndIdempotent(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "cleric.ai"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnum("s1", EnumSummary{}, []NameRow{
		{Name: "cleric.ai"}, {Name: "api.cleric.ai"}, {Name: "blog.cleric.ai"},
	}); err != nil {
		t.Fatal(err)
	}
	storeMarkdownRecord(t, st, "cleric.ai", clericMarkdown)

	r := NewRunner(st, nil)
	kept := r.applyPublishedScope(context.Background(), "s1", "cleric.ai", []string{"api.cleric.ai"}, "", false)
	if len(kept) != 0 {
		t.Fatalf("probe list = %v, want empty (only pending host is out of scope)", kept)
	}
	_ = r.applyPublishedScope(context.Background(), "s1", "cleric.ai", []string{"cleric.ai", "api.cleric.ai"}, "", false)
	ex, err := st.GetExclusions("s1")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(ex, ","), "api.cleric.ai,blog.cleric.ai"; got != want {
		t.Fatalf("exclusions = %q, want %q (no duplicates)", got, want)
	}
}

// A record without a machine-readable scope leaves the scan untouched and says
// so; a runner with no stored record and no lookup wiring stays silent.
func TestApplyPublishedScopeNoData(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	rec := &vdp.Record{Domain: "example.com", PolicyPages: []*vdp.PolicyPage{{
		URL: "https://example.com/security", Source: "security.txt", Status: 200,
		ContentType: "text/html", Raw: "<h1>Security</h1><p>Please report issues to our team.</p>",
	}}}
	body, _ := json.Marshal(rec)
	if err := st.SaveVDPRecord("example.com", "own", time.Now(), body); err != nil {
		t.Fatal(err)
	}

	r := NewRunner(st, nil)
	hosts := []string{"example.com", "api.example.com"}
	kept := r.applyPublishedScope(context.Background(), "s1", "example.com", hosts, "", false)
	if strings.Join(kept, ",") != "example.com,api.example.com" {
		t.Fatalf("kept = %v, want untouched", kept)
	}
	sc, err := st.GetScanSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(sc.Warnings, " | ")
	if !strings.Contains(joined, "no machine-readable host scope") {
		t.Fatalf("warnings = %v", sc.Warnings)
	}

	// No record at all and no lookup wiring: silent no-op.
	if _, err := st.CreateScan("s2", Options{Domain: "never.test"}); err != nil {
		t.Fatal(err)
	}
	_ = r.applyPublishedScope(context.Background(), "s2", "never.test", []string{"never.test"}, "", false)
	sc2, err := st.GetScanSummary("s2")
	if err != nil {
		t.Fatal(err)
	}
	if len(sc2.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none", sc2.Warnings)
	}
}

// policyMarkdown supplies a narrow in-scope set and two explicit out entries,
// so both the derived policy and the scan exclusions are visible.
const policyMarkdown = "## Scope\n\nThis policy covers:\n\n" +
	"- The Cleric web app (`*.app.cleric.ai`)\n\n" +
	"Out of scope:\n\n" +
	"- `api.cleric.ai`\n" +
	"- `blog.cleric.ai`\n"

// writePolicyFile writes a minimal valid policy for tests that need a policy
// on disk without going through the dashboard.
func writePolicyFile(t *testing.T, path, domain string, in, out []string) string {
	t.Helper()
	if in == nil {
		in = []string{}
	}
	if out == nil {
		out = []string{}
	}
	pol := harnesspolicy.Policy{
		Version:        1,
		Domain:         domain,
		VdpURL:         "",
		Scope:          harnesspolicy.Scope{In: in, Out: out},
		Restrictions:   append([]string(nil), harnesspolicy.StandardRestrictions...),
		ManualOnly:     true,
		AllowScanStart: false,
	}
	block, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	text := "# Test harness policy — " + domain + "\n\n```policy-json v1\n" + string(block) + "\n```\n"
	if _, err := harnesspolicy.Write(path, text); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return text
}

// A fresh dashboard-started scan auto-drafts the policy from the same record
// it uses for exclusions, and the two boundaries agree. Pi is not involved.
func TestFreshStartAutoDraftsHarnessPolicy(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "cleric.ai", AutoPolicy: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnum("s1", EnumSummary{}, []NameRow{
		{Name: "cleric.ai"}, {Name: "app.cleric.ai"}, {Name: "www.app.cleric.ai"},
		{Name: "api.cleric.ai"}, {Name: "blog.cleric.ai"},
	}); err != nil {
		t.Fatal(err)
	}
	storeMarkdownRecord(t, st, "cleric.ai", policyMarkdown)

	r := NewRunner(st, nil)
	r.PolicyPath = filepath.Join(testtemp.Dir(t), "jsscan.policy.md")
	hosts := []string{"cleric.ai", "app.cleric.ai", "www.app.cleric.ai", "api.cleric.ai", "blog.cleric.ai"}
	kept := r.applyPublishedScope(context.Background(), "s1", "cleric.ai", hosts, "", true)
	if got, want := strings.Join(kept, ","), "cleric.ai,app.cleric.ai,www.app.cleric.ai"; got != want {
		t.Fatalf("probe list = %q, want %q", got, want)
	}

	body, err := os.ReadFile(r.PolicyPath)
	if err != nil {
		t.Fatalf("auto-drafted policy missing: %v", err)
	}
	if err := harnesspolicy.Validate(string(body)); err != nil {
		t.Fatalf("auto-draft does not validate: %v", err)
	}
	p, err := harnesspolicy.Parse(string(body))
	if err != nil {
		t.Fatal(err)
	}
	if p.Domain != "cleric.ai" {
		t.Fatalf("policy domain = %q", p.Domain)
	}
	if got := strings.Join(p.Scope.Out, ","); got != "api.cleric.ai,blog.cleric.ai" {
		t.Fatalf("policy scope.out = %q, want the record's two out hosts", got)
	}
	if !strings.Contains(strings.Join(p.Scope.In, ","), "*.app.cleric.ai") {
		t.Fatalf("policy scope.in = %v, want the derived app wildcard", p.Scope.In)
	}
	if p.AllowScanStart {
		t.Fatal("auto-draft enabled scan start")
	}

	sc, err := st.GetScanSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(sc.Warnings, " | ")
	if !strings.Contains(joined, "auto-drafted") || !strings.Contains(joined, "allow_scan_start stays false") {
		t.Fatalf("auto-draft note missing: %v", sc.Warnings)
	}
}

// The same-domain file is the operator's; a later fresh scan must use it (its
// scope.out included) and leave it byte-for-byte untouched.
func TestFreshStartPreservesSameDomainPolicy(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "cleric.ai", AutoPolicy: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnum("s1", EnumSummary{}, []NameRow{
		{Name: "cleric.ai"}, {Name: "api.cleric.ai"}, {Name: "manual.cleric.ai"},
	}); err != nil {
		t.Fatal(err)
	}
	rec := &vdp.Record{Domain: "cleric.ai", PolicyPages: []*vdp.PolicyPage{{
		URL: "https://cleric.ai/security", Source: "security.txt", Status: 200,
		ContentType: "text/html", Raw: "<h1>Security</h1><p>Please report issues to our team.</p>",
	}}}
	body, _ := json.Marshal(rec)
	if err := st.SaveVDPRecord("cleric.ai", "own", time.Now(), body); err != nil {
		t.Fatal(err)
	}

	r := NewRunner(st, nil)
	r.PolicyPath = filepath.Join(testtemp.Dir(t), "jsscan.policy.md")
	before := writePolicyFile(t, r.PolicyPath, "cleric.ai", []string{"*.cleric.ai"}, []string{"manual.cleric.ai"})

	kept := r.applyPublishedScope(context.Background(), "s1", "cleric.ai",
		[]string{"cleric.ai", "api.cleric.ai", "manual.cleric.ai"}, "", true)
	if got, want := strings.Join(kept, ","), "cleric.ai,api.cleric.ai"; got != want {
		t.Fatalf("probe list = %q, want %q (policy out applied)", got, want)
	}
	after, err := os.ReadFile(r.PolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != before {
		t.Fatal("same-domain policy was overwritten")
	}
	ex, err := st.GetExclusions("s1")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(ex, ","), "manual.cleric.ai"; got != want {
		t.Fatalf("exclusions = %q, want %q", got, want)
	}
}

// A policy for another domain is replaced (the user named a new target in the
// GUI), with the previous generation preserved as .prev.
func TestFreshStartReplacesOtherDomainPolicyAndKeepsPrevious(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "cleric.ai", AutoPolicy: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnum("s1", EnumSummary{}, []NameRow{{Name: "cleric.ai"}, {Name: "app.cleric.ai"}}); err != nil {
		t.Fatal(err)
	}
	storeMarkdownRecord(t, st, "cleric.ai", policyMarkdown)

	r := NewRunner(st, nil)
	r.PolicyPath = filepath.Join(testtemp.Dir(t), "jsscan.policy.md")
	old := writePolicyFile(t, r.PolicyPath, "other.example", []string{"*.other.example"}, nil)

	_ = r.applyPublishedScope(context.Background(), "s1", "cleric.ai",
		[]string{"cleric.ai", "app.cleric.ai"}, "", true)
	body, err := os.ReadFile(r.PolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	p, err := harnesspolicy.Parse(string(body))
	if err != nil {
		t.Fatal(err)
	}
	if p.Domain != "cleric.ai" {
		t.Fatalf("policy domain = %q, want cleric.ai", p.Domain)
	}
	prev, err := os.ReadFile(r.PolicyPath + ".prev")
	if err != nil {
		t.Fatalf("previous policy not preserved: %v", err)
	}
	if string(prev) != old {
		t.Fatal("previous policy content mismatch")
	}
	sc, err := st.GetScanSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(sc.Warnings, " | "); !strings.Contains(joined, "previous policy for other.example kept") {
		t.Fatalf("replacement note missing: %v", sc.Warnings)
	}
}

// A malformed existing file is never clobbered; the scan continues.
func TestFreshStartDoesNotOverwriteUnreadablePolicy(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "cleric.ai", AutoPolicy: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnum("s1", EnumSummary{}, []NameRow{{Name: "cleric.ai"}, {Name: "app.cleric.ai"}}); err != nil {
		t.Fatal(err)
	}
	storeMarkdownRecord(t, st, "cleric.ai", policyMarkdown)

	r := NewRunner(st, nil)
	r.PolicyPath = filepath.Join(testtemp.Dir(t), "jsscan.policy.md")
	const broken = "# hand-edited policy with no block\n"
	if err := os.WriteFile(r.PolicyPath, []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}

	_ = r.applyPublishedScope(context.Background(), "s1", "cleric.ai",
		[]string{"cleric.ai", "app.cleric.ai"}, "", true)
	body, err := os.ReadFile(r.PolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != broken {
		t.Fatal("unreadable policy was overwritten")
	}
	sc, err := st.GetScanSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(sc.Warnings, " | "); !strings.Contains(joined, "not overwriting it") {
		t.Fatalf("unreadable-policy note missing: %v", sc.Warnings)
	}
}

// The policy's scope.out is additive to the scan's exclusions; scope.in is not
// used to keep hosts outside the published record.
func TestApplyPublishedScopeAppliesPolicyOutOnly(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnum("s1", EnumSummary{}, []NameRow{
		{Name: "example.com"}, {Name: "staging.example.com"}, {Name: "blog.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	// A readable record with no scope of its own: all of the boundary below
	// must come from the policy file.
	rec := &vdp.Record{Domain: "example.com", PolicyPages: []*vdp.PolicyPage{{
		URL: "https://example.com/security", Source: "security.txt", Status: 200,
		ContentType: "text/html", Raw: "<h1>Security</h1><p>Report issues to us.</p>",
	}}}
	body, _ := json.Marshal(rec)
	if err := st.SaveVDPRecord("example.com", "own", time.Now(), body); err != nil {
		t.Fatal(err)
	}

	r := NewRunner(st, nil)
	r.PolicyPath = filepath.Join(testtemp.Dir(t), "jsscan.policy.md")
	writePolicyFile(t, r.PolicyPath, "example.com", []string{"*.app.example.com"}, []string{"blog.example.com"})

	hosts := []string{"example.com", "staging.example.com", "blog.example.com"}
	kept := r.applyPublishedScope(context.Background(), "s1", "example.com", hosts, "", false)
	if got, want := strings.Join(kept, ","), "example.com,staging.example.com"; got != want {
		t.Fatalf("probe list = %q, want %q (scope.in must not keep/remove)", got, want)
	}
	ex, err := st.GetExclusions("s1")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(ex, ","), "blog.example.com"; got != want {
		t.Fatalf("exclusions = %q, want %q", got, want)
	}
	sc, err := st.GetScanSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(sc.Warnings, " | "); !strings.Contains(joined, "harness policy: applied 1 out-of-scope") {
		t.Fatalf("policy-out note missing: %v", sc.Warnings)
	}
}

// No header/option means no write: the policy file belongs to the operator
// path, not to every scan.
func TestApplyPublishedScopeDoesNotDraftWithoutAutoPolicy(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "cleric.ai"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnum("s1", EnumSummary{}, []NameRow{{Name: "cleric.ai"}, {Name: "app.cleric.ai"}}); err != nil {
		t.Fatal(err)
	}
	storeMarkdownRecord(t, st, "cleric.ai", policyMarkdown)

	r := NewRunner(st, nil)
	r.PolicyPath = filepath.Join(testtemp.Dir(t), "jsscan.policy.md")
	_ = r.applyPublishedScope(context.Background(), "s1", "cleric.ai",
		[]string{"cleric.ai", "app.cleric.ai"}, "", false)
	if _, err := os.Stat(r.PolicyPath); !os.IsNotExist(err) {
		t.Fatalf("policy file created without the dashboard auto-policy option: %v", err)
	}
}

// operatorRecordPages counts the operator-supplied policy pages of a stored
// record and returns the last one.
func operatorRecordPages(t *testing.T, st *Store, domain string) (int, *vdp.PolicyPage) {
	t.Helper()
	body, _, _, found, err := st.GetVDPRecord(domain)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatalf("no stored record for %s", domain)
	}
	var rec vdp.Record
	if err := json.Unmarshal(body, &rec); err != nil {
		t.Fatal(err)
	}
	var last *vdp.PolicyPage
	n := 0
	for _, pp := range rec.PolicyPages {
		if pp != nil && vdp.IsOperatorSource(pp.Source) {
			n++
			last = pp
		}
	}
	return n, last
}

// The operator's policy link is fetched fresh at scan start, stored verbatim
// on the domain's record as the operator's page, and governs the derivation —
// hosts outside the document's in-scope set are excluded and dropped from the
// probe list even when the stored record carries no usable scope.
func TestApplyPublishedScopeOperatorLinkGoverns(t *testing.T) {
	st := scopeTestStore(t)
	link := ""
	{
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/vulnerability-disclosure.md" {
				http.NotFound(w, r)
				return
			}
			// text/plain on purpose: the .md URL shape must be enough to mine
			// it as markdown rather than run it through the HTML reducer.
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, clericMarkdown)
		}))
		defer srv.Close()
		link = srv.URL + "/vulnerability-disclosure.md"

		if _, err := st.CreateScan("s1", Options{Domain: "cleric.ai", PolicyURL: link}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveEnum("s1", EnumSummary{}, []NameRow{
			{Name: "cleric.ai"}, {Name: "app.cleric.ai"}, {Name: "www.app.cleric.ai"}, {Name: "api.cleric.ai"},
		}); err != nil {
			t.Fatal(err)
		}
		// A stored record that is readable but carries no machine-readable
		// scope: the operator's link must supply the boundary instead.
		rec := &vdp.Record{Domain: "cleric.ai", FetchedAt: time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC),
			PolicyPages: []*vdp.PolicyPage{{
				URL: "https://cleric.ai/security", Source: "security.txt", Status: 200,
				ContentType: "text/html", Raw: "<h1>Security</h1><p>Report issues to our team.</p>",
			}}}
		body, _ := json.Marshal(rec)
		if err := st.SaveVDPRecord("cleric.ai", "own", rec.FetchedAt, body); err != nil {
			t.Fatal(err)
		}

		r := NewRunner(st, nil)
		r.VDPHTTP = srv.Client()
		hostList := []string{"cleric.ai", "app.cleric.ai", "www.app.cleric.ai", "api.cleric.ai"}
		kept := r.applyPublishedScope(context.Background(), "s1", "cleric.ai", hostList, link, false)
		if got, want := strings.Join(kept, ","), "cleric.ai,app.cleric.ai,www.app.cleric.ai"; got != want {
			t.Fatalf("probe list = %q, want %q", got, want)
		}
		ex, err := st.GetExclusions("s1")
		if err != nil {
			t.Fatal(err)
		}
		if got, want := strings.Join(ex, ","), "api.cleric.ai"; got != want {
			t.Fatalf("exclusions = %q, want %q", got, want)
		}

		// The scan note names the operator link as the origin.
		sc, err := st.GetScanSummary("s1")
		if err != nil {
			t.Fatal(err)
		}
		joined := strings.Join(sc.Warnings, " | ")
		if !strings.Contains(joined, "operator link "+link) || !strings.Contains(joined, "excluded 1 of 4") {
			t.Fatalf("scan note missing the operator-link origin: %v", sc.Warnings)
		}

		// A resume/rescan re-fetches the link and replaces the operator page
		// rather than accumulating copies.
		_ = r.applyPublishedScope(context.Background(), "s1", "cleric.ai", []string{"api.cleric.ai"}, link, false)
		if n, last := operatorRecordPages(t, st, "cleric.ai"); n != 1 {
			t.Fatalf("operator pages = %d, want 1", n)
		} else if last.Status != http.StatusOK || last.Raw != clericMarkdown || last.URL != link {
			t.Fatalf("stored operator page not verbatim: %+v", last)
		}
		ex, _ = st.GetExclusions("s1")
		if got, want := strings.Join(ex, ","), "api.cleric.ai"; got != want {
			t.Fatalf("exclusions after re-run = %q, want %q (no duplicates)", got, want)
		}
	}
}

// An operator link that cannot be read derives an empty scope — the scan
// proceeds with the operator's own exclusions and a note saying so. The failed
// fetch is still stored: the record must show what the operator named and what
// came back.
func TestApplyPublishedScopeOperatorLinkUnreadable(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "cleric.ai"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnum("s1", EnumSummary{}, []NameRow{{Name: "cleric.ai"}, {Name: "api.cleric.ai"}}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", http.StatusNotFound)
	}))
	defer srv.Close()
	link := srv.URL + "/policy.md"

	r := NewRunner(st, nil)
	r.VDPHTTP = srv.Client()
	hosts := []string{"cleric.ai", "api.cleric.ai"}
	kept := r.applyPublishedScope(context.Background(), "s1", "cleric.ai", hosts, link, false)
	if got := strings.Join(kept, ","); got != "cleric.ai,api.cleric.ai" {
		t.Fatalf("kept = %q, want untouched (empty derivation, no fallback)", got)
	}
	ex, _ := st.GetExclusions("s1")
	if len(ex) != 0 {
		t.Fatalf("exclusions = %v, want none", ex)
	}
	sc, err := st.GetScanSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(sc.Warnings, " | ")
	if !strings.Contains(joined, "no machine-readable host scope") || !strings.Contains(joined, "operator link "+link) {
		t.Fatalf("warnings = %v, want the operator-link empty note", sc.Warnings)
	}
	if n, last := operatorRecordPages(t, st, "cleric.ai"); n != 1 || last.Status != http.StatusNotFound {
		t.Fatalf("stored operator page = %d page(s) / status %v, want 1 / 404", n, last)
	}
}

// A runner with no HTTP client wired cannot fetch the operator's link and must
// say so instead of pretending a scope was applied.
func TestApplyPublishedScopeOperatorLinkNoClient(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("s1", Options{Domain: "cleric.ai"}); err != nil {
		t.Fatal(err)
	}
	r := NewRunner(st, nil)
	hosts := []string{"cleric.ai", "api.cleric.ai"}
	kept := r.applyPublishedScope(context.Background(), "s1", "cleric.ai", hosts, "https://cleric.ai/policy.md", false)
	if got := strings.Join(kept, ","); got != "cleric.ai,api.cleric.ai" {
		t.Fatalf("kept = %q, want untouched", got)
	}
	sc, err := st.GetScanSummary("s1")
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(sc.Warnings, " | "); !strings.Contains(joined, "no HTTP client wired") {
		t.Fatalf("warnings = %v, want the no-client note", sc.Warnings)
	}
}

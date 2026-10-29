package harnesspolicy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jsscan/internal/testtemp"
	"jsscan/internal/vdp"
)

// blockOf extracts the JSON inside a draft's policy block for assertions.
func blockOf(t *testing.T, text string) Policy {
	t.Helper()
	if err := Validate(text); err != nil {
		t.Fatalf("draft fails Validate: %v\n%s", err, text)
	}
	m := policyBlockRe.FindStringSubmatch(text)
	var p Policy
	if err := json.Unmarshal([]byte(m[1]), &p); err != nil {
		t.Fatalf("unmarshal block: %v", err)
	}
	return p
}

func TestBuildWithoutRecordUsesEstateDefaults(t *testing.T) {
	prop := Build("cleric.ai", nil, 3)
	if prop.HasRecord {
		t.Fatal("HasRecord should be false")
	}
	p := blockOf(t, prop.Text)
	if p.Domain != "cleric.ai" || p.Version != 1 || !p.ManualOnly {
		t.Fatalf("unexpected block: %+v", p)
	}
	if len(p.Scope.In) != 1 || p.Scope.In[0] != "*.cleric.ai" {
		t.Fatalf("scope.in = %v, want [*.cleric.ai]", p.Scope.In)
	}
	if len(p.Scope.Out) != 0 {
		t.Fatalf("scope.out = %v, want empty", p.Scope.Out)
	}
	if p.VdpURL != "" {
		t.Fatalf("vdp_url = %q, want empty", p.VdpURL)
	}
	if len(p.Restrictions) != len(StandardRestrictions) {
		t.Fatalf("restrictions = %d, want %d", len(p.Restrictions), len(StandardRestrictions))
	}
	if Domain(prop.Text) != "cleric.ai" {
		t.Fatalf("Domain() = %q", Domain(prop.Text))
	}
	notes := strings.Join(prop.Notes, "\n")
	for _, want := range []string{"No stored authorisation record", "3 stored scan(s)", "allow_scan_start is false"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes missing %q: %s", want, notes)
		}
	}
	if !strings.Contains(prop.Text, "```policy-json v1") {
		t.Error("draft missing the policy block fence")
	}
}

func TestBuildFromRecordCarriesScopeAndProvenance(t *testing.T) {
	rec := &vdp.Record{
		Domain: "cleric.ai",
		SecurityTxt: &vdp.SecurityTxt{
			Policy: "https://cleric.ai/security/policy",
		},
		Programs: []vdp.Program{
			{
				Platform: "hackerone", Handle: "cleric", URL: "https://hackerone.com/cleric",
				Matched: []vdp.Matched{
					{Identifier: "*.cleric.ai", Kind: "wildcard"}, // covered by the default, deduped
					{Identifier: "app.cleric.ai", Kind: "exact"},  // kept for the record
					{Identifier: "status.cleric.ai", Kind: "out-of-scope"},
					{Identifier: "other.io", Kind: "out-of-scope"},            // outside the domain — not added
					{Identifier: "https://weird.example/path", Kind: "exact"}, // not host-shaped — refused
				},
			},
			{
				Platform: "bugcrowd", Handle: "acme",
				Matched: []vdp.Matched{{Identifier: "api.acme.com", Kind: "exact"}}, // unrelated programme
			},
		},
		PolicyPages: []*vdp.PolicyPage{{URL: "https://cleric.ai/security/policy", Source: "security.txt", Status: 200, Raw: "..."}},
	}
	prop := Build("cleric.ai", rec, 4)
	if !prop.HasRecord {
		t.Fatal("HasRecord should be true")
	}
	p := blockOf(t, prop.Text)
	if p.VdpURL != "https://cleric.ai/security/policy" {
		t.Fatalf("vdp_url = %q", p.VdpURL)
	}
	wantIn := map[string]bool{"*.cleric.ai": true, "app.cleric.ai": true}
	if len(p.Scope.In) != 2 || !wantIn[p.Scope.In[0]] || !wantIn[p.Scope.In[1]] {
		t.Fatalf("scope.in = %v, want *.cleric.ai + app.cleric.ai", p.Scope.In)
	}
	if len(p.Scope.Out) != 1 || p.Scope.Out[0] != "status.cleric.ai" {
		t.Fatalf("scope.out = %v, want [status.cleric.ai]", p.Scope.Out)
	}
	for _, e := range prop.Entries {
		if e.Value == "app.cleric.ai" && !strings.Contains(e.Provenance, "hackerone/cleric") {
			t.Errorf("app.cleric.ai provenance = %q", e.Provenance)
		}
		if e.Value == "status.cleric.ai" && e.Section != "out" {
			t.Errorf("status.cleric.ai section = %q, want out", e.Section)
		}
	}
	notes := strings.Join(prop.Notes, "\n")
	for _, want := range []string{"1 platform scope entr(ies) outside", "Read the fetched policy document(s)"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes missing %q: %s", want, notes)
		}
	}
	if strings.Contains(prop.Text, "other.io") || strings.Contains(prop.Text, "api.acme.com") {
		t.Error("draft leaked entries from outside the domain")
	}
}

func TestBuildParentScopeIsNotedNotAdded(t *testing.T) {
	rec := &vdp.Record{
		Domain: "app.cleric.ai",
		Programs: []vdp.Program{{
			Platform: "disclose.io", Handle: "cleric",
			Matched: []vdp.Matched{{Identifier: "cleric.ai", Kind: "parent"}},
		}},
	}
	prop := Build("app.cleric.ai", rec, 0)
	p := blockOf(t, prop.Text)
	if len(p.Scope.In) != 1 || p.Scope.In[0] != "*.app.cleric.ai" {
		t.Fatalf("scope.in = %v", p.Scope.In)
	}
	if !strings.Contains(strings.Join(prop.Notes, "\n"), "parent of this domain") {
		t.Fatalf("parent note missing: %v", prop.Notes)
	}
}

// The policy draft must use the same host boundary as the live stage — not a
// second, narrower reading. upstox.com's only evidence is its served probe
// page; its seven out-of-scope domains belong in the draft's scope.out.
func TestBuildMinesProbePageScope(t *testing.T) {
	const page = `<html><body>
<h3>Not in Scope</h3>
<ul><li>Content Security Policy (CSP) not deployed/implemented</li></ul>
<div><p>Domains:</p><ul>
<li>smallcases.upstox.com</li>
<li>streak.upstox.com</li>
<li>community.upstox.com</li>
<li>upstox.com/uplearn</li>
<li>learn-lms.upstox.com</li>
<li>help.upstox.com</li>
<li>employee-benefits.upstox.com</li>
<li>webstories.upstox.com</li>
</ul></div>
<h3>Rules of Disclosure</h3>
</body></html>`
	rec := &vdp.Record{Domain: "upstox.com", Probe: []vdp.PathHit{{
		URL: "https://upstox.com/bug-bounty", Status: 200,
		ContentType: "text/html; charset=utf-8", Raw: page,
	}}}
	prop := Build("upstox.com", rec, 0)
	p := blockOf(t, prop.Text)
	wantOut := "smallcases.upstox.com,streak.upstox.com,community.upstox.com,learn-lms.upstox.com,help.upstox.com,employee-benefits.upstox.com,webstories.upstox.com"
	if got := strings.Join(p.Scope.Out, ","); got != wantOut {
		t.Fatalf("scope.out = %q, want %q (path upstox.com/uplearn is not host-shaped)", got, wantOut)
	}
	if len(p.Scope.In) != 1 || p.Scope.In[0] != "*.upstox.com" {
		t.Fatalf("scope.in = %v, want [*.upstox.com]", p.Scope.In)
	}
	if p.VdpURL != "https://upstox.com/bug-bounty" {
		t.Fatalf("vdp_url = %q, want the probe page", p.VdpURL)
	}
	if !strings.Contains(prop.Text, "derived scope (policy text https://upstox.com/bug-bounty)") {
		t.Fatalf("draft does not name the derived source:\n%s", prop.Text)
	}
	if !strings.Contains(strings.Join(prop.Notes, "\n"), "includes the live scan's published-scope derivation") {
		t.Fatalf("derivation note missing: %v", prop.Notes)
	}
}

// A policy whose scope.out covers its own domain would make the harness gate
// refuse every scan for that domain (scope.out wins over scope.in). The draft
// keeps the target usable and notes the omission.
func TestBuildNeverPutsThePolicyDomainOut(t *testing.T) {
	rec := &vdp.Record{
		Domain: "example.com",
		Programs: []vdp.Program{{
			Platform: "hackerone", Handle: "example",
			Matched: []vdp.Matched{
				{Identifier: "*.example.com", Kind: "out-of-scope"},
				{Identifier: "example.com", Kind: "out-of-scope"},
				{Identifier: "api.example.com", Kind: "out-of-scope"},
			},
		}},
	}
	prop := Build("example.com", rec, 0)
	p := blockOf(t, prop.Text)
	if got := strings.Join(p.Scope.Out, ","); got != "api.example.com" {
		t.Fatalf("scope.out = %q, want [api.example.com]", got)
	}
	if !strings.Contains(strings.Join(prop.Notes, "\n"), "cover the scanned domain itself") {
		t.Fatalf("target-coverage note missing: %v", prop.Notes)
	}
}

// An operator link governs the scan's derivation alone; platform Matched
// entries from other documents must not widen the draft.
func TestBuildOperatorLinkGovernsPlatformScope(t *testing.T) {
	const md = "## Scope\n\n- The app (`*.app.cleric.ai`)\n\nOut of scope:\n\n- `api.cleric.ai`\n"
	rec := &vdp.Record{
		Domain:      "cleric.ai",
		SecurityTxt: &vdp.SecurityTxt{Policy: "https://cleric.ai/security.txt-policy"},
		PolicyPages: []*vdp.PolicyPage{{
			URL: "https://cleric.ai/vulnerability-disclosure.md", Source: vdp.OperatorSource,
			Status: 200, ContentType: "text/markdown", Raw: md,
		}},
		Programs: []vdp.Program{{
			Platform: "hackerone", Handle: "cleric",
			Matched: []vdp.Matched{{Identifier: "status.cleric.ai", Kind: "out-of-scope"}},
		}},
	}
	prop := Build("cleric.ai", rec, 0)
	p := blockOf(t, prop.Text)
	if p.VdpURL != "https://cleric.ai/vulnerability-disclosure.md" {
		t.Fatalf("vdp_url = %q, want the operator page", p.VdpURL)
	}
	if got := strings.Join(p.Scope.Out, ","); got != "api.cleric.ai" {
		t.Fatalf("scope.out = %q, want [api.cleric.ai] and no platform entry", got)
	}
	wantIn := map[string]bool{"*.cleric.ai": true, "*.app.cleric.ai": true}
	if len(p.Scope.In) != 2 || !wantIn[p.Scope.In[0]] || !wantIn[p.Scope.In[1]] {
		t.Fatalf("scope.in = %v, want estate default + operator app wildcard", p.Scope.In)
	}
	if !strings.Contains(strings.Join(prop.Notes, "\n"), "operator's policy link governs") {
		t.Fatalf("governing note missing: %v", prop.Notes)
	}
}

func TestBuildAtStartSaysSoAndStaysReadOnly(t *testing.T) {
	prop := BuildAtStart("cleric.ai", nil)
	if !strings.Contains(prop.Text, "Auto-drafted by the scanner at scan start") {
		t.Fatal("auto draft does not name its origin")
	}
	if strings.Contains(prop.Text, "Draft generated by the dashboard") {
		t.Fatal("auto draft claims an operator approval click")
	}
	p := blockOf(t, prop.Text)
	if p.AllowScanStart || !p.ManualOnly {
		t.Fatalf("auto draft must stay read-only: manual_only=%v allow_scan_start=%v", p.ManualOnly, p.AllowScanStart)
	}
}

func TestParseReadsScope(t *testing.T) {
	p, err := Parse(Build("example.com", nil, 0).Text)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Domain != "example.com" || len(p.Scope.In) != 1 || p.Scope.In[0] != "*.example.com" {
		t.Fatalf("parsed policy = %+v", p)
	}
	if _, err := Parse("# no block\n"); err == nil {
		t.Fatal("Parse accepted a file with no policy block")
	}
}

func TestBuildCapsPlatformEntries(t *testing.T) {
	var matched []vdp.Matched
	for i := 0; i < 60; i++ {
		matched = append(matched, vdp.Matched{Identifier: "h" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example.com", Kind: "out-of-scope"})
	}
	rec := &vdp.Record{
		Domain:   "example.com",
		Programs: []vdp.Program{{Platform: "hackerone", Handle: "example", Matched: matched}},
	}
	prop := Build("example.com", rec, 0)
	p := blockOf(t, prop.Text)
	if len(p.Scope.Out) > maxScopeEntries {
		t.Fatalf("scope.out = %d entries, cap is %d", len(p.Scope.Out), maxScopeEntries)
	}
	if !strings.Contains(strings.Join(prop.Notes, "\n"), "omitted") {
		t.Fatalf("omission note missing: %v", prop.Notes)
	}
}

func TestValidateRejectsBrokenBlocks(t *testing.T) {
	valid := "```policy-json v1\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[\"*.example.com\"],\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"
	if err := Validate(valid); err != nil {
		t.Fatalf("valid block rejected: %v", err)
	}
	tests := []struct {
		name string
		text string
	}{
		{"no block", "# just prose\n"},
		{"bad json", "```policy-json\n{not json}\n```"},
		{"missing version", "```policy-json\n{\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"},
		{"version wrong type", "```policy-json\n{\"version\":\"1\",\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"},
		{"empty domain", "```policy-json\n{\"version\":1,\"domain\":\"\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"},
		{"missing vdp_url", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"},
		{"scope.in wrong type", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":\"*\",\"out\":[]},\"restrictions\":[],\"manual_only\":true}\n```"},
		{"scope missing", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"restrictions\":[],\"manual_only\":true}\n```"},
		{"restrictions missing", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"manual_only\":true}\n```"},
		{"manual_only missing", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[]}\n```"},
		{"allow_scan_start wrong type", "```policy-json\n{\"version\":1,\"domain\":\"example.com\",\"vdp_url\":\"\",\"scope\":{\"in\":[],\"out\":[]},\"restrictions\":[],\"manual_only\":true,\"allow_scan_start\":\"yes\"}\n```"},
	}
	for _, tt := range tests {
		if err := Validate(tt.text); err == nil {
			t.Errorf("%s: expected an error, got none", tt.name)
		}
	}
}

func TestWriteReplacesAtomicallyAndKeepsPrevious(t *testing.T) {
	dir := testtemp.Dir(t)
	path := filepath.Join(dir, "nested", "jsscan.policy.md")
	first := Build("example.com", nil, 0).Text
	second := strings.ReplaceAll(first, "*.example.com", "*.example.org")

	backup, err := Write(path, first)
	if err != nil {
		t.Fatalf("first write: %v", err)
	}
	if backup != "" {
		t.Fatalf("unexpected backup on a fresh write: %q", backup)
	}
	got, _ := os.ReadFile(path)
	if string(got) != first {
		t.Fatal("first write content mismatch")
	}

	backup, err = Write(path, second)
	if err != nil {
		t.Fatalf("second write: %v", err)
	}
	if backup != path+".prev" {
		t.Fatalf("backup = %q, want %q", backup, path+".prev")
	}
	prev, _ := os.ReadFile(backup)
	if string(prev) != first {
		t.Fatal("previous generation not preserved")
	}
	got, _ = os.ReadFile(path)
	if string(got) != second {
		t.Fatal("second write content mismatch")
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("tmp file left behind")
	}

	if _, err := Write(path, "# no block\n"); err == nil {
		t.Fatal("invalid text was written")
	}
	got, _ = os.ReadFile(path)
	if string(got) != second {
		t.Fatal("failed write clobbered the file")
	}
}

func TestDraftParsesLikeTheGateWould(t *testing.T) {
	// The draft must round-trip through the same field checks the extension's
	// parsePolicy performs before the gate trusts a file.
	rec := &vdp.Record{
		Domain:      "example.com",
		SecurityTxt: &vdp.SecurityTxt{Policy: "https://example.com/vdp", Contacts: []string{"mailto:security@example.com"}},
		FetchedAt:   time.Now().UTC(),
	}
	prop := Build("example.com", rec, 1)
	if err := Validate(prop.Text); err != nil {
		t.Fatalf("draft does not validate: %v", err)
	}
	p := blockOf(t, prop.Text)
	raw := []byte(mustBlock(t, prop.Text))
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("block not valid JSON: %v", err)
	}
	for _, key := range []string{"version", "domain", "vdp_url", "scope", "restrictions", "manual_only", "allow_scan_start"} {
		if _, ok := generic[key]; !ok {
			t.Errorf("block missing key %q", key)
		}
	}
	if p.VdpURL != "https://example.com/vdp" {
		t.Errorf("vdp_url = %q", p.VdpURL)
	}
}

func mustBlock(t *testing.T, text string) string {
	t.Helper()
	m := policyBlockRe.FindStringSubmatch(text)
	if m == nil {
		t.Fatal("no block")
	}
	return m[1]
}

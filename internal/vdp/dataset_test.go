package vdp

import (
	"os"
	"path/filepath"
	"testing"

	"jsscan/internal/testtemp"
)

const (
	fixHackerOne = `[
  {"handle":"demo-inc","name":"Demo Inc","url":"https://hackerone.com/demo-inc","offers_bounties":true,"submission_state":"open",
   "targets":{
     "in_scope":[
       {"asset_identifier":"*.demo.net","asset_type":"WILDCARD","eligible_for_bounty":true,"eligible_for_submission":true,"instruction":""},
       {"asset_identifier":"app.demo.net","asset_type":"URL","eligible_for_bounty":false,"eligible_for_submission":true,"instruction":"staging only"}
     ],
     "out_of_scope":[
       {"asset_identifier":"legacy.demo.net","asset_type":"URL","eligible_for_bounty":false,"eligible_for_submission":false,"instruction":""}
     ]}},
  {"handle":"unrelated","name":"Unrelated","url":"https://hackerone.com/unrelated","offers_bounties":false,"submission_state":"open",
   "targets":{"in_scope":[{"asset_identifier":"other.tld","asset_type":"URL","eligible_for_bounty":false,"eligible_for_submission":true,"instruction":""}],"out_of_scope":[]}}
]`

	fixBugcrowd = `[
  {"name":"Demo Bugcrowd","url":"https://bugcrowd.com/demo","max_payout":"$1,500","safe_harbor":"full","allows_disclosure":true,
   "targets":{
     "in_scope":[
       {"type":"website","target":"demo.net","uri":"https://demo.net/","name":"Demo site","ipAddress":""},
       {"type":"api","target":"api.demo.net","uri":"api.demo.net","name":"Demo API","ipAddress":""}
     ],
     "out_of_scope":[
       {"type":"website","target":"junk.demo.net","uri":"junk.demo.net","name":"","ipAddress":""}
     ]}},
  {"name":"Nothing Here","url":"https://bugcrowd.com/nothing","max_payout":"$0","targets":{"in_scope":[{"type":"website","target":"elsewhere.tld","uri":"","name":"","ipAddress":""}],"out_of_scope":[]}}
]`

	fixIntigriti = `[
  {"handle":"demo-vdp","company_handle":"demo","name":"Demo VDP","url":"https://app.intigriti.com/programs/demo/demo-vdp","status":"open","min_bounty":0,"max_bounty":0,
   "targets":{
     "in_scope":[
       {"type":"url","endpoint":"demo.net","description":"All Demo services"},
       {"type":"url","endpoint":"all","description":"The scope includes all digital services of Demo, third-party systems excluded unless listed."}
     ],
     "out_of_scope":[
       {"type":"url","endpoint":"shop.demo.net","description":""}
     ]}}
]`

	fixYesWeHack = `[
  {"id":4242,"name":"Demo YWH","public":true,"disabled":false,"min_bounty":0,"max_bounty":"5000",
   "targets":{"in_scope":[{"target":"*.demo.net","type":"web-application"}],"out_of_scope":[]}},
  {"id":"abc-1","name":"Disabled YWH","public":true,"disabled":true,"min_bounty":0,"max_bounty":0,
   "targets":{"in_scope":[{"target":"demo.net","type":"web-application"}],"out_of_scope":[]}}
]`

	fixDiodb = `[
  {"program_name":"Demo Own VDP","policy_url":"https://demo.net/security/policy","policy_url_status":"alive","offers_bounty":"no","securitytxt_url":"https://demo.net/.well-known/security.txt","contact_email":"security@demo.net","safe_harbor":"partial","public_disclosure":"co-ordinated"},
  {"program_name":"internetnz.nz","policy_url":"https://registry.internetnz.nz/about/vulnerability-disclosure-policy/","policy_url_status":"alive","offers_bounty":"no","securitytxt_url":"","contact_email":"security@internetnz.net.nz","safe_harbor":"partial","public_disclosure":"co-ordinated"},
  {"program_name":"Dead Link VDP","policy_url":"https://dead.example.org/policy","policy_url_status":"dead","offers_bounty":"yes","securitytxt_url":"","contact_url":"https://dead.example.org/report","safe_harbor":"none","public_disclosure":"discretionary","disclosure_timeline_days":90}
]`
)

func writeFixtures(t *testing.T, dir string, names ...string) {
	t.Helper()
	files := map[string]string{
		"hackerone_data.json":     fixHackerOne,
		"bugcrowd_data.json":      fixBugcrowd,
		"intigriti_data.json":     fixIntigriti,
		"yeswehack_data.json":     fixYesWeHack,
		"diodb_program_list.json": fixDiodb,
	}
	if len(names) == 0 {
		for n := range files {
			names = append(names, n)
		}
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(files[n]), 0o644); err != nil {
			t.Fatalf("write fixture %s: %v", n, err)
		}
	}
}

func findProgram(t *testing.T, ps []Program, platform, handle string) Program {
	t.Helper()
	for _, p := range ps {
		if p.Platform == platform && p.Handle == handle {
			return p
		}
	}
	t.Fatalf("program %s/%s not found in %d results", platform, handle, len(ps))
	return Program{}
}

func hasMatch(p Program, ident, kind string) bool {
	for _, m := range p.Matched {
		if m.Identifier == ident && m.Kind == kind {
			return true
		}
	}
	return false
}

func TestLoadMatchesAcrossPlatforms(t *testing.T) {
	dir := testtemp.Dir(t)
	writeFixtures(t, dir)
	programs, status := LoadMatches(dir, "demo.net")

	if len(status) != 5 {
		t.Fatalf("statuses = %d, want 5", len(status))
	}
	for _, s := range status {
		if s.Error != "" || s.Bytes == 0 {
			t.Fatalf("status %s: err=%q bytes=%d", s.Platform, s.Error, s.Bytes)
		}
	}
	if len(programs) != 6 {
		t.Fatalf("programs = %d, want 6 (one per platform, plus the disabled one — discovery keeps disabled/closed programmes visible with their state)", len(programs))
	}

	h1 := findProgram(t, programs, "hackerone", "demo-inc")
	if !hasMatch(h1, "*.demo.net", "wildcard") {
		t.Fatalf("h1 wildcard match missing: %#v", h1.Matched)
	}
	if !hasMatch(h1, "app.demo.net", "child") {
		t.Fatalf("h1 child match missing: %#v", h1.Matched)
	}
	if !hasMatch(h1, "legacy.demo.net", "out-of-scope") {
		t.Fatalf("h1 out-of-scope match missing: %#v", h1.Matched)
	}
	if !h1.InScopeMatch() || !h1.OffersBounties || h1.State != "open" {
		t.Fatalf("h1 flags: %#v", h1)
	}
	for _, a := range h1.InScope {
		if a.Identifier == "*.demo.net" && (a.EligibleForBounty == nil || !*a.EligibleForBounty) {
			t.Fatal("h1 wildcard eligibility must be explicit true")
		}
		if a.Identifier == "app.demo.net" && (a.EligibleForBounty == nil || *a.EligibleForBounty) {
			t.Fatal("h1 app eligibility must be explicit false, not nil")
		}
	}

	bc := findProgram(t, programs, "bugcrowd", "")
	if !hasMatch(bc, "https://demo.net/", "exact") {
		t.Fatalf("bugcrowd exact match on raw identifier missing: %#v", bc.Matched)
	}
	if !hasMatch(bc, "junk.demo.net", "out-of-scope") {
		t.Fatalf("bugcrowd out-of-scope missing: %#v", bc.Matched)
	}
	if !bc.OffersBounties {
		t.Fatal("bugcrowd $1,500 payout must read as offers-bounties")
	}

	in := findProgram(t, programs, "intigriti", "demo-vdp")
	if !hasMatch(in, "demo.net", "exact") || hasMatch(in, "all", "exact") {
		t.Fatalf("intigriti matching wrong: %#v", in.Matched)
	}
	if !hasMatch(in, "shop.demo.net", "out-of-scope") {
		t.Fatalf("intigriti out-of-scope missing: %#v", in.Matched)
	}

	ywh := findProgram(t, programs, "yeswehack", "4242")
	if !hasMatch(ywh, "*.demo.net", "wildcard") {
		t.Fatalf("yeswehack wildcard missing: %#v", ywh.Matched)
	}
	if ywh.URL != "https://yeswehack.com/programs/4242" {
		t.Fatalf("yeswehack url = %q", ywh.URL)
	}
	if !ywh.OffersBounties {
		t.Fatal("yeswehack 5000 bounty must read as offers-bounties")
	}

	ywhDisabled := findProgram(t, programs, "yeswehack", "abc-1")
	if ywhDisabled.State != "disabled" {
		t.Fatalf("disabled programme must carry its state, got %q", ywhDisabled.State)
	}
	if !hasMatch(ywhDisabled, "demo.net", "exact") {
		t.Fatalf("disabled programme scope must still be visible: %#v", ywhDisabled.Matched)
	}

	dd := findProgram(t, programs, "disclose.io", "")
	if !hasMatch(dd, "https://demo.net/.well-known/security.txt", "securitytxt") {
		t.Fatalf("diodb securitytxt association missing: %#v", dd.Matched)
	}
	if !hasMatch(dd, "https://demo.net/security/policy", "policy-host") {
		t.Fatalf("diodb policy-host association missing: %#v", dd.Matched)
	}
	if dd.OffersBounties || dd.State != "" {
		t.Fatalf("diodb own-VDP flags: %#v", dd)
	}
	if !dd.InScopeMatch() {
		t.Fatal("association matches are in-scope leads, not exclusions")
	}
}

func TestDiodbAssociationAndDeadPolicy(t *testing.T) {
	dir := testtemp.Dir(t)
	writeFixtures(t, dir)

	// policy page hosted on a subdomain of the queried domain, plus a
	// domain-shaped programme name
	programs, _ := LoadMatches(dir, "internetnz.nz")
	pp := findProgram(t, programs, "disclose.io", "")
	if !hasMatch(pp, "https://registry.internetnz.nz/about/vulnerability-disclosure-policy/", "policy-host") {
		t.Fatalf("internetnz policy-host match missing: %#v", pp.Matched)
	}
	if !hasMatch(pp, "internetnz.nz", "name") {
		t.Fatalf("internetnz name match missing: %#v", pp.Matched)
	}

	// a dead policy link is still discovered, with its state visible
	programs, _ = LoadMatches(dir, "dead.example.org")
	dead := findProgram(t, programs, "disclose.io", "")
	if dead.State != "policy-dead" {
		t.Fatalf("dead policy state = %q", dead.State)
	}
	if !dead.OffersBounties {
		t.Fatal("offers_bounty=yes must read as offers-bounties")
	}
	if !hasMatch(dead, "https://dead.example.org/policy", "policy-host") {
		t.Fatalf("dead-link policy-host match missing: %#v", dead.Matched)
	}
}

func TestLoadMatchesMissingDumpsArePerFile(t *testing.T) {
	dir := testtemp.Dir(t)
	writeFixtures(t, dir, "hackerone_data.json")
	programs, status := LoadMatches(dir, "demo.net")
	if len(programs) != 1 {
		t.Fatalf("programs = %d, want only the hackerone fixture", len(programs))
	}
	missing := 0
	for _, s := range status {
		if s.Error == "not downloaded" {
			missing++
		}
	}
	if missing != 4 {
		t.Fatalf("missing-dump statuses = %d, want 4", missing)
	}
}

func TestRelate(t *testing.T) {
	cases := []struct {
		domain, host, want string
	}{
		{"demo.net", "demo.net", "exact"},
		{"demo.net", "*.demo.net", "wildcard"},
		{"app.demo.net", "*.demo.net", "wildcard"},
		{"app.demo.net", "demo.net", "parent"},
		{"demo.net", "app.demo.net", "child"},
		{"demo.net", "other.tld", ""},
		{"demo.net", "all", ""},
		{"demo.net", "*", ""},
		{"demo.net", "com", ""},
		{"demo.net", "", ""},
		{"", "demo.net", ""},
		{"demo.net", "*.com", ""},
	}
	for _, c := range cases {
		if got := relate(c.domain, c.host); got != c.want {
			t.Fatalf("relate(%q,%q) = %q, want %q", c.domain, c.host, got, c.want)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"HTTPS://App.Demo.NET/path?x=1", "app.demo.net"},
		{"demo.net:8443", "demo.net"},
		{"*.demo.net.", "*.demo.net"},
		{"http://data-api.example.com/", "data-api.example.com"},
		{"  demo.net  ", "demo.net"},
		{"all", "all"},
	}
	for _, c := range cases {
		if got := normalizeHost(c.in); got != c.want {
			t.Fatalf("normalizeHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMatchMessyIdentifiers(t *testing.T) {
	cases := []struct {
		ident, domain, want string
	}{
		{"arlo.com (subdomains impacting production customer-facing services)", "arlo.com", "exact"},
		{"intercomassets.com / *.intercomcdn.com", "intercomassets.com", "exact"},
		{"intercomassets.com / *.intercomcdn.com", "static.intercomcdn.com", "wildcard"},
		{"bugcrowd.com/auth/*", "bugcrowd.com", "exact"},
		{"dell.com/*", "dell.com", "exact"},
		{"emakina.nl ", "emakina.nl", "exact"},
		{"https://app.demo.net:8443/x?y=1", "app.demo.net", "exact"},
		{"all", "demo.net", ""},
		{"*", "demo.net", ""},
	}
	for _, c := range cases {
		p := Program{InScope: []Asset{{Identifier: c.ident}}}
		m := matchProgram(c.domain, p)
		got := ""
		if len(m) > 0 {
			got = m[0].Kind
		}
		if got != c.want {
			t.Fatalf("matchProgram(%q, %q) kind = %q, want %q", c.ident, c.domain, got, c.want)
		}
	}
}

func TestBountiful(t *testing.T) {
	cases := []struct {
		v    any
		want bool
	}{
		{"$1,500", true},
		{"5000", true},
		{5000.0, true},
		{"$0", false},
		{0.0, false},
		{"", false},
		{nil, false},
		{"negotiable", false},
	}
	for _, c := range cases {
		if got := bountiful(c.v); got != c.want {
			t.Fatalf("bountiful(%#v) = %v, want %v", c.v, got, c.want)
		}
	}
}

// TestRealDumps exercises the matcher against the actual cached dumps. It is
// opt-in because it reads machine-local files that are refreshed hourly:
//
//	VDP_CACHE=/tmp/opencode/vdp_cache VDP_TEST_DOMAIN=acme.com go test ./internal/vdp -run TestRealDumps -v
func TestRealDumps(t *testing.T) {
	dir := os.Getenv("VDP_CACHE")
	domain := os.Getenv("VDP_TEST_DOMAIN")
	if dir == "" || domain == "" {
		t.Skip("set VDP_CACHE and VDP_TEST_DOMAIN to run against the real dumps")
	}
	programs, status := LoadMatches(dir, domain)
	for _, s := range status {
		t.Logf("dump %-10s %9d bytes  age %s  err=%q", s.Platform, s.Bytes, s.ModTime.Format("2006-01-02 15:04"), s.Error)
	}
	for _, p := range programs {
		flag := "VDP "
		if p.OffersBounties {
			flag = "bounty"
		}
		t.Logf("%s %-10s %-24s matched %d entries  state=%q  %s", flag, p.Platform, p.Handle, len(p.Matched), p.State, p.URL)
		for _, m := range p.Matched {
			t.Logf("    %-12s %s", m.Kind, m.Identifier)
		}
	}
	if len(programs) == 0 {
		t.Logf("no programmes matched %s", domain)
	}
}

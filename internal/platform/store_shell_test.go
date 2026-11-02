package platform

import (
	"context"
	"testing"

	"jsscan/internal/testtemp"
)

// TestGetScanShellDropsDataRows pins the §3.66 shell: the scan-open read keeps
// the page-level detail (names, hosts, rollup, crawl summary) and drops the two
// big row tables; every row-carrying read keeps its semantics.
func TestGetScanShellDropsDataRows(t *testing.T) {
	trueVal := true
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	opts := Options{Domain: "example.com", Live: true, AutoCrawl: &trueVal}
	if _, err := st.CreateScan("scan1", opts); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnum("scan1", EnumSummary{Counts: map[string]int{"unique": 1}}, []NameRow{{Name: "www.example.com", Sources: []string{"ct"}}}); err != nil {
		t.Fatal(err)
	}
	tv := true
	if err := st.SaveLive("scan1", LiveSummary{Counts: map[string]int{"alive": 1}}, []HostRow{{Host: "www.example.com", Status: "alive", Code: 200, TLSValid: &tv}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCrawl("scan1", CrawlSummary{Mode: "max", Counts: map[string]int{"urls": 1}}, []URLRow{{Host: "www.example.com", URL: "https://www.example.com/", StatusCode: 200, Kind: "page", Source: "seed"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSecrets("scan1", []SecretRow{{Type: "slack_token", Value: "xoxb-test-value", Severity: "critical", SourceURL: "https://www.example.com/app.js"}, {Type: "github_token", Value: "ghp_test_value", Severity: "high"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertParams("scan1", []ParamRow{{Host: "www.example.com", ParamName: "q", ParamType: "query", SourceURL: "https://www.example.com/"}}); err != nil {
		t.Fatal(err)
	}

	shell, err := st.GetScanShell("scan1")
	if err != nil {
		t.Fatal(err)
	}
	if shell.Secrets != nil {
		t.Fatalf("shell carries %d secret rows; must be nil", len(shell.Secrets))
	}
	if shell.Params != nil {
		t.Fatalf("shell carries %d param rows; must be nil", len(shell.Params))
	}
	// §3.106: the shell drops the hosts and names arrays too — they were 7.5 MB
	// of every scan-open and SSE refresh on the reference estate — and carries
	// the count-level view instead. The tabs fetch the rows through /hosts and
	// /names; the row-iterating reads keep filling the arrays.
	if shell.Hosts != nil || shell.Names != nil {
		t.Fatalf("shell carries hosts=%d names=%d; both must be nil", len(shell.Hosts), len(shell.Names))
	}
	if shell.NameCount != 1 {
		t.Fatalf("shell name_count = %d, want 1", shell.NameCount)
	}
	if shell.HostSummary == nil || shell.HostSummary.Total != 1 || shell.HostSummary.AliveInScope != 1 || shell.HostSummary.ByStatus["alive"] != 1 {
		t.Fatalf("shell host summary = %+v, want total=1 alive_in_scope=1", shell.HostSummary)
	}
	if shell.Scope == nil || shell.Scope.AliveInScope != 1 {
		t.Fatalf("shell scope = %+v, want alive_in_scope=1", shell.Scope)
	}
	if shell.Crawl == nil || shell.Crawl.Mode != "max" {
		t.Fatalf("shell lost the crawl summary: %+v", shell.Crawl)
	}
	if shell.SecretRollup == nil || shell.SecretRollup.Rows != 2 {
		t.Fatalf("shell lost the secret rollup: %+v", shell.SecretRollup)
	}
	// §3.66: the rollup must carry severity and triage coverage on its own — the
	// Pi scan-detail tool reads the shell, and "0 secrets" would be a lie.
	if len(shell.SecretRollup.BySeverity) != 2 || shell.SecretRollup.BySeverity["critical"] != 1 {
		t.Fatalf("rollup missed by_severity: %+v", shell.SecretRollup.BySeverity)
	}
	if shell.SecretRollup.PolicyKnown != 0 {
		t.Fatalf("rollup counted UNCLASSIFIED as triage-known: %+v", shell.SecretRollup.PolicyKnown)
	}

	full, err := st.GetScan("scan1")
	if err != nil {
		t.Fatal(err)
	}
	if len(full.Secrets) != 2 || len(full.Params) != 1 {
		t.Fatalf("GetScan must keep filling rows: secrets=%d params=%d", len(full.Secrets), len(full.Params))
	}
	if len(full.Hosts) != 1 || len(full.Names) != 1 {
		t.Fatalf("GetScan must keep filling hosts/names: %d/%d", len(full.Hosts), len(full.Names))
	}
	summary, err := st.GetScanSummary("scan1")
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.Secrets) != 2 || len(summary.Params) != 1 {
		t.Fatalf("GetScanSummary must keep filling rows: secrets=%d params=%d", len(summary.Secrets), len(summary.Params))
	}
}

// TestSecretVerdictCounts pins the light verdict counter the verify response
// uses: checked splits live vs not-confirmed and NULL stays unchecked.
func TestSecretVerdictCounts(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("scan1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSecrets("scan1", []SecretRow{
		{Type: "slack_token", Value: "xoxb-live"},
		{Type: "api_key", Value: "dead-key"},
		{Type: "api_key", Value: "unchecked-key"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSecretVerdict("scan1", "slack_token", "xoxb-live", true, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSecretVerdict("scan1", "api_key", "dead-key", false, "provider refused"); err != nil {
		t.Fatal(err)
	}
	checked, live, notConfirmed, err := st.SecretVerdictCounts(context.Background(), "scan1")
	if err != nil {
		t.Fatal(err)
	}
	if checked != 2 || live != 1 || notConfirmed != 1 {
		t.Fatalf("verdict counts: checked=%d live=%d notConfirmed=%d, want 2/1/1", checked, live, notConfirmed)
	}
}

// TestGetAllParamsMatchesPayloadRows pins the Parameters tab read: the full set
// with the same backfill/skeleton treatment the payload rows used to carry.
func TestGetAllParamsMatchesPayloadRows(t *testing.T) {
	trueVal := true
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("scan1", Options{Domain: "example.com", AutoCrawl: &trueVal}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCrawl("scan1", CrawlSummary{Mode: "max", Counts: map[string]int{"urls": 1}}, []URLRow{
		{Host: "www.example.com", URL: "https://www.example.com/users/42", StatusCode: 200, Kind: "page", Source: "seed", Method: "GET"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertParams("scan1", []ParamRow{{Host: "www.example.com", ParamName: "id", ParamType: "path", SourceURL: "https://www.example.com/users/42"}}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.GetAllParams("scan1")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ParamName != "id" {
		t.Fatalf("GetAllParams: %+v", rows)
	}
}

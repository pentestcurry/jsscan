// Command seed writes a synthetic scan into a scanner store.
//
// The stress suite needs a scan that has data — URLs, params, secrets,
// findings, nuclei results, auth-diff rows, evidence — so that every tab and
// every button in the dashboard has something real to render. A real scan
// cannot be used for that: the live stage and the evidence verifier refuse
// to dial a loopback address (internal/netguard), and a real target must not
// be scanned by a test.
//
// The data is invented. Nothing here reaches the network.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"jsscan/internal/platform"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: seed <data-dir> [scan-id] [domain]")
		os.Exit(2)
	}
	dir := os.Args[1]
	scanID := "stress0000000000000000000000000000"
	domain := "fixture.test"
	if len(os.Args) > 2 {
		scanID = os.Args[2]
	}
	if len(os.Args) > 3 {
		domain = os.Args[3]
	}

	store, err := platform.OpenStore(filepath.Join(dir, "scans.db"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "open store: %v\n", err)
		os.Exit(1)
	}
	defer store.Close()

	yes := true
	opts := platform.Options{
		Domain:       domain,
		Live:         true,
		AutoCrawl:    &yes,
		AuthDiff:     true,
		Sources:      []string{"certspotter"},
		Tools:        []string{"nuclei"},
		Unlimited:    true,
		IgnoreRobots: true,
	}
	if _, err := store.CreateScan(scanID, opts); err != nil {
		fmt.Fprintf(os.Stderr, "create scan: %v\n", err)
		os.Exit(1)
	}

	// -- the live check ------------------------------------------------------
	hosts := []platform.HostRow{
		{Host: domain, Status: "alive", IPs: []string{"127.0.0.1"}, Code: 200, ElapsedMS: 42, ContentLength: 1024, TechHints: []string{"nginx"}},
		{Host: "api." + domain, Status: "alive", IPs: []string{"127.0.0.1"}, Code: 200, ElapsedMS: 31, ContentLength: 512},
		{Host: "old." + domain, Status: "dead", ElapsedMS: 12, Reason: "no DNS record"},
		{Host: "uat." + domain, Status: "alive", Code: 200, ElapsedMS: 20, OutOfScope: true},
	}
	if err := store.SaveLive(scanID, platform.LiveSummary{Counts: map[string]int{"alive": 3, "dead": 1, "out_of_scope": 1}}, hosts); err != nil {
		fmt.Fprintf(os.Stderr, "save live: %v\n", err)
		os.Exit(1)
	}

	// -- the enumeration ------------------------------------------------------
	names := []platform.NameRow{
		{Name: domain, Sources: []string{"certspotter"}},
		{Name: "api." + domain, Sources: []string{"certspotter", "subfinder-json"}},
		{Name: "old." + domain, Sources: []string{"subfinder-json"}},
		{Name: "uat." + domain, Sources: []string{"subfinder-json"}},
	}
	summary := platform.EnumSummary{
		Counts:           map[string]int{"total": 4, "confirmed": 1, "sole": 3},
		SourceCounts:     map[string]int{"certspotter": 2, "subfinder-json": 4},
		SourceNameCounts: map[string]int{"certspotter": 2, "subfinder-json": 4},
		SourceSoleCounts: map[string]int{"certspotter": 1, "subfinder-json": 3},
		SourceDurations:  map[string]int{"certspotter": 120, "subfinder-json": 800},
	}
	if err := store.SaveEnum(scanID, summary, names); err != nil {
		fmt.Fprintf(os.Stderr, "save enum: %v\n", err)
		os.Exit(1)
	}

	// -- the crawl -----------------------------------------------------------
	urls := []platform.URLRow{
		{Host: domain, URL: "https://" + domain + "/", StatusCode: 200, ContentType: "text/html", Title: "Fixture App", Kind: "page", Source: "crawl", BodyHash: "h1"},
		{Host: domain, URL: "https://" + domain + "/app.js", StatusCode: 200, ContentType: "application/javascript", Kind: "js", Source: "crawl", BodyHash: "h2"},
		{Host: domain, URL: "https://" + domain + "/login", StatusCode: 200, ContentType: "text/html", Kind: "page", Source: "crawl", BodyHash: "h3"},
		{Host: domain, URL: "https://" + domain + "/missing-page", StatusCode: 200, ContentType: "text/html", Kind: "page", Source: "crawl", BodyHash: "h4"},
		{Host: "api." + domain, URL: "https://api." + domain + "/api/v1/users/1", StatusCode: 200, ContentType: "application/json", Kind: "api", Source: "crawl", Method: "GET", BodyHash: "h5"},
		{Host: "api." + domain, URL: "https://api." + domain + "/api/v1/users/{id}", StatusCode: 200, Kind: "api", Source: "route-candidate", Method: "GET", Unverified: true},
		{Host: "api." + domain, URL: "https://api." + domain + "/openapi.json", StatusCode: 200, ContentType: "application/json", Kind: "api", Source: "crawl", BodyHash: "h6"},
		{Host: "uat." + domain, URL: "https://uat." + domain + "/", StatusCode: 200, Kind: "page", Source: "crawl", OutOfScope: true, BodyHash: "h7"},
	}
	crawlSummary := platform.CrawlSummary{Mode: "unlimited", Counts: map[string]int{"page": 3, "js": 1, "api": 3, "out_of_scope": 1}}
	if err := store.SaveCrawl(scanID, crawlSummary, urls); err != nil {
		fmt.Fprintf(os.Stderr, "save crawl: %v\n", err)
		os.Exit(1)
	}

	// -- the secrets ---------------------------------------------------------
	secretRows := []platform.SecretRow{
		{Type: "google_api_key", Value: "AIzaSyD-1234567890abcdefghijklmnopqrstu", SourceURL: "https://" + domain + "/app.js", LineNumber: 2, Severity: "high", Description: "Google API key", Entropy: 4.1, Confidence: "high", ASTSinkType: "config"},
		{Type: "slack_token", Value: "xoxb-2345678901-2345678901-abcdefghijklmnop", SourceURL: "https://" + domain + "/app.js", LineNumber: 3, Severity: "critical", Description: "Slack bot token", Confidence: "high"},
		{Type: "jwt", Value: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk", SourceURL: "https://" + domain + "/app.js", LineNumber: 4, Severity: "medium", Description: "JWT", Confidence: "medium"},
		{Type: "password", Value: "%filtered% [masked]", SourceURL: "https://" + domain + "/login", LineNumber: 7, Severity: "medium", Description: "Hardcoded password", Note: "the value was masked by the target"},
	}
	if err := store.InsertSecrets(scanID, secretRows); err != nil {
		fmt.Fprintf(os.Stderr, "insert secrets: %v\n", err)
		os.Exit(1)
	}

	// -- the parameters ------------------------------------------------------
	paramRows := []platform.ParamRow{
		{ScanID: scanID, Host: "api." + domain, ParamName: "expand", SourceURL: "https://api." + domain + "/api/v1/users/1", ParamType: "query", HTTPMethod: "GET", Endpoint: "/api/v1/users/{id}"},
		{ScanID: scanID, Host: "api." + domain, ParamName: "profileId", SourceURL: "https://api." + domain + "/app.js", ParamType: "body_json", HTTPMethod: "POST", Endpoint: "/api/v1/profile"},
		{ScanID: scanID, Host: "api." + domain, ParamName: "orderId", SourceURL: "https://api." + domain + "/app.js", ParamType: "path", HTTPMethod: "GET", Endpoint: "/api/v1/orders/{orderId}"},
		{ScanID: scanID, Host: domain, ParamName: "q", SourceURL: "https://" + domain + "/search", ParamType: "query", HTTPMethod: "GET", Endpoint: "/search"},
	}
	if err := store.InsertParams(scanID, paramRows); err != nil {
		fmt.Fprintf(os.Stderr, "insert params: %v\n", err)
		os.Exit(1)
	}

	// -- the findings --------------------------------------------------------
	findings := []platform.FindingRow{
		{Kind: "postmessage", Severity: "medium", Score: 60, Host: domain, URL: "https://" + domain + "/app.js", Evidence: "postMessage(", Detail: "a postMessage handler without an origin check"},
		{Kind: "dom_sink", Severity: "low", Score: 30, Host: domain, URL: "https://" + domain + "/app.js", Evidence: "innerHTML", Detail: "a DOM sink fed by a query parameter"},
		{Kind: "header", Severity: "low", Score: 20, Host: "api." + domain, URL: "https://api." + domain + "/", Evidence: "X-Powered-By", Detail: "the server names its stack"},
	}
	if err := store.SaveFindings(scanID, findings); err != nil {
		fmt.Fprintf(os.Stderr, "save findings: %v\n", err)
		os.Exit(1)
	}

	// -- the nuclei pass -----------------------------------------------------
	nuclei := []platform.NucleiResultRow{
		{TemplateID: "misconfiguration/headers", Template: "headers", Type: "http", Host: "api." + domain, MatchedAt: "https://api." + domain + "/", MatcherName: "content-type", Severity: "info", Tags: []string{"misconfig"}, Description: "the response names its stack", Timestamp: time.Now()},
		{TemplateID: "exposure/default-login", Template: "default-login", Type: "http", Host: domain, MatchedAt: "https://" + domain + "/login", MatcherName: "login", Severity: "medium", Tags: []string{"default-login"}, Description: "a default login page", Timestamp: time.Now()},
	}
	if err := store.SaveNuclei(scanID, platform.NucleiSummary{Count: 2, Severities: map[string]int{"info": 1, "medium": 1}, Tags: map[string]int{"misconfig": 1, "default-login": 1}}, nuclei); err != nil {
		fmt.Fprintf(os.Stderr, "save nuclei: %v\n", err)
		os.Exit(1)
	}

	// -- the auth diff -------------------------------------------------------
	authDiff := []platform.AuthDiffRow{
		{ScanID: scanID, Host: "api." + domain, URL: "https://api." + domain + "/api/v1/users/1", Method: "GET", AuthStatus: 200, UnauthStatus: 401, Verdict: "ok", SecondID: "unauthenticated"},
		{ScanID: scanID, Host: "api." + domain, URL: "https://api." + domain + "/api/v1/orders", Method: "GET", AuthStatus: 200, UnauthStatus: 200, Verdict: "potential_bac", Note: "the endpoint answers an anonymous caller with the same body", SecondID: "unauthenticated"},
	}
	if err := store.SaveAuthDiff(scanID, authDiff); err != nil {
		fmt.Fprintf(os.Stderr, "save authdiff: %v\n", err)
		os.Exit(1)
	}

	// -- the evidence --------------------------------------------------------
	evidence := []platform.EvidenceRow{
		{Source: "openapi", Host: "api." + domain, Kind: "spec", URL: "https://api." + domain + "/openapi.json", Path: "/openapi.json", Method: "GET", StatusCode: 200, Title: "Fixture API", Detail: `{"openapi":"3.0.0","paths":{"/api/v1/users/{id}":{"get":{}}}}`, FetchedAt: time.Now()},
		{Source: "openapi", Host: "api." + domain, Kind: "operation", URL: "https://api." + domain + "/api/v1/users/{id}", Path: "/api/v1/users/{id}", Method: "GET", StatusCode: 200, Title: "Get a user", Detail: `{"summary":"Get a user"}`, FetchedAt: time.Now()},
	}
	if err := store.SaveEvidence(scanID, evidence); err != nil {
		fmt.Fprintf(os.Stderr, "save evidence: %v\n", err)
		os.Exit(1)
	}

	if err := store.SetStatus(scanID, platform.StatusDone, ""); err != nil {
		fmt.Fprintf(os.Stderr, "set status: %v\n", err)
		os.Exit(1)
	}
	if err := store.SetWarnings(scanID, []string{"stress: the enumeration source certspotter returned 2 names"}); err != nil {
		fmt.Fprintf(os.Stderr, "set warnings: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("%s %s\n", scanID, domain)
}

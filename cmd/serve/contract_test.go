package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jsscan/internal/platform"
	"jsscan/internal/testtemp"
)

// testServer creates a test server with a temporary database.
func testServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv, _ := testServerWithStore(t)
	return srv
}

// testServerWithStore is testServer plus the store, for tests that need to
// seed a scan before reading it back.
func testServerWithStore(t *testing.T) (*httptest.Server, *platform.Store) {
	t.Helper()
	tmpDir := testtemp.Dir(t)
	dbPath := filepath.Join(tmpDir, "test.db")
	store, err := platform.OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	// Ensure store is closed before temp dir cleanup
	t.Cleanup(func() {
		_ = store.Close()
	})
	hub := platform.NewHub()
	runner := platform.NewRunner(store, hub)

	srv := &server{
		store:      store,
		hub:        hub,
		runner:     runner,
		policyPath: filepath.Join(tmpDir, "policy.md"),
	}

	mux := http.NewServeMux()
	srv.routes(mux)

	return httptest.NewServer(withLocalAccess(mux)), store
}

// TestEnumSummaryQualityFieldsSurviveTheAPI pins the wire shape of the
// enumeration quality counters: the name-based counts a reader needs to judge
// a run, and the number of candidates the DNS check removed.
func TestEnumSummaryQualityFieldsSurviveTheAPI(t *testing.T) {
	srv, store := testServerWithStore(t)
	defer srv.Close()

	if _, err := store.CreateScan("s1", platform.Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	summary := platform.EnumSummary{
		Counts: map[string]int{
			"unique": 3, "confirmed": 1, "sole": 2, "dropped_unresolvable": 4,
		},
		SourceCounts:     map[string]int{"subfinder-json": 3},
		SourceNameCounts: map[string]int{"subfinder-json": 3, "findomain": 2},
		SourceSoleCounts: map[string]int{"subfinder-json": 2},
	}
	if err := store.SaveEnum("s1", summary, nil); err != nil {
		t.Fatal(err)
	}

	res, err := http.Get(srv.URL + "/api/scans/s1")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	var body struct {
		Enum struct {
			Counts           map[string]int `json:"counts"`
			SourceNameCounts map[string]int `json:"source_name_counts"`
			SourceSoleCounts map[string]int `json:"source_sole_counts"`
		} `json:"enum"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Enum.Counts["confirmed"] != 1 || body.Enum.Counts["sole"] != 2 {
		t.Errorf("counts = %v, want confirmed 1 and sole 2", body.Enum.Counts)
	}
	if body.Enum.Counts["dropped_unresolvable"] != 4 {
		t.Errorf("dropped_unresolvable = %d, want 4", body.Enum.Counts["dropped_unresolvable"])
	}
	if body.Enum.SourceNameCounts["subfinder-json"] != 3 || body.Enum.SourceSoleCounts["subfinder-json"] != 2 {
		t.Errorf("source name/sole counts = %v / %v", body.Enum.SourceNameCounts, body.Enum.SourceSoleCounts)
	}
}

func TestAPIContract(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	client := &http.Client{Timeout: 5 * time.Second}

	tests := []struct {
		name       string
		method     string
		path       string
		body       string
		wantCode   int
		wantBody   string
		wantHeader string
	}{
		{
			name:     "health check",
			method:   "GET",
			path:     "/api/health",
			wantCode: 200,
			wantBody: `"ok"`,
		},
		{
			name:     "tools status",
			method:   "GET",
			path:     "/api/tools",
			wantCode: 200,
			wantBody: `"registry"`,
		},
		{
			name:     "module registry",
			method:   "GET",
			path:     "/api/modules",
			wantCode: 200,
			wantBody: `"jsscan"`,
		},
		{
			name:     "network recon mounts under its module base",
			method:   "GET",
			path:     "/api/m/netvapt/runs",
			wantCode: 200,
			wantBody: `"runs"`,
		},
		{
			name:     "network recon stop answers 404 for a missing run",
			method:   "POST",
			path:     "/api/m/netvapt/runs/nope/stop",
			wantCode: 404,
			wantBody: "not found",
		},
		{
			name:     "list scans empty",
			method:   "GET",
			path:     "/api/scans",
			wantCode: 200,
			wantBody: `[]`,
		},
		{
			name:     "create scan missing domain",
			method:   "POST",
			path:     "/api/scans",
			body:     `{"live":true}`,
			wantCode: 400,
			wantBody: "domain is required",
		},
		{
			name:     "create scan invalid JSON",
			method:   "POST",
			path:     "/api/scans",
			body:     `not json`,
			wantCode: 400,
			wantBody: "invalid JSON",
		},
		{
			name:     "get scan not found",
			method:   "GET",
			path:     "/api/scans/nonexistent",
			wantCode: 404,
			wantBody: "scan not found",
		},
		{
			name:     "export invalid format",
			method:   "GET",
			path:     "/api/scans/nonexistent/export?format=bogus",
			wantCode: 404,
			wantBody: "scan not found",
		},
		{
			name:     "invalid URL filter",
			method:   "GET",
			path:     "/api/scans/nonexistent/urls?filter=bogus",
			wantCode: 400,
			wantBody: "invalid URI filter",
		},
		{
			name:     "agent state with no session",
			method:   "GET",
			path:     "/api/agent/state",
			wantCode: 200,
			wantBody: `"connected": false`,
		},
		{
			name:     "agent events initially empty",
			method:   "GET",
			path:     "/api/agent/events",
			wantCode: 200,
			wantBody: `[]`,
		},
		{
			name:     "create valid scan",
			method:   "POST",
			path:     "/api/scans",
			body:     `{"domain":"test.example.com","live":false}`,
			wantCode: 202,
			wantBody: `"status"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var req *http.Request
			var err error
			if tc.body != "" {
				req, err = http.NewRequest(tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			} else {
				req, err = http.NewRequest(tc.method, srv.URL+tc.path, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")

			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()

			if res.StatusCode != tc.wantCode {
				t.Errorf("status = %d, want %d", res.StatusCode, tc.wantCode)
			}

			if tc.wantBody != "" {
				body, _ := io.ReadAll(res.Body)
				if !strings.Contains(string(body), tc.wantBody) {
					t.Errorf("body missing %q: %s", tc.wantBody, string(body))
				}
			}

			if tc.wantHeader != "" {
				if res.Header.Get(tc.wantHeader) == "" {
					t.Errorf("missing header %s", tc.wantHeader)
				}
			}
		})
	}
}

func TestScanCRUD(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	client := &http.Client{Timeout: 30 * time.Second}

	// 1. Create scan
	createReq := `{"domain":"test.example.com","live":false}`
	res, err := client.Post(srv.URL+"/api/scans", "application/json", strings.NewReader(createReq))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	if res.StatusCode != 202 {
		t.Fatalf("create scan: status %d", res.StatusCode)
	}

	var createResp map[string]any
	json.NewDecoder(res.Body).Decode(&createResp)
	scanID := createResp["id"].(string)
	if scanID == "" {
		t.Fatal("no scan ID returned")
	}

	// 2. Get scan
	res, err = client.Get(srv.URL + "/api/scans/" + scanID)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	if res.StatusCode != 200 {
		t.Fatalf("get scan: status %d", res.StatusCode)
	}

	var scan platform.Scan
	json.NewDecoder(res.Body).Decode(&scan)
	if scan.ID != scanID {
		t.Fatalf("scan ID mismatch: %s vs %s", scan.ID, scanID)
	}
	if scan.Domain != "test.example.com" {
		t.Fatalf("domain mismatch: %s", scan.Domain)
	}

	// 3. List scans
	res, err = client.Get(srv.URL + "/api/scans")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	if res.StatusCode != 200 {
		t.Fatalf("list scans: status %d", res.StatusCode)
	}

	var scans []platform.ScanListItem
	json.NewDecoder(res.Body).Decode(&scans)
	if len(scans) != 1 {
		t.Fatalf("expected 1 scan, got %d", len(scans))
	}

	// 4. Test stop (should work even if scan is done)
	res, err = client.Post(srv.URL+"/api/scans/"+scanID+"/stop", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	// May return 409 if already done, or 200 if stopped
	_ = res.StatusCode

	// 5. Test export formats
	formats := []string{"json", "names", "alive", "alive-all", "excluded", "urls", "urls-all", "js", "routes"}
	for _, fmt := range formats {
		res, err = client.Get(srv.URL + "/api/scans/" + scanID + "/export?format=" + fmt)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("export %s: status %d", fmt, res.StatusCode)
		}
	}

	// 6. Test delete
	req, _ := http.NewRequest("DELETE", srv.URL+"/api/scans/"+scanID, nil)
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	if res.StatusCode != 200 {
		t.Fatalf("delete scan: status %d", res.StatusCode)
	}

	// 7. Verify deleted
	res, err = client.Get(srv.URL + "/api/scans/" + scanID)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("expected 404 after delete, got %d", res.StatusCode)
	}
}

func TestExclusionEndpoints(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	client := &http.Client{Timeout: 10 * time.Second}

	// Create scan
	createReq := `{"domain":"test.example.com","live":false}`
	res, err := client.Post(srv.URL+"/api/scans", "application/json", strings.NewReader(createReq))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	var createResp map[string]any
	json.NewDecoder(res.Body).Decode(&createResp)
	scanID := createResp["id"].(string)

	// Test host exclusions
	excludeReq := `{"text":"test.example.com\nother.example.com"}`
	res, err = client.Post(srv.URL+"/api/scans/"+scanID+"/exclude", "application/json", strings.NewReader(excludeReq))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("exclude hosts: status %d", res.StatusCode)
	}

	// Clear host exclusions
	req, _ := http.NewRequest("DELETE", srv.URL+"/api/scans/"+scanID+"/exclude", nil)
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("clear exclude: status %d", res.StatusCode)
	}

	// Test URL exclusions
	urlExcludeReq := `{"text":"https://test.example.com/logout\ncdn.example.com"}`
	res, err = client.Post(srv.URL+"/api/scans/"+scanID+"/exclude-urls", "application/json", strings.NewReader(urlExcludeReq))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("exclude urls: status %d, body: %s", res.StatusCode, string(body))
	}

	// Clear URL exclusions
	req, _ = http.NewRequest("DELETE", srv.URL+"/api/scans/"+scanID+"/exclude-urls", nil)
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("clear url exclude: status %d", res.StatusCode)
	}
}

func TestCrawlEndpoints(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	client := &http.Client{Timeout: 10 * time.Second}

	// Create scan
	createReq := `{"domain":"test.example.com","live":false}`
	res, err := client.Post(srv.URL+"/api/scans", "application/json", strings.NewReader(createReq))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()

	var createResp map[string]any
	json.NewDecoder(res.Body).Decode(&createResp)
	scanID := createResp["id"].(string)

	// Wait for scan to complete
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		res, err = client.Get(srv.URL + "/api/scans/" + scanID)
		if err != nil {
			t.Fatal(err)
		}
		var scan map[string]any
		json.NewDecoder(res.Body).Decode(&scan)
		res.Body.Close()
		if scan["status"] == "done" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	// Test clear crawl
	req, _ := http.NewRequest("DELETE", srv.URL+"/api/scans/"+scanID+"/crawl", nil)
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("clear crawl: status %d", res.StatusCode)
	}

	// Test start crawl (will fail because no in-scope alive hosts)
	crawlReq := `{"mode":"mild"}`
	res, err = client.Post(srv.URL+"/api/scans/"+scanID+"/crawl", "application/json", strings.NewReader(crawlReq))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	// Should fail with 409 because no in-scope alive hosts
	if res.StatusCode != 409 && res.StatusCode != 400 {
		t.Fatalf("start crawl: expected 409/400, got %d", res.StatusCode)
	}
}

func TestLoopbackEnforcement(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	client := &http.Client{Timeout: 5 * time.Second}

	// Test non-loopback Host header
	req, _ := http.NewRequest("GET", srv.URL+"/api/health", nil)
	req.Host = "example.com"
	req.Header.Set("Origin", "http://example.com")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("expected 403 for non-loopback Host, got %d", res.StatusCode)
	}

	// Test non-loopback Origin
	req, _ = http.NewRequest("GET", srv.URL+"/api/health", nil)
	req.Header.Set("Origin", "http://example.com")
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("expected 403 for non-loopback Origin, got %d", res.StatusCode)
	}

	// Test OPTIONS request (should be forbidden)
	req, _ = http.NewRequest("OPTIONS", srv.URL+"/api/health", nil)
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("expected 403 for OPTIONS, got %d", res.StatusCode)
	}
}

func TestDashboardExportsAndParams(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()
	client := &http.Client{Timeout: 10 * time.Second}

	createReq := `{"domain":"dash.example.com","live":false}`
	res, err := client.Post(srv.URL+"/api/scans", "application/json", strings.NewReader(createReq))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 202 {
		t.Fatalf("create scan: status %d", res.StatusCode)
	}
	var createResp map[string]any
	json.NewDecoder(res.Body).Decode(&createResp)
	scanID := createResp["id"].(string)

	// Wait for scan to reach a terminal state so exports are stable.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		res, err = client.Get(srv.URL + "/api/scans/" + scanID)
		if err != nil {
			t.Fatal(err)
		}
		var sc map[string]any
		json.NewDecoder(res.Body).Decode(&sc)
		res.Body.Close()
		if s, _ := sc["status"].(string); s == "done" || s == "error" || s == "stopped" {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	formats := []string{"json", "names", "alive", "alive-all", "excluded", "takeovers", "cnames",
		"urls", "urls-all", "js", "routes", "routes-verified", "params", "params-wordlist", "skeletons", "secrets-high"}
	for _, fmt := range formats {
		res, err = client.Get(srv.URL + "/api/scans/" + scanID + "/export?format=" + fmt)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("export %s: status %d", fmt, res.StatusCode)
		}
	}

	res, err = client.Get(srv.URL + "/api/scans/" + scanID + "/params")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("params: status %d", res.StatusCode)
	}

	res, err = client.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	// The shell is module-neutral since the platform host landed: the brand and
	// the tool list are filled from /api/modules by app.js, so the served HTML
	// no longer names one tool. What must hold is that the shell and the tool
	// switcher are there for the script to fill.
	if res.StatusCode != 200 || !strings.Contains(string(body), `id="app"`) ||
		!strings.Contains(string(body), `id="tool-switcher"`) {
		t.Fatalf("index: status %d, body=%d bytes", res.StatusCode, len(body))
	}

	res, err = client.Get(srv.URL + "/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "getElementById") {
		t.Fatalf("app.js: status %d, missing content", res.StatusCode)
	}
}

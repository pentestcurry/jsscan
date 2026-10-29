package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"jsscan/internal/platform"
)

// §3.66 made the scan payload a shell: the two big row tables no longer travel
// with it — the Secrets tab fetches /secrets and the Parameters tab
// /params?all=1. These tests pin both endpoints and the shell itself.
func TestShellPayloadAndRowEndpoints(t *testing.T) {
	srv, store := testServerWithStore(t)
	defer srv.Close()

	if _, err := store.CreateScan("scan1", platform.Options{Domain: "example.com", Live: true, AutoCrawl: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCrawl("scan1", platform.CrawlSummary{Mode: "max", Counts: map[string]int{"urls": 1}}, []platform.URLRow{
		{Host: "www.example.com", URL: "https://www.example.com/", StatusCode: 200, Kind: "page", Source: "seed"},
	}); err != nil {
		t.Fatal(err)
	}
	theValue := "xoxb-verbatim-secret-value"
	if err := store.InsertSecrets("scan1", []platform.SecretRow{
		{Type: "slack_token", Value: theValue, Severity: "critical", SourceURL: "https://www.example.com/app.js"},
		{Type: "github_token", Value: "ghp_second_value", Severity: "high"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertParams("scan1", []platform.ParamRow{
		{Host: "www.example.com", ParamName: "q", ParamType: "query", SourceURL: "https://www.example.com/"},
		{Host: "www.example.com", ParamName: "id", ParamType: "path", SourceURL: "https://www.example.com/users/42"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetStatus("scan1", platform.StatusDone, ""); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 30 * time.Second}

	// The scan payload is a shell: no secret rows, no param rows.
	res, err := client.Get(srv.URL + "/api/scans/scan1")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/scans/scan1: %d", res.StatusCode)
	}
	if strings.Contains(string(body), theValue) {
		t.Fatal("the scan payload still carries a secret value; the shell dropped the rows")
	}
	var scan struct {
		Secrets []json.RawMessage `json:"secrets"`
		Params  []json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &scan); err != nil {
		t.Fatal(err)
	}
	if len(scan.Secrets) != 0 || len(scan.Params) != 0 {
		t.Fatalf("shell payload carries rows: secrets=%d params=%d", len(scan.Secrets), len(scan.Params))
	}

	// /secrets serves the rows verbatim — never masked.
	res, err = client.Get(srv.URL + "/api/scans/scan1/secrets")
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /secrets: %d", res.StatusCode)
	}
	if !strings.Contains(string(body), theValue) {
		t.Fatal("/secrets must serve the value verbatim; masking is against the standing rule")
	}
	var secrets struct {
		Secrets []platform.SecretRow `json:"secrets"`
		Total   int                  `json:"total"`
	}
	if err := json.Unmarshal(body, &secrets); err != nil {
		t.Fatal(err)
	}
	if secrets.Total != 2 || len(secrets.Secrets) != 2 {
		t.Fatalf("/secrets total=%d rows=%d, want 2/2", secrets.Total, len(secrets.Secrets))
	}

	// /params?all=1 returns the whole set, not a 500-capped page.
	res, err = client.Get(srv.URL + "/api/scans/scan1/params?all=1")
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /params?all=1: %d", res.StatusCode)
	}
	var params struct {
		Params []platform.ParamRow `json:"params"`
		Total  int                 `json:"total"`
	}
	if err := json.Unmarshal(body, &params); err != nil {
		t.Fatal(err)
	}
	if params.Total != 2 || len(params.Params) != 2 {
		t.Fatalf("/params?all=1 total=%d rows=%d, want 2/2", params.Total, len(params.Params))
	}

	// The verify endpoint's verdict counts come from the store query, not from
	// loading rows — and the response's scan is still a shell. The exact
	// verdicts depend on what the providers answered (offline here: refused),
	// so the endpoint numbers are pinned against the store's own counts.
	res, err = client.Post(srv.URL+"/api/scans/scan1/verify-secrets", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST verify-secrets: %d", res.StatusCode)
	}
	var verdict struct {
		Checked      int `json:"checked"`
		Verified     int `json:"verified"`
		NotConfirmed int `json:"not_confirmed"`
		Scan         struct {
			Secrets []json.RawMessage `json:"secrets"`
		} `json:"scan"`
	}
	if err := json.Unmarshal(body, &verdict); err != nil {
		t.Fatal(err)
	}
	checked, live, notConfirmed, err := store.SecretVerdictCounts(context.Background(), "scan1")
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Checked != checked || verdict.Verified != live || verdict.NotConfirmed != notConfirmed {
		t.Fatalf("verify counts endpoint=%+v store=%d/%d/%d", verdict, checked, live, notConfirmed)
	}
	if verdict.Checked != 2 {
		t.Fatalf("verify checked=%d, want 2 (both types carry verifiers)", verdict.Checked)
	}
	if verdict.Verified+verdict.NotConfirmed != verdict.Checked {
		t.Fatalf("verdict counts do not add up: %+v", verdict)
	}
	if len(verdict.Scan.Secrets) != 0 {
		t.Fatalf("verify response carries %d secret rows", len(verdict.Scan.Secrets))
	}
}

func boolPtr(v bool) *bool { return &v }

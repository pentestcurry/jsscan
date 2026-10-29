package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jsscan/internal/harnesspolicy"
	"jsscan/internal/platform"
	"jsscan/internal/testtemp"
	"jsscan/internal/vdp"
)

// policyTestServer builds a test server whose policy path points into a temp
// directory, so approve tests never touch the real harness policy file.
func policyTestServer(t *testing.T) (*httptest.Server, *platform.Store, string) {
	t.Helper()
	tmpDir := testtemp.Dir(t)
	store, err := platform.OpenStore(filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	hub := platform.NewHub()
	srv := &server{
		store:      store,
		hub:        hub,
		runner:     platform.NewRunner(store, hub),
		policyPath: filepath.Join(tmpDir, "policy", "jsscan.policy.md"),
	}
	mux := http.NewServeMux()
	srv.routes(mux)
	ts := httptest.NewServer(withLocalAccess(mux))
	t.Cleanup(ts.Close)
	return ts, store, srv.policyPath
}

func seedVDPRecord(t *testing.T, store *platform.Store, rec *vdp.Record) {
	t.Helper()
	body, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	if err := store.SaveVDPRecord(rec.Domain, rec.Verdict(), rec.FetchedAt, body); err != nil {
		t.Fatalf("SaveVDPRecord: %v", err)
	}
}

func TestPolicyProposalEndpoint(t *testing.T) {
	ts, store, policyPath := policyTestServer(t)
	seedVDPRecord(t, store, &vdp.Record{
		Domain:      "example.com",
		FetchedAt:   time.Now().UTC(),
		SecurityTxt: &vdp.SecurityTxt{Policy: "https://example.com/vdp"},
		PolicyPages: []*vdp.PolicyPage{{URL: "https://example.com/vdp", Source: "security.txt", Status: 200, Raw: "rules"}},
		Programs: []vdp.Program{{
			Platform: "hackerone", Handle: "example", URL: "https://hackerone.com/example",
			Matched: []vdp.Matched{{Identifier: "status.example.com", Kind: "out-of-scope"}},
		}},
	})

	client := &http.Client{Timeout: 5 * time.Second}
	res, err := client.Get(ts.URL + "/api/policy/proposal?domain=EXAMPLE.com")
	if err != nil {
		t.Fatalf("GET proposal: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	var out struct {
		Domain     string                `json:"domain"`
		PolicyPath string                `json:"policy_path"`
		HasRecord  bool                  `json:"has_record"`
		HasCurrent bool                  `json:"has_current"`
		Proposal   string                `json:"proposal"`
		Entries    []harnesspolicy.Entry `json:"entries"`
		Notes      []string              `json:"notes"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Domain != "example.com" {
		t.Errorf("domain = %q", out.Domain)
	}
	if out.PolicyPath != policyPath {
		t.Errorf("policy_path = %q, want %q", out.PolicyPath, policyPath)
	}
	if !out.HasRecord {
		t.Error("has_record should be true")
	}
	if out.HasCurrent {
		t.Error("has_current should be false before any approve")
	}
	if err := harnesspolicy.Validate(out.Proposal); err != nil {
		t.Fatalf("proposal does not validate: %v", err)
	}
	var sawOut, sawIn bool
	for _, e := range out.Entries {
		if e.Section == "out" && e.Value == "status.example.com" {
			sawOut = true
		}
		if e.Section == "in" && e.Value == "*.example.com" {
			sawIn = true
		}
	}
	if !sawIn || !sawOut {
		t.Errorf("entries missing estate default or platform out-of-scope: %+v", out.Entries)
	}
	if len(out.Notes) == 0 {
		t.Error("notes should explain provenance")
	}

	// Missing domain is a caller error.
	res, err = client.Get(ts.URL + "/api/policy/proposal")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("no-domain status = %d, want 400", res.StatusCode)
	}

	// A domain without a stored record still drafts (estate defaults only).
	res, err = client.Get(ts.URL + "/api/policy/proposal?domain=unseen.example")
	if err != nil {
		t.Fatal(err)
	}
	var plain struct {
		HasRecord bool   `json:"has_record"`
		Proposal  string `json:"proposal"`
	}
	if err := json.NewDecoder(res.Body).Decode(&plain); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if plain.HasRecord {
		t.Error("has_record should be false for an unknown domain")
	}
	if err := harnesspolicy.Validate(plain.Proposal); err != nil {
		t.Fatalf("default-only proposal does not validate: %v", err)
	}
}

func TestPolicyApproveEndpoint(t *testing.T) {
	ts, _, policyPath := policyTestServer(t)
	client := &http.Client{Timeout: 5 * time.Second}
	draft := harnesspolicy.Build("example.com", nil, 0).Text

	post := func(body any) (*http.Response, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		res, err := client.Post(ts.URL+"/api/policy/approve", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST approve: %v", err)
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res, out
	}

	// First approval writes the file, no backup.
	res, out := post(map[string]string{"domain": "example.com", "text": draft})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("approve status = %d (%v)", res.StatusCode, out)
	}
	if out["ok"] != true || out["path"] != policyPath || out["backup"] != "" {
		t.Fatalf("unexpected response: %v", out)
	}
	if sha, _ := out["sha256"].(string); len(sha) != 64 {
		t.Fatalf("sha256 = %q", out["sha256"])
	}
	got, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("approved file not written: %v", err)
	}
	if string(got) != draft {
		t.Fatal("file content mismatch")
	}

	// The operator edits the draft; a second approval keeps the previous file.
	edited := strings.ReplaceAll(draft, "*.example.com", "*.example.org")
	res, out = post(map[string]string{"domain": "example.com", "text": edited})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("second approve status = %d (%v)", res.StatusCode, out)
	}
	if out["backup"] != policyPath+".prev" {
		t.Fatalf("backup = %v", out["backup"])
	}
	prev, err := os.ReadFile(policyPath + ".prev")
	if err != nil || string(prev) != draft {
		t.Fatalf("previous generation not preserved: %v", err)
	}

	// Invalid text is refused with the validator's message.
	res, out = post(map[string]string{"domain": "example.com", "text": "# prose only, no block"})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid text status = %d, want 400 (%v)", res.StatusCode, out)
	}
	if !strings.Contains(out["error"].(string), "policy-json") {
		t.Fatalf("error does not mention the missing block: %v", out["error"])
	}

	// A domain mismatch between request and text is refused.
	mismatch := harnesspolicy.Build("other.example", nil, 0).Text
	res, out = post(map[string]string{"domain": "example.com", "text": mismatch})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("mismatch status = %d, want 400 (%v)", res.StatusCode, out)
	}

	// Unparsable request bodies are caller errors, not writes.
	raw, _ := json.Marshal([]string{"not", "an", "object"})
	res, err = client.Post(ts.URL+"/api/policy/approve", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad body status = %d, want 400", res.StatusCode)
	}
	got, _ = os.ReadFile(policyPath)
	if string(got) != edited {
		t.Fatal("a rejected request clobbered the approved file")
	}
}

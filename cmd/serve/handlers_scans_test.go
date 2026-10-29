package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

// Only the dashboard's start form opts into the harness-policy auto-draft.
// The same endpoint without the header (the Pi jsscan_scan_start path) must
// leave the operator's policy file alone.
func TestCreateScanAutoPolicyHeader(t *testing.T) {
	ts, store, _ := policyTestServer(t)
	client := ts.Client()

	start := func(withHeader bool, bodyAuto bool) string {
		t.Helper()
		body := `{"domain":"app.example.com","live":false}`
		if bodyAuto {
			// The body field must be ignored; only the dashboard header opts in.
			body = `{"domain":"app.example.com","live":false,"auto_policy":true}`
		}
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/scans", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if withHeader {
			req.Header.Set("X-JSSCAN-Auto-Policy", "1")
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /api/scans: %v", err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusAccepted {
			t.Fatalf("status = %d", res.StatusCode)
		}
		var out struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if out.ID == "" {
			t.Fatal("response carried no scan id")
		}
		return out.ID
	}

	with := start(true, false)
	sc, err := store.GetScan(with)
	if err != nil {
		t.Fatal(err)
	}
	if !sc.Options.AutoPolicy {
		t.Fatal("dashboard start did not persist auto_policy")
	}

	without := start(false, true)
	sc, err = store.GetScan(without)
	if err != nil {
		t.Fatal(err)
	}
	if sc.Options.AutoPolicy {
		t.Fatal("a JSON body field enabled auto_policy without the dashboard header")
	}
}

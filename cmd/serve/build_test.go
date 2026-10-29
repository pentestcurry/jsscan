package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestBuildStampIsServedWithTheShell pins the wiring behind the build-drift
// notice.
//
// The dashboard's UI is embedded in the binary: a rebuilt server serves a new
// UI while an open tab keeps the old one, and the page then renders stale
// numbers as if they were live. The shell carries the build it was served
// with, and the server reports the build it is serving now — when the two
// differ, the page says so.
//
// If the shell lost its stamp, or the endpoint drifted from it, the notice
// would never fire and the tab would quietly go stale again.
func TestBuildStampIsServedWithTheShell(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	res, err := http.Get(srv.URL + "/api/build")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	var payload struct {
		Build string `json:"build"`
	}
	if err := json.NewDecoder(res.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Build == "" {
		t.Fatal("build stamp is empty")
	}

	page, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer page.Body.Close()
	shell, err := io.ReadAll(page.Body)
	if err != nil {
		t.Fatal(err)
	}
	html := string(shell)
	if strings.Contains(html, "{{BUILD}}") {
		t.Error("the shell still carries the unreplaced build placeholder")
	}
	if !strings.Contains(html, `name="jsscan-build" content="`+payload.Build+`"`) {
		t.Errorf("the shell does not carry the served build stamp %q", payload.Build)
	}
	// The page reads the stamp through this exact selector. If the shell and
	// the script drift apart, the notice never fires and a stale tab goes
	// quietly stale again — which is the failure this whole mechanism exists
	// to prevent.
	script, err := uiFS.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), `meta[name="jsscan-build"]`) {
		t.Error("app.js does not read the shell's build stamp — the drift notice would never fire")
	}

	// The stamp must be stable for the life of the process: a restarted server
	// serving the same binary must not nag a page that is already current.
	again, err := http.Get(srv.URL + "/api/build")
	if err != nil {
		t.Fatal(err)
	}
	defer again.Body.Close()
	var second struct {
		Build string `json:"build"`
	}
	if err := json.NewDecoder(again.Body).Decode(&second); err != nil {
		t.Fatal(err)
	}
	if second.Build != payload.Build {
		t.Errorf("build stamp changed between requests: %q then %q", payload.Build, second.Build)
	}
}

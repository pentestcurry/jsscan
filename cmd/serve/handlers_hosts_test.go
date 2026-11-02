package main

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"jsscan/internal/platform"
)

// §3.106: the shell carries host/names counts only, so the rows arrive through
// these two endpoints. The pins: the hosts arrive exclusion-applied, the names
// endpoint filters and pages, and both answer 404 for an unknown scan (§3.60).
func TestHostsAndNamesEndpoints(t *testing.T) {
	srv, store := testServerWithStore(t)
	defer srv.Close()

	tv := true
	if _, err := store.CreateScan("scan1", platform.Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveEnum("scan1", platform.EnumSummary{Counts: map[string]int{"unique": 2}}, []platform.NameRow{
		{Name: "api.example.com", Sources: []string{"ct"}},
		{Name: "www.example.com", Sources: []string{"ct", "subfinder"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveLive("scan1", platform.LiveSummary{Counts: map[string]int{"alive": 1}}, []platform.HostRow{
		{Host: "www.example.com", Status: "alive", Code: 200, TLSValid: &tv},
		{Host: "api.example.com", Status: "dead"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetStatus("scan1", platform.StatusDone, ""); err != nil {
		t.Fatal(err)
	}
	if err := store.SetExclusions("scan1", []string{"api.example.com"}); err != nil {
		t.Fatalf("exclude: %v", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}

	// The scan payload is a shell: no hosts array, no names array, counts instead.
	res, err := client.Get(srv.URL + "/api/scans/scan1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	var sh struct {
		Hosts       []platform.HostRow `json:"hosts"`
		Names       []platform.NameRow `json:"names"`
		HostSummary *struct {
			Total        int            `json:"total"`
			AliveInScope int            `json:"alive_in_scope"`
			OutOfScope   int            `json:"out_of_scope"`
			ByStatus     map[string]int `json:"by_status"`
		} `json:"host_summary"`
		NameCount int `json:"name_count"`
	}
	if err := json.Unmarshal(body, &sh); err != nil {
		t.Fatal(err)
	}
	if sh.Hosts != nil || sh.Names != nil {
		t.Fatalf("shell carries hosts=%d names=%d; both must be absent", len(sh.Hosts), len(sh.Names))
	}
	if sh.NameCount != 2 || sh.HostSummary == nil || sh.HostSummary.Total != 2 || sh.HostSummary.OutOfScope != 1 || sh.HostSummary.AliveInScope != 1 {
		t.Fatalf("shell summary: name_count=%d summary=%+v", sh.NameCount, sh.HostSummary)
	}

	// /hosts: full rows, exclusions applied (api.example.com marked out of scope).
	res, err = client.Get(srv.URL + "/api/scans/scan1/hosts")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	var hr struct {
		Hosts []platform.HostRow `json:"hosts"`
		Total int                `json:"total"`
	}
	if err := json.Unmarshal(body, &hr); err != nil {
		t.Fatal(err)
	}
	if hr.Total != 2 || len(hr.Hosts) != 2 {
		t.Fatalf("/hosts total=%d rows=%d, want 2/2", hr.Total, len(hr.Hosts))
	}
	for _, h := range hr.Hosts {
		if h.Host == "api.example.com" && !h.OutOfScope {
			t.Errorf("api.example.com not marked out of scope on /hosts")
		}
	}

	// /names: filter + page; total describes the whole set, matched the page.
	res, err = client.Get(srv.URL + "/api/scans/scan1/names?q=api&limit=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	var nr struct {
		Names    []platform.NameRow `json:"names"`
		Total    int                `json:"total"`
		Matched  int                `json:"matched"`
	}
	if err := json.Unmarshal(body, &nr); err != nil {
		t.Fatal(err)
	}
	if nr.Total != 2 || nr.Matched != 1 || len(nr.Names) != 1 || nr.Names[0].Name != "api.example.com" {
		t.Fatalf("/names total=%d matched=%d rows=%+v, want 2/1/api", nr.Total, nr.Matched, nr.Names)
	}

	for _, path := range []string{"/api/scans/nosuch/hosts", "/api/scans/nosuch/names"} {
		res, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", path, res.StatusCode)
		}
	}
}

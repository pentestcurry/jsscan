package main

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"jsscan/internal/platform"
)

// The §3.78/§3.79 data (source-map names, module bindings) was persisted with
// store readers but no HTTP endpoint; these tests pin the two reads and the
// §3.60 rule that an unknown scan answers 404 rather than an empty 200.
func TestSourceNamesAndModuleExportsEndpoints(t *testing.T) {
	srv, store := testServerWithStore(t)
	defer srv.Close()

	if _, err := store.CreateScan("scan1", platform.Options{Domain: "example.com", Live: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertSourceNames("scan1", "www.example.com", "https://www.example.com/app.js.map", []string{"createOrder", "fetchUser"}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertSourceNames("scan1", "www.example.com", "https://www.example.com/vendor.js.map", []string{"zip"}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertModuleExports("scan1", []platform.ModuleExportRow{
		{Host: "www.example.com", SourceURL: "https://www.example.com/app.js", ModuleID: "42", ExportedSymbol: "createOrder", RefURL: "https://www.example.com/checkout.js"},
		{Host: "www.example.com", SourceURL: "https://www.example.com/app.js", ModuleID: "42", ExportedSymbol: "fetchUser", RefURL: "https://www.example.com/profile.js"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetStatus("scan1", platform.StatusDone, ""); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 10 * time.Second}

	// Source names: grouped by map, names verbatim, total is the honest row count.
	res, err := client.Get(srv.URL + "/api/scans/scan1/source-names")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET source-names: %d", res.StatusCode)
	}
	var sn struct {
		Maps []struct {
			Host      string   `json:"host"`
			SourceURL string   `json:"source_url"`
			Count     int      `json:"count"`
			Names     []string `json:"names"`
		} `json:"maps"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(body, &sn); err != nil {
		t.Fatalf("source-names payload: %v", err)
	}
	if sn.Total != 3 {
		t.Errorf("total = %d, want 3", sn.Total)
	}
	if len(sn.Maps) != 2 {
		t.Fatalf("maps = %d, want 2 (grouped by map URL)", len(sn.Maps))
	}
	var appNames []string
	for _, m := range sn.Maps {
		if m.SourceURL == "https://www.example.com/app.js.map" {
			appNames = m.Names
			if m.Count != 2 {
				t.Errorf("app map count = %d, want 2", m.Count)
			}
		}
	}
	if len(appNames) != 2 || appNames[0] != "createOrder" || appNames[1] != "fetchUser" {
		t.Errorf("app map names = %v, want the sorted originals", appNames)
	}

	// Module exports: rows verbatim, total honest, default limit applies to rows only.
	res, err = client.Get(srv.URL + "/api/scans/scan1/module-exports")
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET module-exports: %d", res.StatusCode)
	}
	var me struct {
		Rows  []platform.ModuleExportRow `json:"rows"`
		Total int                        `json:"total"`
	}
	if err := json.Unmarshal(body, &me); err != nil {
		t.Fatalf("module-exports payload: %v", err)
	}
	if me.Total != 2 || len(me.Rows) != 2 {
		t.Fatalf("module-exports total=%d rows=%d, want 2/2", me.Total, len(me.Rows))
	}
	if me.Rows[0].ExportedSymbol != "createOrder" || me.Rows[0].RefURL != "https://www.example.com/checkout.js" {
		t.Errorf("first row = %+v, want the createOrder binding", me.Rows[0])
	}

	// An unknown scan answers 404 on both endpoints — the §3.60 rule.
	for _, path := range []string{"/api/scans/nosuch/source-names", "/api/scans/nosuch/module-exports"} {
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

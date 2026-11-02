package main

import (
	"encoding/json"
	"net/http"
	"testing"

	"jsscan/internal/module"
)

func TestJSScanModuleDescriptor(t *testing.T) {
	d := jsscanModule{}.Descriptor()
	if d.ID != "jsscan" {
		t.Errorf("id = %q, want jsscan", d.ID)
	}
	if !d.Default {
		t.Error("the scanner must be the default module so its root paths keep working")
	}
	if d.Home != "#/scan" {
		t.Errorf("home = %q, want #/scan", d.Home)
	}
	if d.Name == "" || d.Summary == "" {
		t.Errorf("descriptor needs a display name and a summary: %+v", d)
	}
}

// TestModulesEndpointListsEveryToolWithOneDefault pins the shell's contract: one
// fetch gives it the platform name and every tool, grouped by category, with
// the scanner marked as the default.
func TestModulesEndpointListsEveryToolWithOneDefault(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	res, err := http.Get(srv.URL + "/api/modules")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}

	var body struct {
		Brand   string              `json:"brand"`
		Modules []module.Descriptor `json:"modules"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Brand != defaultBrand {
		t.Errorf("brand = %q, want %q", body.Brand, defaultBrand)
	}
	if len(body.Modules) != 2 {
		t.Fatalf("modules = %d, want 2 (scanner + network recon)", len(body.Modules))
	}

	defaults := 0
	seen := map[string]module.Descriptor{}
	for _, m := range body.Modules {
		seen[m.ID] = m
		if m.Default {
			defaults++
		}
		if m.Category == "" {
			t.Errorf("%s has no category; the picker would render it headless", m.ID)
		}
	}
	if defaults != 1 {
		t.Fatalf("defaults = %d, want exactly 1", defaults)
	}
	if m := seen["jsscan"]; !m.Default || m.Home != "#/scan" || m.Category != "Web / AppSec" {
		t.Errorf("jsscan descriptor = %+v", m)
	}
	if m := seen["netvapt"]; m.Default || m.Name != "VAPT Assistant" ||
		m.Home != "#/m/netvapt/engagements" || m.Category != "Network VAPT" {
		t.Errorf("netvapt descriptor = %+v", m)
	}
}

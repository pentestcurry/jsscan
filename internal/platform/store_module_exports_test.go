package platform

import (
	"testing"

	"jsscan/internal/testtemp"
)

func TestInsertModuleExports(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rows := []ModuleExportRow{
		{Host: "app.example.com", SourceURL: "https://app.example.com/src/config.ts",
			ModuleID: "https://app.example.com/src/config", ExportedSymbol: "apiKey",
			RefURL: "https://app.example.com/src/a.ts"},
		{Host: "app.example.com", SourceURL: "https://app.example.com/src/config.ts",
			ModuleID: "https://app.example.com/src/config", ExportedSymbol: "apiKey",
			RefURL: "https://app.example.com/src/b.ts"},
		{Host: "app.example.com", SourceURL: "https://app.example.com/src/config.ts",
			ModuleID: "https://app.example.com/src/config", ExportedSymbol: "apiKey",
			RefURL: "https://app.example.com/src/a.ts"},
	}
	if err := st.InsertModuleExports("s1", rows); err != nil {
		t.Fatal(err)
	}
	got, err := st.ModuleExports("s1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d bindings, want 2 (two importers, one duplicate): %+v", len(got), got)
	}
	if got[0].ExportedSymbol != "apiKey" || got[0].RefURL != "https://app.example.com/src/a.ts" {
		t.Errorf("first binding = %+v", got[0])
	}
}

// TestMigrateModuleExportsPK pins the rebuild that adds ref_url to the key: two
// importers of one symbol are two rows, and an existing row survives.
func TestMigrateModuleExportsPK(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	for _, q := range []string{
		`DROP TABLE scan_module_exports`,
		`CREATE TABLE scan_module_exports (
		  scan_id TEXT NOT NULL,
		  host TEXT NOT NULL,
		  source_url TEXT NOT NULL,
		  module_id TEXT NOT NULL,
		  exported_symbol TEXT NOT NULL,
		  ref_url TEXT NOT NULL DEFAULT '',
		  PRIMARY KEY (scan_id, host, source_url, module_id, exported_symbol))`,
		`INSERT INTO scan_module_exports (scan_id,host,source_url,module_id,exported_symbol,ref_url)
		  VALUES ('s','h','https://h/m.ts','m','sym','https://h/a.ts')`,
	} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.migrateModuleExportsPK(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO scan_module_exports (scan_id,host,source_url,module_id,exported_symbol,ref_url)
		VALUES ('s','h','https://h/m.ts','m','sym','https://h/b.ts')`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM scan_module_exports`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("got %d rows, want 2 (two importers)", n)
	}
}

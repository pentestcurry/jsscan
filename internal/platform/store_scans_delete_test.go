package platform

import (
	"testing"

	"jsscan/internal/testtemp"
)

func openDeleteTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(testtemp.Dir(t) + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// TestDeleteScanRemovesRowsFromEveryScanScopedTable is the behavioural half of
// the cascade pin. Six tables (params, authdiff, findings, module exports,
// source names, evidence runs) were added after DeleteScan was written and were
// never added to its table list, so deleting a scan left their rows behind for
// good. It also seeds a second scan and asserts that scan keeps its rows, which
// fails if a DELETE loses its WHERE clause.
func TestDeleteScanRemovesRowsFromEveryScanScopedTable(t *testing.T) {
	st := openDeleteTestStore(t)

	for _, id := range []string{"del-scan", "keep-scan"} {
		if _, err := st.CreateScan(id, Options{Domain: "example.com"}); err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
	}

	// The seeded tables are listed here rather than taken from
	// scanScopedTables on purpose: deriving the check set from the list under
	// test would let a missing entry pass silently.
	seeded := []struct{ table, query string }{
		{"scan_params", `INSERT INTO scan_params (scan_id,host,param_name) VALUES (?,'h','id')`},
		{"scan_authdiff", `INSERT INTO scan_authdiff (scan_id,host,url) VALUES (?,'h','https://h/api/orders')`},
		{"scan_findings", `INSERT INTO scan_findings (scan_id,kind) VALUES (?,'idor')`},
		{"scan_module_exports", `INSERT INTO scan_module_exports (scan_id,host,source_url,module_id,exported_symbol)
		 VALUES (?,'h','https://h/app.js','m1','fetchOrders')`},
		{"scan_source_names", `INSERT INTO scan_source_names (scan_id,host,source_url,name) VALUES (?,'h','https://h/app.js','fetchOrders')`},
		{"scan_evidence_runs", `INSERT INTO scan_evidence_runs (scan_id,collected_at) VALUES (?,'2026-01-01T00:00:00Z')`},
	}
	for _, id := range []string{"del-scan", "keep-scan"} {
		for _, s := range seeded {
			if _, err := st.db.Exec(s.query, id); err != nil {
				t.Fatalf("seed %s: %v", s.table, err)
			}
		}
	}

	if err := st.DeleteScan("del-scan"); err != nil {
		t.Fatalf("DeleteScan: %v", err)
	}
	if _, err := st.GetScan("del-scan"); err == nil {
		t.Fatal("scan row survived DeleteScan")
	}

	for _, s := range seeded {
		var gone int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM `+s.table+` WHERE scan_id=?`, "del-scan").Scan(&gone); err != nil {
			t.Fatalf("%s: %v", s.table, err)
		}
		if gone != 0 {
			t.Errorf("%s: %d rows survived the delete", s.table, gone)
		}
		var kept int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM `+s.table+` WHERE scan_id=?`, "keep-scan").Scan(&kept); err != nil {
			t.Fatalf("%s: %v", s.table, err)
		}
		if kept != 1 {
			t.Errorf("%s: surviving scan has %d rows, want 1 (delete was not scoped to one scan)", s.table, kept)
		}
	}
}

// TestDeleteScanCoversEveryScanScopedTable is the structural half: it reads the
// live schema for every table with a scan_id column and requires each one to be
// listed in scanScopedTables. A future table that forgets the list fails here
// instead of leaking rows for a year.
func TestDeleteScanCoversEveryScanScopedTable(t *testing.T) {
	st := openDeleteTestStore(t)

	known := make(map[string]bool, len(scanScopedTables))
	for _, name := range scanScopedTables {
		known[name] = true
		var exists int
		if err := st.db.QueryRow(
			`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&exists); err != nil {
			t.Fatalf("look up %q: %v", name, err)
		}
		if exists != 1 {
			t.Errorf("scanScopedTables lists %q, which is not a table in the schema", name)
		}
	}

	tables := scanIDTables(t, st)
	if len(tables) < len(scanScopedTables) {
		t.Fatalf("introspection found %d scan_id tables, fewer than the %d listed: %v",
			len(tables), len(scanScopedTables), tables)
	}
	for _, name := range tables {
		if !known[name] {
			t.Errorf("table %q has a scan_id column but is missing from scanScopedTables, so DeleteScan leaves its rows behind", name)
		}
	}
}

// scanIDTables asks SQLite itself which tables carry a scan_id column. It must
// stay a single statement: the store holds one connection, so iterating a result
// set while issuing another query would deadlock.
func scanIDTables(t *testing.T, st *Store) []string {
	t.Helper()
	rows, err := st.db.Query(`
		SELECT m.name
		FROM sqlite_master AS m
		JOIN pragma_table_info(m.name) AS p
		WHERE m.type = 'table'
		  AND m.name NOT LIKE 'sqlite_%'
		  AND p.name = 'scan_id'
		ORDER BY m.name`)
	if err != nil {
		t.Fatalf("introspect scan_id tables: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("scan_id tables: %v", err)
	}
	return out
}

package platform

import (
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

// TestSharedFlushPersistsAllKinds pins §3.109's happy path: one flush, one
// transaction, all five kinds land.
func TestSharedFlushPersistsAllKinds(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const id = "scan-shared-flush"
	if _, err := st.CreateScan(id, Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}

	bw := st.NewBatchWriter(id, 1000, time.Hour) // no auto-flush interference
	bw.mu.Lock()
	bw.urls = append(bw.urls, URLRow{Host: "www.example.com", URL: "https://www.example.com/", Kind: "page"})
	bw.routes = append(bw.routes, URLRow{Host: "www.example.com", URL: "https://www.example.com/api/x", Kind: "route"})
	bw.params = append(bw.params, ParamRow{Host: "www.example.com", ParamName: "q", ParamType: "query", SourceURL: "https://www.example.com/"})
	bw.secrets = append(bw.secrets, SecretRow{Type: "slack_token", Value: "xoxb-shared-flush", Severity: "critical"})
	bw.findings = append(bw.findings, FindingRow{Kind: "header", Severity: "low", Score: 10, Host: "www.example.com", Evidence: "missing CSP"})
	err = bw.flushLocked()
	bw.mu.Unlock()
	if err != nil {
		t.Fatalf("shared flush: %v", err)
	}
	bw.Close()

	var urls, routes, params, secrets, findings int
	_ = st.db.QueryRow(`SELECT
		(SELECT COUNT(*) FROM scan_urls WHERE scan_id=? AND kind='page'),
		(SELECT COUNT(*) FROM scan_urls WHERE scan_id=? AND kind='route'),
		(SELECT COUNT(*) FROM scan_params WHERE scan_id=?),
		(SELECT COUNT(*) FROM scan_secrets WHERE scan_id=?),
		(SELECT COUNT(*) FROM scan_findings WHERE scan_id=?)`,
		id, id, id, id, id).Scan(&urls, &routes, &params, &secrets, &findings)
	if urls != 1 || routes != 1 || params != 1 || secrets != 1 || findings != 1 {
		t.Fatalf("shared flush lost rows: urls=%d routes=%d params=%d secrets=%d findings=%d", urls, routes, params, secrets, findings)
	}
}

// TestFlushFallbackKeepsTheFailingKind pins the §3.67 semantics under the
// §3.109 shared transaction: a kind whose table is broken is retried alone and
// keeps its rows buffered, while the healthy kinds clear and persist.
func TestFlushFallbackKeepsTheFailingKind(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const id = "scan-flush-fallback"
	if _, err := st.CreateScan(id, Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	// Poison the secrets table: a prepare-time failure, the §3.67 shape.
	if _, err := st.db.Exec(`DROP TABLE scan_secrets`); err != nil {
		t.Fatal(err)
	}

	bw := st.NewBatchWriter(id, 1000, time.Hour)
	bw.mu.Lock()
	bw.secrets = append(bw.secrets, SecretRow{Type: "slack_token", Value: "xoxb-doomed", Severity: "critical"})
	bw.urls = append(bw.urls, URLRow{Host: "www.example.com", URL: "https://www.example.com/ok", Kind: "page"})
	bw.params = append(bw.params, ParamRow{Host: "www.example.com", ParamName: "id", ParamType: "path", SourceURL: "https://www.example.com/u/1"})
	err = bw.flushLocked()
	bw.mu.Unlock()
	if err == nil {
		t.Fatal("flush with a poisoned table returned nil; the failure must surface")
	}
	t.Logf("flush err: %v", err)

// The failing kind's rows stay buffered for the next tick.
	bw.mu.Lock()
	kept := len(bw.secrets)
	clear := len(bw.urls) + len(bw.params)
	bw.mu.Unlock()
	if kept != 1 {
		t.Fatalf("failed kind kept %d rows, want 1 (buffered for the next flush)", kept)
	}
	if clear != 0 {
		t.Fatalf("healthy kinds did not clear: %d rows still buffered", clear)
	}
	// The count cannot reference the dropped table — one query for the
	// healthy kinds, and the poisoned table is expected to be gone entirely.
	var urls, params int
	if err := st.db.QueryRow(`SELECT
		(SELECT COUNT(*) FROM scan_urls WHERE scan_id=?),
		(SELECT COUNT(*) FROM scan_params WHERE scan_id=?)`, id, id).Scan(&urls, &params); err != nil {
		t.Fatalf("count healthy kinds: %v", err)
	}
	if urls != 1 || params != 1 {
		t.Fatalf("healthy kinds not persisted: urls=%d params=%d", urls, params)
	}
	var secrets int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM scan_secrets WHERE scan_id=?`, id).Scan(&secrets); err == nil && secrets != 0 {
		t.Fatalf("poisoned kind persisted %d rows; nothing should land", secrets)
	}
}

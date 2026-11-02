package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

// TestOpenStoreRecoversLeftoverWAL pins the 2026-10-19 data-loss fix. The
// documented way to stop the server is SIGTERM (the graceful path only listens
// for SIGINT and can block on the store), and SIGTERM cannot checkpoint — so a
// leftover -wal on disk is the normal post-stop state, holding committed
// transactions. applyPragmas used to os.Remove() the -wal/-shm sidecars at
// every start, silently discarding them instead of letting SQLite recover.
func TestOpenStoreRecoversLeftoverWAL(t *testing.T) {
	dir := testtemp.Dir(t)
	dbPath := filepath.Join(dir, "scans.db")
	st, err := OpenStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// A marker written shortly before the "crash": it stays in the WAL because
	// nothing here reaches the auto-checkpoint threshold.
	if err := st.SaveVDPRecord("example.com", "none", time.Now(), []byte(`{"marker":"leftover-wal"}`)); err != nil {
		t.Fatal(err)
	}

	// Snapshot db + wal + shm while the writer is still open — the exact
	// on-disk trio a SIGTERM'd process leaves behind.
	snap := testtemp.Dir(t)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(dbPath + suffix)
		if err != nil {
			t.Fatalf("read %s: %v", dbPath+suffix, err)
		}
		if err := os.WriteFile(filepath.Join(snap, "scans.db"+suffix), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// A fresh start must recover the leftover WAL, not discard it.
	st2, err := OpenStore(filepath.Join(snap, "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	body, verdict, _, found, err := st2.GetVDPRecord("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("record lost: the leftover -wal was removed at startup instead of being recovered")
	}
	if verdict != "none" || !strings.Contains(string(body), "leftover-wal") {
		t.Fatalf("record corrupted: verdict=%q body=%s", verdict, body)
	}
}

func openWALReaderStore(t *testing.T) *Store {
	t.Helper()
	dir := testtemp.Dir(t)
	st, err := OpenStore(filepath.Join(dir, "wal.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if st.reader == nil {
		t.Skip("read-only reader pool unavailable: journal mode is not WAL")
	}
	return st
}

// An uncommitted write must not block the reader, and the reader must stay on
// the previous snapshot until the writer commits.
func TestWALReaderSeesThePreviousSnapshot(t *testing.T) {
	st := openWALReaderStore(t)
	if _, err := st.CreateScan("wal-scan", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	tx, err := st.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO scan_exclusions(scan_id, host) VALUES (?, ?)`, "wal-scan", "pending.example"); err != nil {
		t.Fatal(err)
	}

	done := make(chan int, 1)
	go func() {
		var n int
		_ = st.readDB().QueryRow(`SELECT COUNT(*) FROM scan_exclusions WHERE scan_id=?`, "wal-scan").Scan(&n)
		done <- n
	}()
	select {
	case n := <-done:
		if n != 0 {
			t.Errorf("reader saw an uncommitted row: count=%d", n)
		}
	case <-time.After(5 * time.Second):
		_ = tx.Rollback()
		t.Fatal("reader blocked behind the writer's uncommitted transaction")
	}

	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.readDB().QueryRow(`SELECT COUNT(*) FROM scan_exclusions WHERE scan_id=?`, "wal-scan").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("reader did not see the committed row: count=%d", n)
	}
}

// A checkpoint while a reader holds a snapshot must complete without error.
func TestWALCheckpointWithAnOpenReader(t *testing.T) {
	st := openWALReaderStore(t)
	if _, err := st.CreateScan("wal-cp", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	rtx, err := st.readDB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rtx.Rollback() }()
	var n int
	if err := rtx.QueryRow(`SELECT COUNT(*) FROM scans`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := st.db.Exec(`PRAGMA wal_checkpoint(PASSIVE);`)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("checkpoint with an open reader failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint blocked behind an open reader past busy_timeout")
	}
}

// The reader is read-only, and closing it leaves the writer usable.
func TestWALReaderIsReadOnlyAndIndependent(t *testing.T) {
	st := openWALReaderStore(t)
	if _, err := st.readDB().Exec(`INSERT INTO scans(id, domain, status, started_at) VALUES ('nope','x','queued','')`); err == nil {
		t.Error("the read-only handle accepted a write")
	}
	_ = st.reader.Close()
	st.reader = nil
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM scans`).Scan(&n); err != nil {
		t.Fatalf("writer unusable after closing the reader: %v", err)
	}
	if _, err := st.CreateScan("after-close", Options{Domain: "example.com"}); err != nil {
		t.Fatalf("writer write after closing the reader: %v", err)
	}
}

// The wired heavy read paths go through readDB: a scan shell and the history
// list are readable while the writer holds an uncommitted transaction.
func TestReadPathsUseTheReaderWithoutBlocking(t *testing.T) {
	st := openWALReaderStore(t)
	if _, err := st.CreateScan("wal-read", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	tx, err := st.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO scan_hosts(scan_id, host, status) VALUES (?,?,?)`, "wal-read", "pending.example", "alive"); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := st.GetScanShellContext(ctx, "wal-read"); err != nil {
			done <- err
			return
		}
		if _, err := st.ListScans(); err != nil {
			done <- err
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("heavy read failed behind an uncommitted write: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("heavy read blocked behind the writer's uncommitted transaction")
	}
}

package platform

import (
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

package platform

import (
	"context"
	"testing"

	"jsscan/internal/testtemp"
)

// The store holds one connection (SetMaxOpenConns(1)), so a query that ignores
// its context is a wedge: every other read waits behind it, and so does the write
// a stop needs. Cancelling the context is the only way out, so the heavy readers
// have to honour one.
func TestGetScanSummaryHonoursACancelledContext(t *testing.T) {
	st, err := OpenStore(testtemp.Dir(t) + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}

	// The same read without a context works, so a failure below is the context.
	if _, err := st.GetScanSummary("s1"); err != nil {
		t.Fatalf("summary without a context: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sc, err := st.GetScanSummaryContext(ctx, "s1"); err == nil {
		t.Errorf("cancelled context returned a scan (%v), want an error", sc != nil)
	}
	if sc, err := st.GetScanContext(ctx, "s1"); err == nil {
		t.Errorf("cancelled context returned a scan (%v), want an error", sc != nil)
	}
}

func TestURLPageHonoursACancelledContext(t *testing.T) {
	st, err := OpenStore(testtemp.Dir(t) + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetURLPageByHostByID("s1", 0, 10, "", "", ""); err != nil {
		t.Fatalf("page without a context: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := st.GetURLPageByHostContext(ctx, "s1", 0, 10, "", "", ""); err == nil {
		t.Error("cancelled context returned a page, want an error")
	}
}

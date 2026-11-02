package crawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The aggregate body budget must charge what was actually read, not what was reserved. The
// refund had the wrong sign, so every fetch charged roughly a megabyte regardless of body size:
// the 256 MiB ceiling ran out after ~256 fetches and every fetch after that returned false in
// silence, while the crawl carried on and reported success. This is the shape of failure that
// looks like "the scan finished and found nothing".
func TestByteBudgetChargesBytesReadNotRequestsMade(t *testing.T) {
	const bodySize = 1024
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, strings.Repeat("a", bodySize))
	}))
	defer srv.Close()

	budget := &byteBudget{limit: 4 << 20}
	const requests = 100
	for i := 0; i < requests; i++ {
		if _, _, _, _, ok, _ := fetch(context.Background(), srv.Client(), srv.URL, budget); !ok {
			t.Fatalf("fetch %d of %d refused: used=%d limit=%d, after only %d KiB of bodies read",
				i+1, requests, budget.used.Load(), budget.limit, (i*bodySize)/1024)
		}
	}
	if used, limit := budget.used.Load(), budget.limit; used > limit {
		t.Fatalf("budget used %d exceeds its limit %d", used, limit)
	}
}

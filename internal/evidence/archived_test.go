package evidence

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fakeArchive(t *testing.T, bodies map[string]string) (*httptest.Server, *[]string) {
	t.Helper()
	var paths []string
	// A plain handler, not a ServeMux: the replay path legitimately contains
	// "https://", and a mux would collapse the double slash before the test sees it.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdx" {
			if r.URL.Query().Get("collapse") != "digest" {
				t.Errorf("collapse = %q, want digest", r.URL.Query().Get("collapse"))
			}
			if r.URL.Query().Get("fl") != "timestamp,original,mimetype,digest" {
				t.Errorf("fl = %q", r.URL.Query().Get("fl"))
			}
			if got := r.URL.Query()["filter"]; len(got) < 2 {
				t.Errorf("filters = %v, want status and mimetype", got)
			}
			_ = json.NewEncoder(w).Encode([][]string{
				{"timestamp", "original", "mimetype", "digest"},
				{"20200101000000", "https://example.com/app.js", "application/javascript", "abc"},
				{"20200102000000", "https://example.com/data.json", "application/json", "def"},
			})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/web/") {
			if r.Header.Get("User-Agent") != archiveUserAgent {
				t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
			}
			paths = append(paths, r.URL.Path)
			for suffix, body := range bodies {
				if strings.HasSuffix(r.URL.Path, suffix) {
					_, _ = w.Write([]byte(body))
					return
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	origCDX, origReplay := waybackCDXURL, waybackReplayURL
	waybackCDXURL = srv.URL + "/cdx"
	waybackReplayURL = srv.URL + "/web"
	t.Cleanup(func() {
		srv.Close()
		waybackCDXURL, waybackReplayURL = origCDX, origReplay
	})
	return srv, &paths
}

func TestListArchivedBundles(t *testing.T) {
	fakeArchive(t, nil)
	items, warnings := ListArchivedBundles(context.Background(), nil, "example.com", 10)
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if len(items) != 2 || items[0].Original != "https://example.com/app.js" || items[1].MIMEType != "application/json" {
		t.Fatalf("items = %+v", items)
	}
}

func TestCollectArchivedBundles(t *testing.T) {
	srv, paths := fakeArchive(t, map[string]string{
		"app.js":    `console.log("archived")`,
		"data.json": `{"ok":true}`,
	})
	bundles, warnings := CollectArchivedBundles(context.Background(), "example.com", ArchivedOptions{
		Limit: 10, MaxBodies: 10, MaxBytes: 1 << 20, Delay: time.Millisecond, HTTP: srv.Client(),
	})
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if len(bundles) != 2 || string(bundles[0].Body) != `console.log("archived")` {
		t.Fatalf("bundles = %+v", bundles)
	}
	if len(*paths) != 2 || !strings.Contains((*paths)[0], "20200101000000id_/https://example.com/app.js") {
		t.Errorf("replay paths = %v", *paths)
	}

	// The body budget caps the number of fetched bodies.
	limited, _ := CollectArchivedBundles(context.Background(), "example.com", ArchivedOptions{
		Limit: 10, MaxBodies: 1, MaxBytes: 1 << 20, Delay: time.Millisecond, HTTP: srv.Client(),
	})
	if len(limited) != 1 {
		t.Errorf("MaxBodies=1 produced %d bundles", len(limited))
	}
}

func TestCollectArchivedEvidence(t *testing.T) {
	srv, _ := fakeArchive(t, map[string]string{"app.js": "console.log(1)", "data.json": `{"ok":true}`})
	res := CollectArchivedEvidence(context.Background(), "example.com", ArchivedOptions{
		Limit: 10, Delay: time.Millisecond, HTTP: srv.Client(),
	})
	if len(res.Rows) != 2 {
		t.Fatalf("rows = %+v (warnings %v)", res.Rows, res.Warnings)
	}
	for _, row := range res.Rows {
		if row.Source != SourceArchived || row.Kind != "archive" {
			t.Errorf("row = %+v", row)
		}
	}
}

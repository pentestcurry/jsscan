package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// Every id-scoped endpoint answers the same way for a scan that does not
// exist: a 404.
//
// The read paths did that already; the parameters page, the event stream and
// the stop/resume/rescan actions did not — a stop for an unknown id answered
// 409 (a conflict, as if a run were there to stop), the parameters page
// answered 200 with an empty page, and the event stream opened a connection
// that would never send anything. A caller cannot tell "no such scan" from
// "nothing to report", and the event stream simply hung.
func TestUnknownScanIsAlwaysNotFound(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	client := &http.Client{Timeout: 30 * time.Second}
	const bogus = "00000000000000000000000000000000"

	cases := []struct {
		method string
		path   string
		body   string
	}{
		{"GET", "/api/scans/" + bogus, ""},
		{"GET", "/api/scans/" + bogus + "/urls", ""},
		{"GET", "/api/scans/" + bogus + "/params", ""},
		{"GET", "/api/scans/" + bogus + "/secrets", ""},
		{"GET", "/api/scans/" + bogus + "/findings", ""},
		{"GET", "/api/scans/" + bogus + "/fingerprint", ""},
		{"GET", "/api/scans/" + bogus + "/report", ""},
		{"GET", "/api/scans/" + bogus + "/tls", ""},
		{"GET", "/api/scans/" + bogus + "/nuclei", ""},
		{"GET", "/api/scans/" + bogus + "/authdiff", ""},
		{"GET", "/api/scans/" + bogus + "/events", ""},
		{"GET", "/api/scans/" + bogus + "/stream", ""},
		{"GET", "/api/scans/" + bogus + "/evidence", ""},
		{"GET", "/api/scans/" + bogus + "/export?format=json", ""},
		{"POST", "/api/scans/" + bogus + "/stop", "{}"},
		{"POST", "/api/scans/" + bogus + "/cancel", "{}"},
		{"POST", "/api/scans/" + bogus + "/resume", "{}"},
		{"POST", "/api/scans/" + bogus + "/rescan", "{}"},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s: status %d, want 404", tc.method, tc.path, res.StatusCode)
		}
	}
}

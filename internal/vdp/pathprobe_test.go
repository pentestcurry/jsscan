package vdp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// hostRewrite sends every request to the test server regardless of the host
// the probe believes it is talking to.
type hostRewrite struct {
	base string
}

func (h hostRewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	b, err := url.Parse(h.base)
	if err != nil {
		return nil, err
	}
	u := *req.URL
	u.Scheme, u.Host = b.Scheme, b.Host
	r2 := req.Clone(req.Context())
	r2.URL = &u
	return http.DefaultTransport.RoundTrip(r2)
}

func TestProbePathsRespectsRobotsAndRecordsHits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			w.Write([]byte("# test rules\nUser-agent: *\nDisallow: /report-a-vulnerability\n"))
		case "/security":
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<html>our disclosure policy</html>"))
		case "/vulnerability-disclosure":
			w.Write([]byte("plain disclosure text"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	hc := &http.Client{Transport: hostRewrite{base: srv.URL}}
	hits := ProbePaths(context.Background(), hc, "https://demo.test", []string{
		"/security", "/vulnerability-disclosure", "/report-a-vulnerability", "/nonexistent",
	})
	if len(hits) != 3 {
		t.Fatalf("hits = %d, want 3 (2 served + 1 robots note; the 404 is omitted): %#v", len(hits), hits)
	}
	var served, robots bool
	for _, h := range hits {
		if h.URL == "https://demo.test/security" {
			served = strings.Contains(h.Raw, "disclosure policy") && h.Status == 200 && h.ContentType == "text/html"
		}
		if h.URL == "https://demo.test/report-a-vulnerability" {
			robots = h.Status == 0 && strings.Contains(h.Note, "robots.txt disallow") && h.Raw == ""
		}
	}
	if !served {
		t.Fatalf("served hit malformed: %#v", hits)
	}
	if !robots {
		t.Fatalf("robots skip not recorded as a note: %#v", hits)
	}
}

func TestProbePathsWithoutRobots(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/security" {
			w.Write([]byte("policy"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	hc := &http.Client{Transport: hostRewrite{base: srv.URL}}
	hits := ProbePaths(context.Background(), hc, "https://demo.test", []string{"/security", "/vdp"})
	if len(hits) != 1 || hits[0].URL != "https://demo.test/security" {
		t.Fatalf("hits = %#v", hits)
	}
}

func TestRobotsDisallows(t *testing.T) {
	rules := "User-agent: *\nDisallow: /a\nDisallow:\nUser-agent: Googlebot\nDisallow: /b\nUser-agent: jsscan-vdp\nDisallow: /c\n"
	cases := []struct {
		path string
		want bool
	}{
		{"/a", true},
		{"/a/sub", true},
		{"/b", false}, // Googlebot group does not apply to us
		{"/c", true},  // our product token group
		{"/d", false},
		{"", false},
	}
	for _, c := range cases {
		if got := robotsDisallows(rules, c.path); got != c.want {
			t.Fatalf("robotsDisallows(%q) = %v, want %v", c.path, got, c.want)
		}
	}
	if robotsDisallows("", "/a") {
		t.Fatal("empty rules must not disallow")
	}
}

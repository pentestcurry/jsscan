package signals

import "testing"

// TestDedupeHostFindings pins the fact-counting rule: a header finding is one
// row per (kind, host, evidence), however many URLs the crawl saw it on. Other
// kinds (a cookie, a DOM sink) stay per occurrence.
func TestDedupeHostFindings(t *testing.T) {
	seen := map[string]struct{}{}
	in := []Finding{
		{Kind: KindHeader, Host: "a.example", URL: "https://a/1", Evidence: "missing content-security-policy"},
		{Kind: KindHeader, Host: "A.example", URL: "https://a/2", Evidence: "missing content-security-policy"},
		{Kind: KindHeader, Host: "b.example", URL: "https://b/1", Evidence: "missing content-security-policy"},
		{Kind: KindHeader, Host: "a.example", URL: "https://a/1", Evidence: "missing strict-transport-security"},
		{Kind: KindCookie, Host: "a.example", URL: "https://a/1", Param: "sid", Evidence: "no Secure"},
		{Kind: KindCookie, Host: "a.example", URL: "https://a/2", Param: "sid", Evidence: "no Secure"},
	}
	out := DedupeHostFindings(in, seen)
	if len(out) != 5 {
		t.Fatalf("got %d rows, want 5 (3 header facts + 2 cookie rows): %+v", len(out), out)
	}
	if out[0].URL != "https://a/1" {
		t.Errorf("kept the wrong header occurrence: %+v", out[0])
	}
	// A later call with the same evidence on a third URL is refused too.
	more := DedupeHostFindings([]Finding{{Kind: KindHeader, Host: "a.example", URL: "https://a/3", Evidence: "missing content-security-policy"}}, seen)
	if len(more) != 0 {
		t.Errorf("a third occurrence was stored: %+v", more)
	}
}

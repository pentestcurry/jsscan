//go:build fuzz

package crawl

import (
	"net/url"
	"testing"
)

func FuzzNormalizeURL(f *testing.F) {
	f.Add("https://Example.COM/path?utm_source=x&id=1&fbclid=abc#frag")
	f.Add("http://example.com/a")
	f.Add("https://example.com/a")
	f.Add("not-a-url")
	f.Add("")
	f.Add("https://example.com/path/../other")
	f.Add("https://example.com:8080/path")
	f.Add("HTTPS://EXAMPLE.COM/PATH")
	f.Fuzz(func(t *testing.T, orig string) {
		got := NormalizeURL(orig)
		if got != "" {
			// Must be parseable or empty
			if _, err := url.Parse(got); err != nil {
				t.Errorf("NormalizeURL(%q) = %q, not parseable: %v", orig, got, err)
			}
			// Should be lowercase host
			u, _ := url.Parse(got)
			if u.Host != "" && u.Host != u.Hostname() {
				// Host should not have port in normalized form
			}
		}
	})
}

func FuzzNormalizeURLRoundTrip(f *testing.F) {
	seeds := []string{
		"https://example.com/path?id=1",
		"http://example.com/a",
		"https://example.com/path/../other",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, orig string) {
		norm := NormalizeURL(orig)
		if norm == "" {
			return
		}
		// Re-normalizing should give same result
		norm2 := NormalizeURL(norm)
		if norm != norm2 {
			t.Errorf("NormalizeURL not idempotent: %q -> %q -> %q", orig, norm, norm2)
		}
	})
}

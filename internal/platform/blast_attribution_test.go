package platform

import (
	"testing"

	"jsscan/internal/secrets"
)

// A credential's blast note is attributed to the file it lives in, not to the
// first file that happened to mention it. A sitemap names paths; it is not
// where a token is.
func TestDedupeForBlastPrefersTheBundlesOverAURLList(t *testing.T) {
	all := []secrets.Secret{
		// The sitemap is seen first — it is a list of URLs, and one of them
		// carries the token.
		{Type: "stripe_secret_key", Value: "sk_live_abc", SourceURL: "https://example.com/sitemap.xml"},
		{Type: "stripe_secret_key", Value: "sk_live_abc", SourceURL: "https://example.com/static/app.js"},
	}
	out := dedupeForBlast(all)
	if len(out) != 1 {
		t.Fatalf("expected one entry per distinct value, got %d", len(out))
	}
	if out[0].SourceURL != "https://example.com/static/app.js" {
		t.Errorf("attributed to %q, want the bundle the key lives in", out[0].SourceURL)
	}

	// The other direction: a bundle seen first and a sitemap seen second keeps
	// the bundle.
	out = dedupeForBlast([]secrets.Secret{
		{Type: "stripe_secret_key", Value: "sk_live_abc", SourceURL: "https://example.com/static/app.js"},
		{Type: "stripe_secret_key", Value: "sk_live_abc", SourceURL: "https://example.com/sitemap.xml"},
	})
	if out[0].SourceURL != "https://example.com/static/app.js" {
		t.Errorf("attributed to %q, want the first real source", out[0].SourceURL)
	}

	// robots.txt is the same kind of source as a sitemap.
	out = dedupeForBlast([]secrets.Secret{
		{Type: "github_token", Value: "ghp_x", SourceURL: "https://example.com/robots.txt"},
		{Type: "github_token", Value: "ghp_x", SourceURL: "https://example.com/config.json"},
	})
	if out[0].SourceURL != "https://example.com/config.json" {
		t.Errorf("attributed to %q, want the config file", out[0].SourceURL)
	}
}

// Two different values stay two entries, and two occurrences in two real files
// keep the first — the note is the same either way.
func TestDedupeForBlastKeepsDistinctValues(t *testing.T) {
	out := dedupeForBlast([]secrets.Secret{
		{Type: "github_token", Value: "ghp_a", SourceURL: "https://example.com/a.js"},
		{Type: "github_token", Value: "ghp_b", SourceURL: "https://example.com/b.js"},
		{Type: "github_token", Value: "ghp_a", SourceURL: "https://example.com/c.js"},
		{Type: "gitlab_token", Value: "glpat-a", SourceURL: "https://example.com/a.js"},
	})
	if len(out) != 3 {
		t.Fatalf("expected three entries, got %d: %+v", len(out), out)
	}
	// Order is the order of first appearance.
	if out[0].Value != "ghp_a" || out[0].SourceURL != "https://example.com/a.js" {
		t.Errorf("first entry = %+v, want the first-seen bundle", out[0])
	}
	if out[1].Value != "ghp_b" || out[2].Value != "glpat-a" {
		t.Errorf("entries = %+v, want the remaining values in order", out)
	}
}

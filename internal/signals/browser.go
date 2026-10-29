package signals

import (
	"net/http"
	"strings"
)

// BrowserTransport gives target-facing requests the header set a browser sends.
//
// The scanner already picks a realistic browser User-Agent per host, but a
// request carrying only User-Agent + Accept is still trivially distinguishable
// from a browser. This fills in the rest of the standard headers — Accept,
// Accept-Language, Upgrade-Insecure-Requests and Sec-Fetch-* — inferred from the
// request's method, path and Accept.
//
// It is deliberately a single, static profile: no cookie/header randomization,
// no per-request agent rotation beyond the existing per-host choice, and no
// WAF-specific behaviour. Scope guards, rate limits and the read-only verb rules
// are untouched; this only makes the scanner's traffic look like a normal
// browser's rather than a bare Go client's.
func BrowserTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return browserTransport{base: base}
}

type browserTransport struct{ base http.RoundTripper }

func (t browserTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// A RoundTripper must not mutate the caller's request.
	r := req.Clone(req.Context())
	h := r.Header
	if h.Get("User-Agent") == "" {
		h.Set("User-Agent", UserAgentForHost(r.URL.Hostname()))
	}
	if h.Get("Accept") == "" {
		h.Set("Accept", acceptFor(r.URL.Path))
	}
	if h.Get("Accept-Language") == "" {
		h.Set("Accept-Language", "en-US,en;q=0.9")
	}
	if h.Get("Sec-Fetch-Site") == "" {
		site, mode, dest := fetchProfile(r, h.Get("Accept"))
		h.Set("Sec-Fetch-Site", site)
		h.Set("Sec-Fetch-Mode", mode)
		h.Set("Sec-Fetch-Dest", dest)
		if dest == "document" {
			h.Set("Upgrade-Insecure-Requests", "1")
			h.Set("Sec-Fetch-User", "?1")
		}
	}
	return t.base.RoundTrip(r)
}

// acceptFor is what a browser would ask for on this path. The document Accept
// is the default; scripts and assets get */* or their own type, which is what a
// browser sends for a subresource.
func acceptFor(path string) string {
	p := strings.ToLower(path)
	switch {
	case strings.HasSuffix(p, ".js"), strings.HasSuffix(p, ".mjs"),
		strings.Contains(p, "/_next/static/"), strings.Contains(p, "/assets/"),
		strings.Contains(p, "/static/"):
		return "*/*"
	case strings.HasSuffix(p, ".json"), strings.Contains(p, "/api/"), strings.Contains(p, "/graphql"):
		return "application/json, text/plain, */*"
	case strings.HasSuffix(p, ".css"):
		return "text/css,*/*;q=0.1"
	case hasAssetSuffix(p, ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico"):
		return "image/avif,image/webp,image/apng,*/*;q=0.8"
	default:
		return "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
	}
}

// fetchProfile is the (Site, Mode, Dest) triple a browser would attach. A
// navigation is site=none / mode=navigate / dest=document; a subresource is
// same-origin with its own destination; an XHR/fetch is cors with no dest.
func fetchProfile(req *http.Request, accept string) (site, mode, dest string) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return "same-origin", "cors", "empty"
	}
	p := strings.ToLower(req.URL.Path)
	switch {
	case strings.HasSuffix(p, ".js"), strings.HasSuffix(p, ".mjs"):
		return "same-origin", "no-cors", "script"
	case strings.HasSuffix(p, ".css"):
		return "same-origin", "no-cors", "style"
	case hasAssetSuffix(p, ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico",
		".woff", ".woff2", ".ttf"):
		return "same-origin", "no-cors", "image"
	case strings.HasSuffix(p, ".json"), strings.Contains(p, "/api/"), strings.Contains(p, "/graphql"),
		strings.Contains(accept, "application/json"):
		return "same-origin", "cors", "empty"
	default:
		return "none", "navigate", "document"
	}
}

func hasAssetSuffix(path string, suffixes ...string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(path, s) {
			return true
		}
	}
	return false
}

//go:build !cgo

package crawl

import (
	"net/url"
	"regexp"
	"strings"
)

// jsRoutesMode reports the active route-extraction engine so callers can warn users.
// In the !cgo build this is a degraded string-literal regex; the full AST-aware
// (jsluice) engine is only available when cgo is enabled.
func jsRoutesMode() string { return "string-literal regex (build without cgo — fewer routes)" }

const maxJSRouteCandidates = 2000

var jsPathLiteral = regexp.MustCompile("(?s)(?:\"|')(/[^\"'\\\\\\s]{1,1000})(?:\"|')|`(/[^`\\\\\\s]{1,1000})`")

// extractJSRoutes is a portable fallback for builds without cgo. Linux builds
// with cgo use jsluice's syntax-aware extraction in jsroutes.go.
func extractJSRoutes(f *jsFile, sourceURL string, inScope map[string]*hostState, unlimited bool) []URLRecord {
	if f == nil || len(f.body) == 0 {
		return nil
	}
	body := f.body
	source, err := url.Parse(sourceURL)
	if err != nil {
		return nil
	}
	limit := maxJSRouteCandidates
	if unlimited {
		limit = -1 // no cap: read everything
	}
	matches := jsPathLiteral.FindAllSubmatch(body, limit)
	out := make([]URLRecord, 0, len(matches))
	seen := make(map[string]struct{}, len(matches))
	add := func(raw, method, kind string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "//") {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Path == "" {
			return
		}
		host := strings.ToLower(source.Hostname())
		if u.IsAbs() {
			if u.Scheme != "http" && u.Scheme != "https" {
				return
			}
			host = strings.ToLower(u.Hostname())
			if _, ok := inScope[host]; !ok {
				return
			}
		}
		key := host + "\x00" + raw
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, URLRecord{Host: host, URL: raw, Kind: "route", Source: sourceURL, Method: strings.ToUpper(method), CandidateType: kind, Unverified: true})
	}
	for _, match := range matches {
		raw := string(match[1])
		if raw == "" {
			raw = string(match[2])
		}
		add(raw, "", "stringLiteral")
	}
	for _, w := range workerScriptURLs(body) {
		add(w, "GET", "worker")
	}
	return out
}

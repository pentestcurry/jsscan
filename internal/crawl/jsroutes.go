//go:build cgo

package crawl

import (
	"net/url"
	"strings"

	"github.com/BishopFox/jsluice"
)

// jsRoutesMode reports the active route-extraction engine.
// In the cgo build this is the full jsluice AST-aware extractor.
func jsRoutesMode() string { return "jsluice (cgo)" }

const maxJSRouteCandidates = 2000

// jsluiceExprToken is the placeholder jsluice substitutes for a non-literal operand
// when it walks a concatenation: fetch("/api/v1/" + id) yields "/api/v1/EXPR".
//
// Such a path is not a route a server can serve, so recording it produces a candidate
// that is guaranteed dead while looking exactly like a real finding.
const jsluiceExprToken = "EXPR"

// templateQuery matches backtick template literals. jsluice's own URL matchers
// only look at quoted strings, so `fetch(`/api/${id}`)` returns nothing at all —
// and template literals are how most modern SPAs build their API paths.
const templateQuery = "(template_string) @t"

// extractJSRoutes keeps relative paths unresolved and accepts absolute URLs only
// when their hostname is one of the in-scope crawl seeds. By default at most
// maxJSRouteCandidates candidates survive per file — the guard bounds memory on
// minified vendor bundles; an unlimited scan lifts it.
//
// The file is parsed by the caller and shared with the parameter binder, so a
// bundle is parsed once no matter how many readers it has.
func extractJSRoutes(f *jsFile, sourceURL string, inScope map[string]*hostState, unlimited bool) []URLRecord {
	if f == nil || len(f.body) == 0 {
		return nil
	}

	source, err := url.Parse(sourceURL)
	if err != nil {
		return nil
	}
	analyzer := f.analyzer
	out := make([]URLRecord, 0, 64)
	seen := make(map[string]struct{}, 64)
	limit := maxJSRouteCandidates
	if unlimited {
		limit = int(^uint(0) >> 1) // no per-file cap
	}
	add := func(raw, method, kind string) {
		raw = strings.TrimSpace(raw)
		// jsluice rewrites a concatenation operand to the EXPR token. Keep the
		// shape as a template placeholder instead of discarding it: the verifier
		// hydrates placeholders from observed values, so "/api/v1/EXPR/orders"
		// becomes "/api/v1/{}/orders" and can be tested. Adjacent operands
		// collapse to one placeholder.
		if strings.Contains(raw, jsluiceExprToken) {
			raw = strings.ReplaceAll(raw, jsluiceExprToken+jsluiceExprToken, "{}")
			raw = strings.ReplaceAll(raw, jsluiceExprToken, "{}")
		}
		if !plausibleRoute(raw) {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Path == "" {
			return
		}
		host := strings.ToLower(source.Hostname())
		if strings.HasPrefix(raw, "//") {
			return
		}
		if u.IsAbs() {
			if u.Scheme != "http" && u.Scheme != "https" {
				return
			}
			host = strings.ToLower(u.Hostname())
			if _, ok := inScope[host]; !ok {
				return
			}
		} else if !strings.HasPrefix(raw, "/") {
			// Avoid turning arbitrary string literals such as "fn" into routes.
			return
		}
		key := host + "\x00" + raw
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, URLRecord{
			Host:          host,
			URL:           raw,
			Kind:          "route",
			Source:        sourceURL,
			Method:        strings.ToUpper(method),
			CandidateType: kind,
			Unverified:    true,
		})
		if len(out) >= limit {
			return
		}
	}

	for _, match := range analyzer.GetURLs() {
		if match == nil {
			continue
		}
		add(match.URL, match.Method, match.Type)
	}

	// Second pass for template literals, which jsluice's URL matchers never return.
	// Substitution sites collapse to a single {} so `/api/v1/${id}/detail` still
	// yields a usable shape, and a leading substitution is dropped so
	// `${API}/api/v4/x` yields the real path /api/v4/x rather than being rejected
	// for not starting at the origin.
	analyzer.Query(templateQuery, func(n *jsluice.Node) {
		lit := templateLiteralPath(n.Content())
		if lit == "" {
			return
		}
		lit = strings.TrimPrefix(lit, "{}")
		if lit != "" {
			add(lit, "", "templateLiteral")
		}
	})

	// Scripts the browser loads outside the document: a service worker,
	// importScripts(), a Worker. jsluice's URL matchers do not see these.
	for _, w := range workerScriptURLs(f.body) {
		add(w, "GET", "worker")
	}
	return out
}

// plausibleRoute rejects candidate strings that cannot be a real endpoint.
func plausibleRoute(raw string) bool {
	if raw == "" || len(raw) > 2048 {
		return false
	}
	// A concatenation placeholder anywhere in the path means the literal was only
	// part of a larger expression: "/api/v1/EXPR", "/api/v1/EXPREXPR".
	if strings.Contains(raw, jsluiceExprToken) {
		return false
	}
	return true
}

// templateLiteralPath converts a raw template literal into a candidate path,
// replacing each ${...} substitution with a single {} placeholder.
func templateLiteralPath(content string) string {
	s := strings.TrimSpace(content)
	if len(s) < 2 || s[0] != '`' || s[len(s)-1] != '`' {
		return ""
	}
	s = s[1 : len(s)-1]

	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			depth := 1
			j := i + 2
			for ; j < len(s) && depth > 0; j++ {
				switch s[j] {
				case '{':
					depth++
				case '}':
					depth--
				}
			}
			if depth != 0 {
				// Unterminated substitution: the literal is truncated, not usable.
				return ""
			}
			b.WriteString("{}")
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

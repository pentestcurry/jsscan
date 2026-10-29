package crawl

import (
	"regexp"
	"strings"
)

// nextManifestMarkers decide whether a JS body is a Next.js build or SSG
// manifest. The markers are distinctive enough that ordinary bundles never
// trip them, and they gate the route regexes below so arbitrary object keys of
// unrelated JS are never read as routes.
var nextManifestMarkers = []string{"_buildManifest", "_ssgManifest", "static/chunks/pages/"}

// extractNextManifestRoutes parses Next.js client-side manifests into route
// candidates: the pages/directory chunk names a _buildManifest carries, and the
// getStaticProps route strings an _ssgManifest carries. Chunks named inside the
// manifest are returned as enqueueable JS URLs, because their code paths are
// where the application's own API calls live.
func extractNextManifestRoutes(js string, sourceURL string) []URLRecord {
	joined := false
	for _, marker := range nextManifestMarkers {
		if strings.Contains(js, marker) {
			joined = true
			break
		}
	}
	if !joined {
		return nil
	}

	source := hostOf(sourceURL)
	if source == "" {
		return nil
	}

	seen := make(map[string]bool, 16)
	var out []URLRecord
	addRoute := func(route string) {
		route = strings.TrimSpace(route)
		route = strings.Split(route, "?")[0]
		route = strings.Split(route, "#")[0]
		if route == "" || route == "/" {
			return
		}
		if !strings.HasPrefix(route, "/") {
			return
		}
		if len(route) > 150 || strings.ContainsAny(route, "\"'<>(){} ") {
			return
		}
		if seen[route] {
			return
		}
		if len(out) >= 200 {
			return
		}
		seen[route] = true
		out = append(out, URLRecord{
			Host:          source,
			URL:           route,
			Kind:          "route",
			Source:        sourceURL,
			CandidateType: "nextjs-manifest",
			Unverified:    true,
		})
	}

	// Manifest keys: {"/dashboard/settings": [chunks...]} — pages under the
	// app router; dynamic segments appear as /users/[id].
	keyRe := regexp.MustCompile(`["'](/[A-Za-z0-9/_\[\]*.-]{1,120})["']\s*:`)
	for _, m := range keyRe.FindAllStringSubmatch(js, 200) {
		addRoute(m[1])
	}
	// Pages-router chunk names: static/chunks/pages/users/settings-abc123.js
	pageChunkRe := regexp.MustCompile(`["']static/chunks/pages/([A-Za-z0-9/_-]{1,120})[^"']*\.js["']`)
	for _, m := range pageChunkRe.FindAllStringSubmatch(js, 200) {
		path := strings.TrimSuffix(m[1], "/index")
		addRoute("/" + path)
	}
	// SSG manifest entries: {"/posts/page-1":true}
	ssgRe := regexp.MustCompile(`["'](/[A-Za-z0-9/_\[\]*.-]{1,120})["']\s*:\s*(?:true|false)`)
	for _, m := range ssgRe.FindAllStringSubmatch(js, 200) {
		addRoute(m[1])
	}
	return out
}

var nextChunkRe = regexp.MustCompile(`["']((?:/[A-Za-z0-9._/-]{0,120})?_next/static/[A-Za-z0-9._/-]{1,150}\.js)["']`)

// extractNextChunkURLs lists the chunk JS files a Next.js manifest references,
// so the crawler enqueues them the way it already enqueues webpack chunks —
// the application's own bundles are where its API calls and secrets live.
func extractNextChunkURLs(js string, baseURL string) []string {
	if !strings.Contains(js, "_next/static/") {
		return nil
	}
	seen := make(map[string]bool, 32)
	var out []string
	for _, m := range nextChunkRe.FindAllStringSubmatch(js, 100) {
		u := resolveURL(baseURL, m[1])
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
		if len(out) >= 100 {
			break
		}
	}
	return out
}

// hydrationJSONRe patterns pull inline SSR payload blobs out of a page's HTML.
// Nuxt-3-style function payloads are skipped — only plain objects parse.
var hydrationJSONRes = []*regexp.Regexp{
	regexp.MustCompile(`(?s)<script[^>]*id="__NEXT_DATA__"[^>]*>(.{10,}?)/script`),
	regexp.MustCompile(`(?s)window\.__NEXT_DATA__\s*=\s*(\{.{10,}?\})\s*[;<\n]`),
	regexp.MustCompile(`(?s)window\.__NUXT__\s*=\s*(\{.{10,}?\})\s*[;<\n]`),
}

// extractHydrationJSON returns the inline SSR payload blobs of a page, at most
// three and each bounded, so a pathological page cannot hand extraction a giant
// string. The blobs are what carry both routes and the occasional inline
// credential.
func extractHydrationJSON(body string) []string {
	var blobs []string
	for _, re := range hydrationJSONRes {
		for _, m := range re.FindAllStringSubmatch(body, 3) {
			blob := strings.TrimSpace(m[1])
			if len(blob) > 128*1024 {
				blob = blob[:128*1024]
			}
			blobs = append(blobs, blob)
			if len(blobs) >= 3 {
				return blobs
			}
		}
	}
	return blobs
}

var hydrationRouteRes = []*regexp.Regexp{
	regexp.MustCompile(`"page"\s*:\s*"(/[A-Za-z0-9/_.\[\]-]{1,100})"`),
	regexp.MustCompile(`"path"\s*:\s*"(/[A-Za-z0-9/_.\[\]-]{1,100})"`),
}

// hydrationRoutes extracts concrete client-side routes from an SSR payload
// (Next.js `page`, Nuxt `path`). These records enter the verification queue as
// ordinary unverified route candidates — hydration declares them, the server
// confirms them.
func hydrationRoutes(blob string, sourceURL string) []URLRecord {
	source := hostOf(sourceURL)
	if source == "" {
		return nil
	}
	seen := make(map[string]bool, 8)
	var out []URLRecord
	addRoute := func(route string) {
		route = strings.TrimSpace(route)
		if route == "" || route == "/" || strings.ContainsAny(route, "\"'<>(){} ") {
			return
		}
		if seen[route] {
			return
		}
		if len(out) >= 100 {
			return
		}
		seen[route] = true
		out = append(out, URLRecord{
			Host:          source,
			URL:           route,
			Kind:          "route",
			Source:        sourceURL,
			CandidateType: "hydration",
			Unverified:    true,
		})
	}
	for _, re := range hydrationRouteRes {
		for _, m := range re.FindAllStringSubmatch(blob, 100) {
			addRoute(m[1])
		}
	}
	return out
}

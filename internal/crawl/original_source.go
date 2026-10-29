package crawl

import (
	"net/url"
	"strings"
)

// originalSourceURL maps a source map's source name to the URL of the file
// the code came from.
//
// Bundlers name their sources three ways: a path relative to the map
// ("../src/api/client.ts"), an absolute path ("/src/main.ts"), or a scheme
// of their own ("webpack://app/./src/api/client.ts"). The first two resolve
// against the map's URL; the third keeps its path, because the scheme's
// namespace belongs to the bundle, not to a host.
//
// A name that points at another host is not used: the result is attribution,
// not a request, and a finding must never point off the target. The map's
// URL is the fallback, because the bytes did travel there.
func originalSourceURL(mapURL, name string) string {
	if name == "" {
		return mapURL
	}
	path := name

	if u, err := url.Parse(name); err == nil && u.IsAbs() && u.Host != "" {
		// An absolute URL. The same host is fine; another host is not.
		if u.Scheme == "http" || u.Scheme == "https" {
			if !sameHost(mapURL, name) {
				return mapURL
			}
			return name
		}
		// A bundler's own scheme: the namespace is the bundle's, not a host.
		rest := name[strings.Index(name, "://")+3:]
		j := strings.Index(rest, "/")
		if j < 0 {
			return mapURL
		}
		path = rest[j+1:]
	}

	path = strings.TrimPrefix(path, "./")
	resolved := resolveURL(mapURL, path)
	if resolved == "" || !sameHost(mapURL, resolved) {
		return mapURL
	}
	return resolved
}

// reachableSourceURL is the URL the crawl should try for a source-map entry.
// Attribution follows originalSourceURL; this is the request guess: a bundler
// scheme names a project-relative path, so it is rooted at the map's host
// (`webpack://app/./src/api.ts` → `https://host/src/api.ts`). A source whose
// content is embedded is never passed here. An out-of-host or empty result is
// not fetched.
func reachableSourceURL(mapURL, src string) string {
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		return originalSourceURL(mapURL, src)
	}
	if !strings.Contains(src, "://") {
		return originalSourceURL(mapURL, src)
	}
	// A bundler scheme names a project-relative path; a runtime scheme
	// (node:, ng:) does not name a file the site serves.
	if !strings.HasPrefix(src, "webpack://") && !strings.HasPrefix(src, "vite://") {
		return ""
	}
	rest := src[strings.Index(src, "://")+3:]
	j := strings.IndexByte(rest, '/')
	if j < 0 {
		return ""
	}
	path := strings.TrimPrefix(rest[j+1:], "./")
	if path == "" {
		return ""
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	resolved := resolveURL(mapURL, path)
	if resolved == "" || !sameHost(mapURL, resolved) {
		return ""
	}
	return resolved
}

// maxSourceNames bounds what one map persists; a large bundle's source map can
// name tens of thousands of symbols, and the table's PK dedupes across maps.
const maxSourceNames = 5000

// capSourceNames trims, de-duplicates and bounds a map's names list.
func capSourceNames(names []string) []string {
	out := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || len(n) > 256 {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
		if len(out) >= maxSourceNames {
			break
		}
	}
	return out
}

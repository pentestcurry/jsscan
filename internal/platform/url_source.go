package platform

import "strings"

// The source column held two vocabularies, and the split is by what the
// value is: a label says how the URL was discovered, a URL says which file a
// route candidate was read out of. A column that holds both is a column
// nobody can filter on.

// splitSource puts a source into the two columns that each hold one
// vocabulary: the discovery label and the file a route was read from.
//
// The rule is the shape of the value, not a list: a source that parses as an
// absolute http(s) URL is a file, and anything else is a label. A route
// candidate read out of a bundle names the bundle; a URL the crawl fetched
// names how it found it.
func splitSource(source string) (discoveredFrom, foundIn string) {
	if source == "" {
		return "", ""
	}
	if isAbsoluteURL(source) {
		return "route-candidate", source
	}
	return source, ""
}

// splitSourceOf puts a row's provenance into the two columns.
//
// A row that already carries the two columns keeps them: the crawl's own
// record knows the difference, and the shape of the source is only the
// fallback for a row written before the split.
func splitSourceOf(u URLRow) (discoveredFrom, foundIn string) {
	if u.DiscoveredFrom != "" || u.FoundIn != "" {
		return u.DiscoveredFrom, u.FoundIn
	}
	return splitSource(u.Source)
}

// isAbsoluteURL reports whether the value is an absolute http or https URL
// with a host.
func isAbsoluteURL(s string) bool {
	const http = "http://"
	const https = "https://"
	var rest string
	switch {
	case strings.HasPrefix(s, https):
		rest = s[len(https):]
	case strings.HasPrefix(s, http):
		rest = s[len(http):]
	default:
		return false
	}
	// The host part has to be there, and it has to end before the path.
	host := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host = rest[:i]
	}
	return host != ""
}

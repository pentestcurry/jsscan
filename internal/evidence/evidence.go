// Package evidence collects independent, read-only evidence about a scan's
// hosts: OpenAPI/Swagger documents, historical URLs from the Wayback CDX API,
// and optional public host lists. It deliberately does not crawl a target or
// replay requests; verification is a separate, explicit step.
package evidence

import "time"

const (
	SourceOpenAPI = "openapi"
	SourceWayback = "wayback"
	// SourceArchived is the archived-bundle row source. The selector name is
	// "archived-bundles"; the rows say where the bundle came from.
	SourceArchived    = "wayback-archive"
	SourceCertSpotter = "certspotter"
	SourceRapidDNS    = "rapiddns"
	SourceURLScan     = "urlscan"
)

// Row is one piece of evidence. Detail is stored verbatim — for an OpenAPI
// document that is the raw spec, for a path it is the operation JSON. Values
// are never masked or truncated here.
type Row struct {
	Source     string
	Host       string
	Kind       string
	URL        string
	Path       string
	Method     string
	StatusCode int
	Title      string
	Detail     string
	// Note carries a short, displayable fact about the row (the archive's
	// mimetype today). It is not a page title and not the raw detail body.
	Note      string
	FetchedAt time.Time
}

// Result carries rows plus non-fatal source warnings (rate limits, an
// unreachable archive, no spec found). A warning never discards rows that
// another source did return.
type Result struct {
	Rows     []Row
	Warnings []string
}

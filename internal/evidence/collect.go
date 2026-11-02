package evidence

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// Options is one evidence-collection run. Hosts are the scan's own responding
// hosts; the handler selects and caps them before calling. Sources default to
// OpenAPI + Wayback.
type Options struct {
	Domain       string
	Hosts        []string
	Sources      []string
	WaybackLimit int
	WaybackDelay time.Duration
	HTTP         *http.Client
	// ArchiveHTTP is the dedicated public-archive client; it is deliberately
	// separate from HTTP (the target/auth client). Nil builds the archive client.
	ArchiveHTTP *http.Client
}

// Collect runs the requested adapters and returns their rows together. One
// source's rate limit or transport failure never discards another's rows.
func Collect(ctx context.Context, opts Options) Result {
	if opts.HTTP == nil {
		opts.HTTP = http.DefaultClient
	}
	if len(opts.Sources) == 0 {
		opts.Sources = []string{SourceOpenAPI, SourceWayback}
	}
	seenSource := map[string]bool{}
	var res Result
	for _, raw := range opts.Sources {
		source := strings.ToLower(strings.TrimSpace(raw))
		if source == "" || seenSource[source] {
			continue
		}
		seenSource[source] = true
		switch source {
		case SourceOpenAPI:
			for _, host := range opts.Hosts {
				if err := ctx.Err(); err != nil {
					res.Warnings = append(res.Warnings, "openapi: cancelled")
					return res
				}
				base := strings.TrimSpace(host)
				if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
					base = "https://" + base
				}
				r := CollectOpenAPI(ctx, opts.HTTP, base)
				res.Rows = append(res.Rows, r.Rows...)
				res.Warnings = append(res.Warnings, r.Warnings...)
			}
		case SourceWayback:
			r := CollectWayback(ctx, opts.HTTP, opts.Hosts, WaybackOptions{
				Limit: opts.WaybackLimit,
				Delay: opts.WaybackDelay,
			})
			res.Rows = append(res.Rows, r.Rows...)
			res.Warnings = append(res.Warnings, r.Warnings...)
		case "archived-bundles":
			r := CollectArchivedEvidence(ctx, opts.Domain, ArchivedOptions{
				Limit: opts.WaybackLimit,
				HTTP:  opts.ArchiveHTTP,
			})
			res.Rows = append(res.Rows, r.Rows...)
			res.Warnings = append(res.Warnings, r.Warnings...)
		case SourceCertSpotter:
			r := CollectCertSpotter(ctx, opts.HTTP, opts.Domain)
			res.Rows = append(res.Rows, r.Rows...)
			res.Warnings = append(res.Warnings, r.Warnings...)
		case SourceRapidDNS:
			r := CollectRapidDNS(ctx, opts.HTTP, opts.Domain)
			res.Rows = append(res.Rows, r.Rows...)
			res.Warnings = append(res.Warnings, r.Warnings...)
		case SourceURLScan:
			r := CollectURLScan(ctx, opts.HTTP, opts.Domain)
			res.Rows = append(res.Rows, r.Rows...)
			res.Warnings = append(res.Warnings, r.Warnings...)
		case "commoncrawl":
			r := CollectCommonCrawl(ctx, opts.HTTP, opts.Domain, opts.WaybackLimit)
			res.Rows = append(res.Rows, r.Rows...)
			res.Warnings = append(res.Warnings, r.Warnings...)
		default:
			res.Warnings = append(res.Warnings, "unknown evidence source: "+source)
		}
	}
	return res
}

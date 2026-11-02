package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// waybackCDXURL is a variable so tests can point the adapter at a local server.
var waybackCDXURL = "https://web.archive.org/cdx/search/cdx"

const maxWaybackBody = 16 << 20

var (
	staticExtRe    = regexp.MustCompile(`(?i)\.(js|mjs|css|png|jpe?g|gif|svg|webp|avif|jfif|ico|woff2?|ttf|eot|map|xml|txt|pdf|zip|gz|br|mp4|webm|mp3|wasm)$`)
	staticPrefixRe = regexp.MustCompile(`(?i)^/(?:_next/static|static|assets|main~|vendor~|chunks?|fonts?|images?|img|css|js)/`)
)

// WaybackOptions bounds a passive archive pass. Delay is deliberately applied
// between hosts: the CDX API returns 429 after roughly twenty wildcard queries.
type WaybackOptions struct {
	Limit   int
	Delay   time.Duration
	Retries int
}

// CollectWayback queries the CDX index for each host sequentially. Only
// non-static, first-seen paths are kept, so a host with thousands of archived
// JS chunks does not drown the useful API surface.
func CollectWayback(ctx context.Context, hc *http.Client, hosts []string, opts WaybackOptions) Result {
	if opts.Limit <= 0 {
		opts.Limit = 200
	}
	if opts.Delay <= 0 {
		opts.Delay = 3 * time.Second
	}
	if opts.Retries <= 0 {
		opts.Retries = 3
	}
	var res Result
	for i, host := range hosts {
		if err := ctx.Err(); err != nil {
			res.Warnings = append(res.Warnings, "wayback: cancelled before all hosts were queried")
			break
		}
		rows, warnings := collectWaybackHost(ctx, hc, host, opts)
		res.Rows = append(res.Rows, rows...)
		res.Warnings = append(res.Warnings, warnings...)
		if i < len(hosts)-1 {
			select {
			case <-ctx.Done():
				res.Warnings = append(res.Warnings, "wayback: cancelled before all hosts were queried")
				return res
			case <-time.After(opts.Delay):
			}
		}
	}
	return res
}

// waybackMimetypeDetail renders the CDX mimetype as detail text, or "" when the
// archive did not report one.
func waybackMimetypeDetail(mt string) string {
	mt = strings.TrimSpace(mt)
	if mt == "" {
		return ""
	}
	return "mimetype: " + mt
}

func collectWaybackHost(ctx context.Context, hc *http.Client, host string, opts WaybackOptions) ([]Row, []string) {
	q := url.Values{}
	q.Set("url", host+"/*")
	q.Set("output", "json")
	q.Set("fl", "original,statuscode,mimetype")
	q.Set("collapse", "urlkey")
	q.Set("limit", strconv.Itoa(opts.Limit))
	endpoint := waybackCDXURL + "?" + q.Encode()

	var body []byte
	var status int
	var lastErr error
	for attempt := 1; attempt <= opts.Retries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, []string{fmt.Sprintf("wayback %s: %v", host, err)}
		}
		req.Header.Set("User-Agent", "jsscan-evidence/1.0 (authorized security assessment)")
		req.Header.Set("Accept", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
		} else {
			status = resp.StatusCode
			body, err = io.ReadAll(io.LimitReader(resp.Body, maxWaybackBody))
			_ = resp.Body.Close()
			if err != nil {
				lastErr = err
			}
		}
		if err == nil && status == http.StatusOK {
			break
		}
		if status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable && status != http.StatusGatewayTimeout && err == nil {
			return nil, []string{fmt.Sprintf("wayback %s: HTTP %d", host, status)}
		}
		if attempt < opts.Retries {
			wait := time.Duration(attempt) * 10 * time.Second
			select {
			case <-ctx.Done():
				return nil, []string{"wayback: cancelled during backoff"}
			case <-time.After(wait):
			}
		}
	}
	if status != http.StatusOK {
		msg := fmt.Sprintf("wayback %s: HTTP %d", host, status)
		if lastErr != nil {
			msg = fmt.Sprintf("wayback %s: %v", host, lastErr)
		}
		return nil, []string{msg}
	}

	var table [][]string
	if err := json.Unmarshal(body, &table); err != nil {
		return nil, []string{fmt.Sprintf("wayback %s: invalid CDX JSON: %v", host, err)}
	}
	if len(table) < 2 {
		return nil, nil
	}
	header := table[0]
	idx := map[string]int{}
	for i, name := range header {
		idx[name] = i
	}
	seen := map[string]bool{}
	now := time.Now().UTC()
	rows := make([]Row, 0, opts.Limit)
	for _, rec := range table[1:] {
		if len(rows) >= opts.Limit {
			break
		}
		get := func(name string) string {
			i, ok := idx[name]
			if !ok || i >= len(rec) {
				return ""
			}
			return rec[i]
		}
		original := get("original")
		if original == "" {
			continue
		}
		path, ok := waybackPath(original)
		if !ok || seen[path] {
			continue
		}
		seen[path] = true
		statusCode, _ := strconv.Atoi(get("statuscode"))
		rows = append(rows, Row{
			Source:     SourceWayback,
			Host:       host,
			Kind:       "url",
			URL:        original,
			Path:       path,
			StatusCode: statusCode,
			// The CDX mimetype is metadata, not a page title. Title stays empty
			// (a Wayback row has no fetched document) and the mimetype travels in
			// Note, which the Evidence table renders beside it.
			Note:      waybackMimetypeDetail(get("mimetype")),
			FetchedAt: now,
		})
	}
	return rows, nil
}

// staticPath reports whether path is a static asset. Kept as a helper for the
// tests and for callers that want the same reading as the adapter.
func staticPath(path string) bool {
	return strings.TrimSpace(path) != "" && (staticExtRe.MatchString(path) || staticPrefixRe.MatchString(path))
}

// waybackPath normalises a CDX original into the dedupe key and rejects the
// archive noise the benchmark produced: prose embedded in a path ("API throws
// error…"), trailing encoded apostrophes/backslashes, and percent-encoded
// spaces or quotes. A rejected row is not evidence of an endpoint.
func waybackPath(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "", false
	}
	path := u.Path
	if path != "/" {
		path = strings.TrimSuffix(path, "/")
	}
	if path == "" || path == "/" {
		return "", false
	}
	lower := strings.ToLower(path)
	if strings.ContainsAny(path, " \t\r\n'\"`") {
		return "", false
	}
	for _, noise := range []string{"%20", "%22", "%27", "%5c"} {
		if strings.Contains(lower, noise) {
			return "", false
		}
	}
	if strings.Contains(lower, "throws") || strings.HasSuffix(path, "\\") {
		return "", false
	}
	if staticPath(path) {
		return "", false
	}
	return path, true
}

package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"jsscan/internal/netguard"
)

// waybackReplayURL is the replay host; the CDX base is waybackCDXURL. Both are
// variables so tests never contact archive.org.
var waybackReplayURL = "https://web.archive.org/web"

const (
	archiveUserAgent = "jsscan-archive/1.0 (authorized security assessment)"
	archiveMaxBody   = 8 << 20
)

// ArchivedOptions bounds an archived-bundle pass. It is off by default: the
// caller only runs it when the operator opted in (platform Options
// ArchivedBundles, or the explicit evidence source selection).
type ArchivedOptions struct {
	Limit     int
	MaxBodies int
	MaxBytes  int64
	Delay     time.Duration
	HTTP      *http.Client
}

// ArchivedItem is one archived JS/JSON capture from the CDX index.
type ArchivedItem struct {
	Timestamp string
	Original  string
	MIMEType  string
	Digest    string
}

// ArchivedBundle is a fetched archived body.
type ArchivedBundle struct {
	Item ArchivedItem
	Body []byte
}

// ArchiveHTTPClient is the dedicated public-archive client: an honest jsscan
// user agent, netguard pinning, no cookies and no target/auth credentials.
func ArchiveHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           netguard.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     false,
			ResponseHeaderTimeout: 20 * time.Second,
		},
	}
}

// ListArchivedBundles asks the CDX index for JS/JSON captures of the domain.
// collapse=digest keeps one capture per body; the mimetype filter selects the
// two families the archived pass can scan.
func ListArchivedBundles(ctx context.Context, hc *http.Client, domain string, limit int) ([]ArchivedItem, []string) {
	if hc == nil {
		hc = http.DefaultClient
	}
	if limit <= 0 {
		limit = 200
	}
	q := url.Values{}
	q.Set("url", domain+"/*")
	q.Set("output", "json")
	q.Set("fl", "timestamp,original,mimetype,digest")
	q.Set("collapse", "digest")
	q.Add("filter", "statuscode:200")
	q.Add("filter", "mimetype:(javascript|json)")
	q.Set("limit", strconv.Itoa(limit))
	endpoint := waybackCDXURL + "?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, []string{fmt.Sprintf("archived: %v", err)}
	}
	req.Header.Set("User-Agent", archiveUserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, []string{fmt.Sprintf("archived: cdx: %v", err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, []string{fmt.Sprintf("archived: cdx HTTP %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, archiveMaxBody))
	if err != nil {
		return nil, []string{fmt.Sprintf("archived: cdx read: %v", err)}
	}
	var rows [][]string
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, []string{fmt.Sprintf("archived: cdx decode: %v", err)}
	}
	if len(rows) < 2 {
		return nil, nil
	}
	index := map[string]int{}
	for i, name := range rows[0] {
		index[strings.ToLower(strings.TrimSpace(name))] = i
	}
	at := func(row []string, key string) string {
		i, ok := index[key]
		if !ok || i >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[i])
	}
	out := make([]ArchivedItem, 0, len(rows)-1)
	for _, row := range rows[1:] {
		item := ArchivedItem{
			Timestamp: at(row, "timestamp"),
			Original:  at(row, "original"),
			MIMEType:  at(row, "mimetype"),
			Digest:    at(row, "digest"),
		}
		if item.Timestamp == "" || item.Original == "" {
			continue
		}
		out = append(out, item)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// FetchArchivedBundle retrieves one replay body, capped. A body over the cap is
// truncated and reported, never silently accepted as complete.
func FetchArchivedBundle(ctx context.Context, hc *http.Client, item ArchivedItem, maxBytes int64) ([]byte, []string) {
	if hc == nil {
		hc = http.DefaultClient
	}
	if maxBytes <= 0 || maxBytes > archiveMaxBody {
		maxBytes = archiveMaxBody
	}
	endpoint := strings.TrimRight(waybackReplayURL, "/") + "/" + item.Timestamp + "id_/" + item.Original
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, []string{fmt.Sprintf("archived %s: %v", item.Original, err)}
	}
	req.Header.Set("User-Agent", archiveUserAgent)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, []string{fmt.Sprintf("archived %s: %v", item.Original, err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, []string{fmt.Sprintf("archived %s: HTTP %d", item.Original, resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, []string{fmt.Sprintf("archived %s: read: %v", item.Original, err)}
	}
	if int64(len(body)) > maxBytes {
		return body[:maxBytes], []string{fmt.Sprintf("archived %s: body truncated at %d bytes", item.Original, maxBytes)}
	}
	return body, nil
}

// CollectArchivedBundles lists and fetches the JS/JSON captures under the
// explicit body and byte budgets. It never fetches a non-archive host: every
// request goes to the replay host.
func CollectArchivedBundles(ctx context.Context, domain string, opts ArchivedOptions) ([]ArchivedBundle, []string) {
	hc := opts.HTTP
	if hc == nil {
		hc = ArchiveHTTPClient()
	}
	items, warnings := ListArchivedBundles(ctx, hc, domain, opts.Limit)
	if len(items) == 0 {
		return nil, warnings
	}
	maxBodies := opts.MaxBodies
	if maxBodies <= 0 {
		maxBodies = 25
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 8 << 20
	}
	delay := opts.Delay
	if delay <= 0 {
		delay = 500 * time.Millisecond
	}
	var out []ArchivedBundle
	var total int64
	for _, item := range items {
		if err := ctx.Err(); err != nil {
			warnings = append(warnings, "archived: cancelled before all captures were fetched")
			break
		}
		if len(out) >= maxBodies || total >= maxBytes {
			warnings = append(warnings, fmt.Sprintf("archived: budget reached (%d bodies, %d bytes)", len(out), total))
			break
		}
		body, w := FetchArchivedBundle(ctx, hc, item, maxBytes-total)
		warnings = append(warnings, w...)
		if len(body) == 0 {
			continue
		}
		total += int64(len(body))
		out = append(out, ArchivedBundle{Item: item, Body: body})
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
	}
	return out, warnings
}

// CollectArchivedEvidence is the evidence-source adapter for the operator's
// explicit collect: one row per archived JS/JSON capture, with the mimetype and
// digest recorded honestly. The body is not stored.
func CollectArchivedEvidence(ctx context.Context, domain string, opts ArchivedOptions) Result {
	bundles, warnings := CollectArchivedBundles(ctx, domain, opts)
	res := Result{Warnings: warnings}
	for _, bundle := range bundles {
		host, path := "", ""
		if u, err := url.Parse(bundle.Item.Original); err == nil {
			host, path = u.Hostname(), u.Path
		}
		res.Rows = append(res.Rows, Row{
			Source:    SourceArchived,
			Host:      host,
			Kind:      "archive",
			URL:       bundle.Item.Original,
			Path:      path,
			Title:     bundle.Item.MIMEType,
			Detail:    fmt.Sprintf("archived %s · sha256 %s · %d bytes", bundle.Item.Timestamp, bundle.Item.Digest, len(bundle.Body)),
			FetchedAt: time.Now(),
		})
	}
	return res
}

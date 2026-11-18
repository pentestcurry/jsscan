package enum

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// --- Wayback Machine CDX -------------------------------------------------------

// WaybackSource reads historical hostnames from the Internet Archive CDX API.
//
// Hypothesis: archived URLs expose hosts that never appeared in Certificate
// Transparency (no public cert, or private CA), at the cost of many dead names.
//
// Deprecated for enumeration, and no longer offered in the selectable set.
// The wildcard query it uses is structurally wrong for host discovery: CDX
// returns urlkeys in sort order, so the limit truncates at the apex's own
// archived paths. Measured against *.upstox.com/*, limit=200 returned the same
// two distinct hosts as limit=5000, 20000 and 50000 — upstox.com and
// www.upstox.com — and one query cost 6-60 seconds. Across the stored scans
// the source produced 110,915 records for 8 names (4,974 records per name) and
// failed 13 of 38 runs.
//
// The constructor stays: a stored scan's options may name it, and a rescan
// must still be able to build its sources. Wayback is worth using per host,
// and that is what internal/evidence does — it queries CDX host by host and
// found 21 API paths on api.upstox.com that this source never saw.
type WaybackSource struct {
	Endpoint string // must contain {domain}
	HTTP     HTTPSource
}

func (WaybackSource) Name() string          { return "wayback" }
func (WaybackSource) ResolvesLiveDNS() bool { return false }

func (w WaybackSource) endpoint(domain string) string {
	ep := w.Endpoint
	if ep == "" {
		ep = "https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=500"
	}
	return strings.Replace(ep, "{domain}", url.PathEscape(domain), 1)
}

func (w WaybackSource) Collect(ctx context.Context, domain string) ([]string, error) {
	u := w.endpoint(domain)
	raw, err := fetchBytes(ctx, w.HTTP, u)
	if err != nil {
		return nil, err
	}
	// CDX JSON is [[header...],[row...],...]
	var rows [][]string
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("wayback decode: %w", err)
	}
	out := make([]string, 0, len(rows))
	for i, row := range rows {
		if i == 0 && len(row) > 0 && row[0] == "original" {
			continue
		}
		if len(row) == 0 {
			continue
		}
		if host := hostFromURL(row[0]); host != "" {
			out = append(out, host)
		}
	}
	return out, nil
}

func hostFromURL(raw string) string {
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// --- HackerTarget --------------------------------------------------------------

// HackerTargetSource uses the free hostsearch API.
//
// Hypothesis: a small DNS-derived free list adds names CT miss; rate limits are
// strict, so this is a low-volume complement, not a primary source.
type HackerTargetSource struct {
	Endpoint string
	HTTP     HTTPSource
}

func (HackerTargetSource) Name() string          { return "hackertarget" }
func (HackerTargetSource) ResolvesLiveDNS() bool { return false }

func (h HackerTargetSource) Collect(ctx context.Context, domain string) ([]string, error) {
	ep := h.Endpoint
	if ep == "" {
		ep = "https://api.hackertarget.com/hostsearch/?q={domain}"
	}
	u := strings.Replace(ep, "{domain}", url.QueryEscape(domain), 1)
	raw, err := fetchBytes(ctx, h.HTTP, u)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil, nil
	}
	low := strings.ToLower(text)
	if strings.Contains(low, "error") || strings.Contains(low, "api count exceeded") ||
		strings.Contains(low, "rate limit") || strings.Contains(low, "invalid") {
		return nil, fmt.Errorf("hackertarget: %s", truncate(text, 160))
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		// format: host,ip
		host, _, _ := strings.Cut(line, ",")
		host = strings.TrimSpace(host)
		if host != "" {
			out = append(out, host)
		}
	}
	return out, sc.Err()
}

// --- Anubis --------------------------------------------------------------------

// AnubisSource reads https://jonlu.ca/anubis — a free aggregated subdomain list.
//
// Hypothesis: aggregation mirrors part of subfinder; measuring overlap tells us
// whether keeping it is worth the extra HTTP call.
type AnubisSource struct {
	Endpoint string
	HTTP     HTTPSource
}

func (AnubisSource) Name() string          { return "anubis" }
func (AnubisSource) ResolvesLiveDNS() bool { return false }

func (a AnubisSource) Collect(ctx context.Context, domain string) ([]string, error) {
	ep := a.Endpoint
	if ep == "" {
		ep = "https://jonlu.ca/anubis/subdomains/{domain}"
	}
	u := strings.Replace(ep, "{domain}", url.PathEscape(domain), 1)
	var names []string
	if err := fetchJSON(ctx, a.HTTP, u, &names); err != nil {
		return nil, err
	}
	return names, nil
}

// --- URLScan -------------------------------------------------------------------

// URLScanSource queries the public urlscan.io search API (no key, rate-limited).
//
// Hypothesis: hosts observed in public scans include app/CDN names that passive
// DNS/CT miss; volume is smaller but often currently alive.
type URLScanSource struct {
	Endpoint string
	HTTP     HTTPSource
}

func (URLScanSource) Name() string          { return "urlscan" }
func (URLScanSource) ResolvesLiveDNS() bool { return false }

func (u URLScanSource) Collect(ctx context.Context, domain string) ([]string, error) {
	ep := u.Endpoint
	if ep == "" {
		ep = "https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100"
	}
	rawURL := strings.Replace(ep, "{domain}", url.QueryEscape(domain), 1)
	var payload struct {
		Results []struct {
			Page struct {
				Domain     string `json:"domain"`
				ApexDomain string `json:"apexDomain"`
			} `json:"page"`
		} `json:"results"`
	}
	if err := fetchJSON(ctx, u.HTTP, rawURL, &payload); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(payload.Results))
	for _, r := range payload.Results {
		if r.Page.Domain != "" {
			out = append(out, r.Page.Domain)
		}
	}
	return out, nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

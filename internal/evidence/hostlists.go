package evidence

import (
	"bufio"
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

// CollectCertSpotter reads the free Cert Spotter issuance API and returns
// in-scope names. It is a CT substitute for crt.sh, which was returning 502
// in the benchmark runs.
func CollectCertSpotter(ctx context.Context, hc *http.Client, domain string) Result {
	var res Result
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		res.Warnings = append(res.Warnings, "certspotter: empty domain")
		return res
	}
	q := url.Values{}
	q.Set("domain", domain)
	q.Set("include_subdomains", "true")
	q.Set("expand", "dns_names")
	endpoint := "https://api.certspotter.com/v1/issuances?" + q.Encode()
	body, err := evidenceGET(ctx, hc, endpoint, maxEvidenceDoc)
	if err != nil {
		res.Warnings = append(res.Warnings, "certspotter: "+err.Error())
		return res
	}
	var issuances []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(body, &issuances); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("certspotter: invalid JSON: %v", err))
		return res
	}
	seen := map[string]bool{}
	now := time.Now().UTC()
	for _, issue := range issuances {
		for _, raw := range issue.DNSNames {
			name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(raw, "*.")))
			if name == "" || seen[name] {
				continue
			}
			if name != domain && !strings.HasSuffix(name, "."+domain) {
				continue
			}
			seen[name] = true
			res.Rows = append(res.Rows, Row{
				Source:    SourceCertSpotter,
				Host:      name,
				Kind:      "host",
				URL:       "https://" + name,
				Title:     "certspotter",
				FetchedAt: now,
			})
			if len(res.Rows) >= 500 {
				res.Warnings = append(res.Warnings, "certspotter: capped at 500 names")
				return res
			}
		}
	}
	return res
}

// CollectRapidDNS parses the public RapidDNS subdomain page. It is optional
// because the scan's enumeration already covers most of the same names.
func CollectRapidDNS(ctx context.Context, hc *http.Client, domain string) Result {
	var res Result
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		res.Warnings = append(res.Warnings, "rapiddns: empty domain")
		return res
	}
	endpoint := "https://rapiddns.io/subdomain/" + url.PathEscape(domain) + "?full=1"
	body, err := evidenceGET(ctx, hc, endpoint, maxEvidenceDoc)
	if err != nil {
		res.Warnings = append(res.Warnings, "rapiddns: "+err.Error())
		return res
	}
	re := regexp.MustCompile(`(?i)[a-z0-9][a-z0-9._-]*\.` + regexp.QuoteMeta(domain))
	seen := map[string]bool{}
	now := time.Now().UTC()
	for _, match := range re.FindAllString(string(body), -1) {
		name := strings.ToLower(strings.TrimSuffix(match, "."))
		if name == "" || seen[name] {
			continue
		}
		if name != domain && !strings.HasSuffix(name, "."+domain) {
			continue
		}
		seen[name] = true
		res.Rows = append(res.Rows, Row{
			Source:    SourceRapidDNS,
			Host:      name,
			Kind:      "host",
			URL:       "https://" + name,
			Title:     "rapiddns",
			FetchedAt: now,
		})
		if len(res.Rows) >= 500 {
			res.Warnings = append(res.Warnings, "rapiddns: capped at 500 names")
			break
		}
	}
	return res
}

// CollectURLScan stores the search-result pages only. The result-detail API
// requires a key, so no request list is fetched here.
func CollectURLScan(ctx context.Context, hc *http.Client, domain string) Result {
	var res Result
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		res.Warnings = append(res.Warnings, "urlscan: empty domain")
		return res
	}
	q := url.Values{}
	q.Set("q", "domain:"+domain)
	q.Set("size", "100")
	endpoint := "https://urlscan.io/api/v1/search/?" + q.Encode()
	body, err := evidenceGET(ctx, hc, endpoint, maxEvidenceDoc)
	if err != nil {
		res.Warnings = append(res.Warnings, "urlscan: "+err.Error())
		return res
	}
	var payload struct {
		Results []struct {
			Page struct {
				URL    string `json:"url"`
				Domain string `json:"domain"`
			} `json:"page"`
			Task struct {
				URL string `json:"url"`
			} `json:"task"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("urlscan: invalid JSON: %v", err))
		return res
	}
	seen := map[string]bool{}
	now := time.Now().UTC()
	for _, r := range payload.Results {
		raw := r.Page.URL
		if raw == "" {
			raw = r.Task.URL
		}
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		host := strings.ToLower(r.Page.Domain)
		if host == "" {
			if u, err := url.Parse(raw); err == nil {
				host = u.Hostname()
			}
		}
		res.Rows = append(res.Rows, Row{
			Source:    SourceURLScan,
			Host:      host,
			Kind:      "page",
			URL:       raw,
			Title:     "urlscan",
			FetchedAt: now,
		})
	}
	res.Warnings = append(res.Warnings, "urlscan: result details require an API key; only search-result pages were stored")
	return res
}

// CollectCommonCrawl is the optional index adapter. The environment used for
// the benchmark could not reach index.commoncrawl.org; a failure is reported
// as a warning rather than failing the whole collection.
func CollectCommonCrawl(ctx context.Context, hc *http.Client, domain string, limit int) Result {
	var res Result
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		res.Warnings = append(res.Warnings, "commoncrawl: empty domain")
		return res
	}
	if limit <= 0 {
		limit = 500
	}
	coll, err := evidenceGET(ctx, hc, "https://index.commoncrawl.org/collinfo.json", maxEvidenceDoc)
	if err != nil {
		res.Warnings = append(res.Warnings, "commoncrawl: "+err.Error())
		return res
	}
	var indexes []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(coll, &indexes); err != nil || len(indexes) == 0 {
		res.Warnings = append(res.Warnings, "commoncrawl: no index list")
		return res
	}
	q := url.Values{}
	q.Set("url", domain+"/*")
	q.Set("output", "json")
	q.Set("fl", "url,status,mime")
	q.Set("collapse", "urlkey")
	q.Set("limit", strconv.Itoa(limit))
	endpoint := "https://index.commoncrawl.org/" + url.PathEscape(indexes[0].ID) + "?" + q.Encode()
	body, err := evidenceGET(ctx, hc, endpoint, maxWaybackBody)
	if err != nil {
		res.Warnings = append(res.Warnings, "commoncrawl: "+err.Error())
		return res
	}
	seen := map[string]bool{}
	now := time.Now().UTC()
	sc := bufio.NewScanner(strings.NewReader(string(body)))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		var rec struct {
			URL    string `json:"url"`
			Status string `json:"status"`
			MIME   string `json:"mime"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.URL == "" {
			continue
		}
		u, err := url.Parse(rec.URL)
		if err != nil || staticPath(u.Path) || seen[u.Path] {
			continue
		}
		seen[u.Path] = true
		statusCode, _ := strconv.Atoi(rec.Status)
		res.Rows = append(res.Rows, Row{
			Source:     "commoncrawl",
			Host:       u.Hostname(),
			Kind:       "url",
			URL:        rec.URL,
			Path:       u.Path,
			StatusCode: statusCode,
			Title:      rec.MIME,
			FetchedAt:  now,
		})
		if len(res.Rows) >= limit {
			break
		}
	}
	if err := sc.Err(); err != nil {
		res.Warnings = append(res.Warnings, "commoncrawl: "+err.Error())
	}
	return res
}

func evidenceGET(ctx context.Context, hc *http.Client, endpoint string, cap int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "jsscan-evidence/1.0 (authorized security assessment)")
	req.Header.Set("Accept", "application/json,text/html;q=0.9,*/*;q=0.8")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, cap+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > cap {
		return nil, fmt.Errorf("response exceeds %d bytes", cap)
	}
	return body, nil
}

package vdp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// policyPageCap bounds the document stored; programme policies are pages, not
// downloads.
const policyPageCap = 2 << 20 // 2 MiB

// FetchPolicyPage retrieves the document a programme names as its policy and
// returns it with the body stored verbatim. A fetch that fails or is refused
// is still a PolicyPage carrying the status and a note — "the policy URL
// answers 403" is a fact about the programme, not an error to swallow.
func FetchPolicyPage(ctx context.Context, hc *http.Client, url string) *PolicyPage {
	if hc == nil {
		hc = http.DefaultClient
	}
	pp := &PolicyPage{URL: url, FetchedAt: time.Now()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		pp.Note = err.Error()
		return pp
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := hc.Do(req)
	if err != nil {
		pp.Note = err.Error()
		return pp
	}
	defer resp.Body.Close()
	pp.Status = resp.StatusCode
	pp.ContentType = resp.Header.Get("Content-Type")
	body, err := io.ReadAll(io.LimitReader(resp.Body, policyPageCap))
	if err != nil {
		pp.Note = "body read failed: " + err.Error()
		return pp
	}
	if resp.StatusCode != http.StatusOK {
		pp.Note = fmt.Sprintf("not served (%s)", resp.Status)
		return pp
	}
	pp.Raw = string(body)
	return pp
}

var (
	linkTagRe  = regexp.MustCompile(`(?i)<link\b[^>]*>`)
	linkAttrRe = regexp.MustCompile(`(?i)(rel|type|href)\s*=\s*["']([^"']*)["']`)
)

// alternateMarkdownURL returns the absolute URL of a text/markdown rendition
// the page advertises via <link rel="alternate" type="text/markdown" href=…>,
// or "" when it advertises none. Same document, agent-readable form — the site
// itself labels it as such. Relative hrefs are resolved against pageURL.
func alternateMarkdownURL(pageURL, body string) string {
	base, err := url.Parse(pageURL)
	if err != nil {
		return ""
	}
	for _, tag := range linkTagRe.FindAllString(body, -1) {
		var rel, typ, href string
		for _, m := range linkAttrRe.FindAllStringSubmatch(tag, -1) {
			switch strings.ToLower(m[1]) {
			case "rel":
				rel = m[2]
			case "type":
				typ = m[2]
			case "href":
				href = m[2]
			}
		}
		if href == "" || !strings.Contains(strings.ToLower(rel), "alternate") {
			continue
		}
		if !strings.Contains(strings.ToLower(typ), "text/markdown") {
			continue
		}
		ref, err := url.Parse(href)
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref)
		if abs.Scheme == "http" || abs.Scheme == "https" {
			return abs.String()
		}
	}
	return ""
}

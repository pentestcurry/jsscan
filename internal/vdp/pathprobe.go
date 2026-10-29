package vdp

import (
	"context"
	"io"
	"net/http"
	"strings"
)

// DisclosurePaths is the fixed, bounded list of locations where organisations
// publish their own disclosure programme. This is a look-up list, not a
// content scan: nothing here is fuzzed, guessed or enumerated beyond it.
var DisclosurePaths = []string{
	"/security",
	"/security/",
	"/security-policy",
	"/securitypolicy",
	"/responsible-disclosure",
	"/vulnerability-disclosure",
	"/security/responsible-disclosure",
	"/security/vulnerability-disclosure",
	"/security/disclosure",
	"/bug-bounty",
	"/bugbounty",
	"/security/bug-bounty",
	"/legal/security",
	"/security/policy",
	"/security/vdp",
	"/vdp",
	"/trust/security",
	"/report-a-vulnerability",
}

// pathBodyCap bounds one probed page.
const pathBodyCap = 512 << 10 // 512 KiB

// robotsUA is the product token used for robots.txt group matching.
const robotsUA = "jsscan-vdp"

// PathHit is one probed location. Notes explain absences (a robots.txt skip)
// without pretending they were hits.
type PathHit struct {
	URL         string `json:"url"`
	Status      int    `json:"status,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Raw         string `json:"raw,omitempty"`
	Note        string `json:"note,omitempty"`
}

// ProbePaths fetches the candidate paths under base ("https://domain"),
// respecting the target's robots.txt (fetched once), and returns every 200
// response with its body raw, plus a note for each path robots.txt forbade.
// Bounded: one request per path plus one for robots.txt. On transport-level
// failure of the first fetch the caller may retry with the http base.
func ProbePaths(ctx context.Context, hc *http.Client, base string, paths []string) []PathHit {
	if hc == nil {
		hc = http.DefaultClient
	}
	base = strings.TrimSuffix(base, "/")
	var hits []PathHit
	rules := fetchRobots(ctx, hc, base+"/robots.txt")
	for _, p := range paths {
		url := base + p
		if rules != "" && robotsDisallows(rules, p) {
			hits = append(hits, PathHit{URL: url, Note: "skipped: robots.txt disallow"})
			continue
		}
		if hit := fetchPath(ctx, hc, url); hit != nil {
			hits = append(hits, *hit)
		}
	}
	return hits
}

func fetchRobots(ctx context.Context, hc *http.Client, url string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := hc.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return ""
	}
	return string(body)
}

func fetchPath(ctx context.Context, hc *http.Client, url string) *PathHit {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := hc.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, pathBodyCap))
	if err != nil {
		return nil
	}
	return &PathHit{
		URL:         url,
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Raw:         string(body),
	}
}

// robotsDisallows reports whether path is Disallowed for us by a robots.txt
// body. Groups whose User-agent is "*" or a prefix of our product token apply
// (all applying groups are merged, so any of their Disallows forbids); empty
// Disallow never forbids. Group state switches on each User-agent line, the
// standard simplification.
func robotsDisallows(raw, path string) bool {
	ours := false
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "user-agent":
			ag := strings.ToLower(strings.TrimSpace(val))
			ours = ag == "*" || (ag != "" && strings.HasPrefix(strings.ToLower(robotsUA), ag))
		case "disallow":
			if !ours {
				continue
			}
			p := strings.TrimSpace(val)
			if p == "" {
				continue
			}
			if strings.HasPrefix(path, p) {
				return true
			}
		}
	}
	return false
}

package enum

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// githubAPIBase is the REST host; the test points it at an httptest server.
var githubAPIBase = "https://api.github.com"

// GitHubCodeSource searches public code for the scan domain and extracts only
// names under that domain. It is selectable, never recommended:
//
//   - it needs the operator's PAT (JSSCAN_GITHUB_TOKEN); without it the source
//     logs a note and returns nothing — no request, no failure;
//   - GitHub's code search is 10 requests/minute, so one query per scan is the
//     whole budget;
//   - a snippet is never a secret finding. Only hostnames under the scan domain
//     are emitted; the snippet text stays out of the pipeline (research 27).
type GitHubCodeSource struct{}

func (GitHubCodeSource) Name() string          { return "github-code" }
func (GitHubCodeSource) ResolvesLiveDNS() bool { return false }

type githubSearchResponse struct {
	Items []struct {
		HTMLURL    string `json:"html_url"`
		Path       string `json:"path"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		TextMatches []struct {
			Fragment string `json:"fragment"`
		} `json:"text_matches"`
	} `json:"items"`
}

func (GitHubCodeSource) Collect(ctx context.Context, domain string) ([]string, error) {
	token := strings.TrimSpace(os.Getenv("JSSCAN_GITHUB_TOKEN"))
	if token == "" {
		log.Printf("github-code: JSSCAN_GITHUB_TOKEN is not set; source skipped (no request)")
		return nil, nil
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return nil, nil
	}
	if err := rateLimiter.Wait(ctx, "api.github.com", 1, 2); err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("q", `"`+domain+`"`)
	q.Set("per_page", "100")
	rawURL := githubAPIBase + "/search/code?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github.text-match+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", userAgent)
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github-code: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("github-code: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("github-code: %w", err)
	}
	var doc githubSearchResponse
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("github-code: decode: %w", err)
	}

	nameRe := regexp.MustCompile(`(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+` + regexp.QuoteMeta(domain) + `)\b`)
	seen := make(map[string]struct{}, 64)
	var names []string
	add := func(text string) {
		for _, m := range nameRe.FindAllStringSubmatch(text, -1) {
			name := strings.ToLower(strings.TrimSuffix(m[1], "."))
			if name == domain {
				continue
			}
			if _, dup := seen[name]; dup {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
			if len(names) >= 200 {
				return
			}
		}
	}
	for _, item := range doc.Items {
		if len(names) >= 200 {
			break
		}
		add(item.HTMLURL)
		add(item.Path)
		for _, tm := range item.TextMatches {
			add(tm.Fragment)
		}
	}
	return names, nil
}

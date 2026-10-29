package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const maxEvidenceDoc = 8 << 20

var (
	initializerSrcRe = regexp.MustCompile(`(?i)src=["']([^"']*swagger-initializer\.js[^"']*)["']`)
	specURLRe        = regexp.MustCompile(`(?i)(url|configUrl|specUrl)\s*[:=]\s*["']([^"']+)["']`)
)

// commonSpecPaths are tried only after the root/UI did not name a document.
// They are relative to the host root; a host that answers 404 at / can still
// expose a spec at one of these.
var commonSpecPaths = []string{
	"/v2/api-docs",
	"/v3/api-docs",
	"/api-docs",
	"/swagger.json",
	"/openapi.json",
	"/v2/swagger.json",
	"/v3/swagger.json",
	"/v1/api-docs",
}

// CollectOpenAPI discovers and parses one host's OpenAPI/Swagger document.
// base is a full http(s) URL (https://api.example.com). Redirects are followed
// only within the same host so a docs redirect cannot silently aim the fetch at
// an unrelated origin. The returned rows include one raw spec row and one row
// per operation.
func CollectOpenAPI(ctx context.Context, hc *http.Client, base string) Result {
	var res Result
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		res.Warnings = append(res.Warnings, fmt.Sprintf("openapi %s: invalid base URL", base))
		return res
	}
	host := u.Hostname()
	client := *hc
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	fetch := func(raw string) (int, string, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return 0, "", nil, err
		}
		req.Header.Set("User-Agent", "jsscan-evidence/1.0 (authorized security assessment)")
		req.Header.Set("Accept", "application/json,text/html;q=0.9,*/*;q=0.8")
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxEvidenceDoc+1))
		if err != nil {
			return resp.StatusCode, resp.Header.Get("Location"), nil, err
		}
		if len(body) > maxEvidenceDoc {
			return resp.StatusCode, resp.Header.Get("Location"), nil, fmt.Errorf("document exceeds %d bytes", maxEvidenceDoc)
		}
		return resp.StatusCode, resp.Header.Get("Location"), body, nil
	}

	status, location, rootBody, rootErr := fetch(base + "/")
	if rootErr != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("openapi %s: root fetch failed: %v", host, rootErr))
		return res
	}

	candidates := make([]string, 0, 10)
	addCandidate := func(raw string) {
		if raw == "" {
			return
		}
		if resolved := resolveSameHost(base, raw, host); resolved != "" {
			candidates = append(candidates, resolved)
		}
	}

	if location != "" {
		addCandidate(location)
	}
	if looksLikeSwagger(rootBody) {
		addCandidate(base + "/")
	}

	// A UI page names its initializer; the initializer names the real document.
	if len(candidates) > 0 {
		uiURL := candidates[0]
		_, uiLocation, uiBody, uiErr := fetch(uiURL)
		if uiErr == nil {
			if uiLocation != "" {
				if next := resolveSameHost(uiURL, uiLocation, host); next != "" {
					uiURL = next
					_, _, uiBody, _ = fetch(uiURL)
				}
			}
			for _, m := range initializerSrcRe.FindAllStringSubmatch(string(uiBody), -1) {
				initURL := resolveSameHost(uiURL, m[1], host)
				if initURL == "" {
					continue
				}
				_, _, initBody, initErr := fetch(initURL)
				if initErr != nil {
					continue
				}
				for _, sm := range specURLRe.FindAllStringSubmatch(string(initBody), -1) {
					addCandidate(resolveSameHost(initURL, sm[2], host))
				}
			}
			for _, sm := range specURLRe.FindAllStringSubmatch(string(uiBody), -1) {
				addCandidate(resolveSameHost(uiURL, sm[2], host))
			}
		}
	}

	// Root 404/403 is common for API hosts; still try the short list.
	commonLimit := len(commonSpecPaths)
	if status == http.StatusNotFound || status == http.StatusForbidden || status >= 500 {
		commonLimit = 4
	}
	for i := 0; i < commonLimit && i < len(commonSpecPaths); i++ {
		addCandidate(base + commonSpecPaths[i])
	}

	seen := map[string]bool{}
	seenSpec := map[[32]byte]bool{}
	found := false
	for _, specURL := range candidates {
		if seen[specURL] {
			continue
		}
		seen[specURL] = true
		if strings.Contains(specURL, "swagger-ui") && !strings.Contains(specURL, "api-docs") {
			continue
		}
		specStatus, _, body, err := fetch(specURL)
		if err != nil || specStatus != http.StatusOK {
			continue
		}
		rows, hash, ok := openAPIRows(host, base, specURL, body)
		if !ok || seenSpec[hash] {
			continue
		}
		seenSpec[hash] = true
		res.Rows = append(res.Rows, rows...)
		found = true
	}

	if !found {
		res.Warnings = append(res.Warnings, fmt.Sprintf("openapi %s: no spec found (root HTTP %d)", host, status))
	}
	return res
}

func looksLikeSwagger(body []byte) bool {
	s := strings.ToLower(string(body))
	return strings.Contains(s, "swagger") || strings.Contains(s, "openapi") || strings.Contains(s, "api-docs")
}

func resolveSameHost(base, ref, host string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	abs := b.ResolveReference(r)
	if !strings.EqualFold(abs.Hostname(), host) {
		return ""
	}
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return ""
	}
	return abs.String()
}

type openAPIDoc struct {
	OpenAPI string `json:"openapi"`
	Swagger string `json:"swagger"`
	Info    struct {
		Title   string `json:"title"`
		Version string `json:"version"`
	} `json:"info"`
	Paths map[string]map[string]json.RawMessage `json:"paths"`
}

func openAPIRows(host, base, specURL string, body []byte) ([]Row, [32]byte, bool) {
	var zero [32]byte
	var doc openAPIDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, zero, false
	}
	if doc.OpenAPI == "" && doc.Swagger == "" {
		return nil, zero, false
	}
	if doc.Paths == nil {
		return nil, zero, false
	}
	now := time.Now().UTC()
	title := strings.TrimSpace(doc.Info.Title + " " + doc.Info.Version)
	rows := []Row{{
		Source:     SourceOpenAPI,
		Host:       host,
		Kind:       "spec",
		URL:        specURL,
		StatusCode: http.StatusOK,
		Title:      title,
		Detail:     string(body),
		FetchedAt:  now,
	}}
	methods := map[string]bool{
		"get": true, "post": true, "put": true, "patch": true,
		"delete": true, "head": true, "options": true, "trace": true,
	}
	for path, item := range doc.Paths {
		for method, raw := range item {
			if !methods[strings.ToLower(method)] {
				continue
			}
			summary := operationTitle(raw)
			rows = append(rows, Row{
				Source:     SourceOpenAPI,
				Host:       host,
				Kind:       "path",
				URL:        base + path,
				Path:       path,
				Method:     strings.ToUpper(method),
				StatusCode: 0,
				Title:      summary,
				Detail:     string(raw),
				FetchedAt:  now,
			})
		}
	}
	return rows, sha256.Sum256(body), true
}

func operationTitle(raw json.RawMessage) string {
	var op struct {
		Summary     string `json:"summary"`
		OperationID string `json:"operationId"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(raw, &op); err != nil {
		return ""
	}
	for _, s := range []string{op.Summary, op.OperationID, op.Description} {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

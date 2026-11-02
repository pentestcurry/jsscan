package main

import (
	"context"
	cryptotls "crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"jsscan/internal/auth"
	"jsscan/internal/evidence"
	"jsscan/internal/netguard"
	"jsscan/internal/platform"
	"jsscan/internal/ratelimit"
)

type evidenceCollectRequest struct {
	Sources        []string `json:"sources"`
	Hosts          []string `json:"hosts"`
	MaxHosts       int      `json:"max_hosts"`
	WaybackLimit   int      `json:"wayback_limit"`
	WaybackDelayMS int      `json:"wayback_delay_ms"`
	// UseAuth applies the scan's stored auth_config to the *target* OpenAPI
	// client only. Public sources (Wayback/CT/RapidDNS/urlscan) keep a clean
	// client so target cookies/tokens never leave the target.
	UseAuth bool `json:"use_auth"`
	// BearerToken is a one-shot credential: used for this request only and
	// never stored. It takes precedence over UseAuth when both are sent.
	BearerToken string `json:"bearer_token"`
}

type evidenceVerifyRequest struct {
	IDs     []int64 `json:"ids"`
	Limit   int     `json:"limit"`
	UseAuth bool    `json:"use_auth"`
	// BearerToken is a one-shot credential, never stored.
	BearerToken string `json:"bearer_token"`
}

// handleGetEvidence serves the stored evidence rows + a cheap roll-up. The raw
// spec/operation detail is only included with ?detail=1 so a normal tab read is
// small; the stored value itself is never truncated.
func (s *server) handleGetEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.store.GetScanSummary(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	q := r.URL.Query()
	filter := platform.EvidenceFilter{
		Source:        strings.ToLower(strings.TrimSpace(q.Get("source"))),
		Host:          strings.ToLower(strings.TrimSpace(q.Get("host"))),
		Kind:          strings.ToLower(strings.TrimSpace(q.Get("kind"))),
		Query:         strings.TrimSpace(q.Get("q")),
		Limit:         atoiDefault(q.Get("limit"), 200),
		Offset:        atoiDefault(q.Get("offset"), 0),
		IncludeDetail: q.Get("detail") == "1" || q.Get("raw") == "1",
	}
	rows, total, err := s.store.GetEvidence(id, filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if rows == nil {
		rows = []platform.EvidenceRow{}
	}
	summary, err := s.store.GetEvidenceSummary(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scan_id":         id,
		"summary":         summary,
		"rows":            rows,
		"total":           total,
		"offset":          filter.Offset,
		"limit":           filter.Limit,
		"auth_configured": sc.Options.AuthConfig != nil,
	})
}

// handleCollectEvidence runs the independent evidence sources against the
// scan's own responding, in-scope hosts. It sends no crawl: OpenAPI discovery
// is a bounded set of GETs per candidate host and Wayback is passive. The call
// is synchronous because the dashboard shows its spinner and the result is
// persisted before the response.
func (s *server) handleCollectEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.store.GetScanSummary(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	var req evidenceCollectRequest
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
			return
		}
	}
	sources, err := normalizeEvidenceSources(req.Sources)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	// The scan option is the operator's archive switch: the archive pass is off
	// unless the scan was created with archived_bundles=true.
	if sc.Options.ArchivedBundles {
		present := false
		for _, source := range sources {
			if source == "archived-bundles" {
				present = true
				break
			}
		}
		if !present {
			sources = append(sources, "archived-bundles")
		}
	}
	maxHosts := req.MaxHosts
	if maxHosts <= 0 {
		maxHosts = 25
	}
	if maxHosts > 50 {
		maxHosts = 50
	}
	openapiHosts := selectEvidenceHosts(sc, req.Hosts, maxHosts)
	publicHosts := selectEvidenceHosts(sc, req.Hosts, min(maxHosts, 12))
	targetSources, publicSources := splitEvidenceSources(sources)
	if len(openapiHosts) == 0 && len(publicHosts) == 0 && !hasDomainEvidenceSource(publicSources) {
		// Record the attempt: the tab must not keep asking the operator to
		// press Collect when the sources have no responding host to work with.
		_ = s.store.RecordEvidenceRun(id, sources, 0, 0)
		writeErr(w, http.StatusBadRequest, fmt.Errorf("no responding in-scope hosts are available for evidence collection"))
		return
	}
	bearer := strings.TrimSpace(req.BearerToken)
	authCfg := sc.Options.AuthConfig
	if bearer != "" {
		authCfg = &auth.AuthConfig{BearerToken: bearer}
	}
	useAuth := (req.UseAuth || bearer != "") && len(targetSources) > 0
	if useAuth && authCfg == nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("scan has no auth_config and no bearer_token was supplied"))
		return
	}

	s.evidenceMu.Lock()
	if s.evidenceRunning == nil {
		s.evidenceRunning = map[string]bool{}
	}
	if s.evidenceRunning[id] {
		s.evidenceMu.Unlock()
		writeErr(w, http.StatusConflict, fmt.Errorf("evidence collection is already running for this scan"))
		return
	}
	s.evidenceRunning[id] = true
	s.evidenceMu.Unlock()
	defer func() {
		s.evidenceMu.Lock()
		delete(s.evidenceRunning, id)
		s.evidenceMu.Unlock()
	}()

	budget := 2 * time.Minute
	for _, source := range publicSources {
		if source == evidence.SourceWayback || source == "commoncrawl" || source == "archived-bundles" {
			budget = 8 * time.Minute
			break
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()

	waybackLimit := req.WaybackLimit
	if waybackLimit <= 0 {
		waybackLimit = 200
	}
	if waybackLimit > 1000 {
		waybackLimit = 1000
	}
	delayMS := req.WaybackDelayMS
	if delayMS <= 0 {
		delayMS = 3000
	}
	if delayMS > 60000 {
		delayMS = 60000
	}
	publicHC := evidenceHTTPClient(60 * time.Second)
	targetHC := publicHC
	if useAuth {
		targetHC = evidenceHTTPClient(60 * time.Second)
		if err := applyEvidenceAuth(ctx, targetHC, authCfg); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
	}
	opts := evidence.Options{
		Domain:       sc.Domain,
		WaybackLimit: waybackLimit,
		WaybackDelay: time.Duration(delayMS) * time.Millisecond,
		ArchiveHTTP:  evidence.ArchiveHTTPClient(),
	}
	var res evidence.Result
	if len(targetSources) > 0 {
		if len(openapiHosts) == 0 {
			res.Warnings = append(res.Warnings, "openapi: no responding in-scope hosts")
		} else {
			opts.Hosts = openapiHosts
			opts.Sources = targetSources
			opts.HTTP = targetHC
			r := evidence.Collect(ctx, opts)
			res.Rows = append(res.Rows, r.Rows...)
			res.Warnings = append(res.Warnings, r.Warnings...)
		}
	}
	if len(publicSources) > 0 {
		opts.Hosts = publicHosts
		opts.Sources = publicSources
		opts.HTTP = publicHC
		r := evidence.Collect(ctx, opts)
		res.Rows = append(res.Rows, r.Rows...)
		res.Warnings = append(res.Warnings, r.Warnings...)
	}
	rows := make([]platform.EvidenceRow, 0, len(res.Rows))
	for _, row := range res.Rows {
		rows = append(rows, platform.EvidenceRow{
			Source:     row.Source,
			Host:       row.Host,
			Kind:       row.Kind,
			URL:        row.URL,
			Path:       row.Path,
			Method:     row.Method,
			StatusCode: row.StatusCode,
			Title:      row.Title,
			Detail:     row.Detail,
			Note:       row.Note,
			FetchedAt:  row.FetchedAt,
		})
	}
	if err := s.store.SaveEvidence(id, rows); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	// The run is recorded even when it found nothing, so the tab can say
	// "collected, nothing found" instead of "never collected".
	_ = s.store.RecordEvidenceRun(id, sources, len(rows), len(unionHosts(openapiHosts, publicHosts)))
	summary, err := s.store.GetEvidenceSummary(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scan_id":       id,
		"sources":       sources,
		"hosts":         unionHosts(openapiHosts, publicHosts),
		"openapi_hosts": openapiHosts,
		"public_hosts":  publicHosts,
		"auth_used":     useAuth,
		"collected":     len(rows),
		"warnings":      res.Warnings,
		"summary":       summary,
	})
}

// handleVerifyEvidence is the one active step in this layer: one request per
// selected concrete path, sequentially at 1 req/s, under netguard and the
// scan's own scope. GET/HEAD rows use their method; other operations use a
// non-mutating OPTIONS probe and say so in the note. Templates with {...} are
// skipped because a request without a real value would not prove anything.
func (s *server) handleVerifyEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.store.GetScanSummary(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	var req evidenceVerifyRequest
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
			return
		}
	}
	bearer := strings.TrimSpace(req.BearerToken)
	authCfg := sc.Options.AuthConfig
	if bearer != "" {
		authCfg = &auth.AuthConfig{BearerToken: bearer}
	}
	useAuth := req.UseAuth || bearer != ""
	if useAuth && authCfg == nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("scan has no auth_config and no bearer_token was supplied"))
		return
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	blocked := map[string]bool{}
	for _, h := range sc.Excluded {
		blocked[strings.ToLower(strings.TrimSpace(h))] = true
	}
	for _, h := range sc.Hosts {
		if h.OutOfScope {
			blocked[strings.ToLower(h.Host)] = true
		}
	}
	known := map[string]bool{}
	for _, h := range sc.Hosts {
		name := strings.ToLower(h.Host)
		if blocked[name] {
			continue
		}
		if h.Status == "alive" || h.Status == "alive_restricted" {
			known[name] = true
		}
	}

	var rows []platform.EvidenceRow
	if len(req.IDs) > 0 {
		all, _, err := s.store.GetEvidence(id, platform.EvidenceFilter{Limit: 1000, IncludeDetail: true})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		want := map[int64]bool{}
		for _, rowID := range req.IDs {
			want[rowID] = true
		}
		for _, row := range all {
			if want[row.ID] {
				rows = append(rows, row)
			}
		}
	} else {
		rows, _, err = s.store.GetEvidence(id, platform.EvidenceFilter{OnlyUnverified: true, Limit: limit, IncludeDetail: true})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	if len(rows) > limit {
		rows = rows[:limit]
	}
	// An operation without its own security key inherits the document-level
	// requirement. Load the spec rows once so an absent key is classified
	// correctly instead of being treated as unknown.
	specs, _, _ := s.store.GetEvidence(id, platform.EvidenceFilter{Kind: "spec", Limit: 10, IncludeDetail: true})
	globalSecurity := map[string]string{}
	for _, spec := range specs {
		globalSecurity[strings.ToLower(strings.TrimSpace(spec.Host))] = evidenceGlobalSecurity(spec.Detail)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	limiter := ratelimit.NewLimiter(1, 1)
	defer limiter.Close()
	client := evidenceHTTPClient(20 * time.Second)
	if useAuth {
		if err := applyEvidenceAuth(ctx, client, authCfg); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
	}
	checked, verified, rejected, skipped := 0, 0, 0, 0
	for _, row := range rows {
		kind := strings.ToLower(strings.TrimSpace(row.Kind))
		if kind != "path" && kind != "url" && kind != "page" {
			skipped++
			continue
		}
		host := strings.ToLower(strings.TrimSpace(row.Host))
		if host == "" || !known[host] || blocked[host] {
			skipped++
			continue
		}
		if strings.Contains(row.Path, "{") || strings.Contains(row.URL, "{") {
			skipped++
			continue
		}
		raw := strings.TrimSpace(row.URL)
		if raw == "" && row.Path != "" {
			raw = "https://" + host + row.Path
		}
		if raw == "" {
			skipped++
			continue
		}
		probeMethod, methodNote := evidenceProbeMethod(row.Method)
		if err := limiter.Wait(ctx); err != nil {
			break
		}
		statusCode, note := verifyEvidenceURL(ctx, client, probeMethod, raw)
		ok := statusCode >= 200 && statusCode < 500 && statusCode != http.StatusNotFound && statusCode != http.StatusGone
		if statusCode == http.StatusTooManyRequests || statusCode >= 500 || statusCode == 0 {
			ok = false
		}
		parts := make([]string, 0, 4)
		if methodNote != "" {
			parts = append(parts, methodNote)
		}
		if note != "" {
			parts = append(parts, note)
		}
		if statusCode == http.StatusTooManyRequests {
			parts = append(parts, "rate limited; path may exist")
		}
		security := "unknown"
		if kind == "path" {
			security = effectiveEvidenceSecurity(row.Detail, globalSecurity[host])
		}
		if security == "public" && (statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden) {
			parts = append(parts, "spec marks operation public; probe returned auth-required")
		}
		if security == "auth" && !useAuth && statusCode >= 200 && statusCode < 300 {
			parts = append(parts, "spec requires auth but unauthenticated probe returned 2xx")
		}
		finalNote := strings.Join(parts, " — ")
		if err := s.store.MarkEvidenceVerified(id, row.ID, ok, statusCode, finalNote); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		checked++
		if ok {
			verified++
		} else {
			rejected++
		}
	}
	summary, _ := s.store.GetEvidenceSummary(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"scan_id":   id,
		"auth_used": useAuth,
		"checked":   checked,
		"verified":  verified,
		"rejected":  rejected,
		"skipped":   skipped,
		"summary":   summary,
	})
}

func verifyEvidenceURL(ctx context.Context, client *http.Client, method, raw string) (int, string) {
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, raw, nil)
	if err != nil {
		return 0, err.Error()
	}
	req.Header.Set("User-Agent", "jsscan-evidence/1.0 (authorized security assessment)")
	req.Header.Set("Accept", "application/json,text/html;q=0.9,*/*;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, fmt.Sprintf("HTTP %d", resp.StatusCode)
}

func applyEvidenceAuth(ctx context.Context, hc *http.Client, ac *auth.AuthConfig) error {
	if ac == nil {
		return fmt.Errorf("scan has no auth_config")
	}
	ac.ApplyToClient(hc)
	if ac.FormLogin != nil {
		if err := ac.Login(ctx, hc); err != nil {
			return fmt.Errorf("auth login failed: %w", err)
		}
	}
	ac.StartTokenRefresher(ctx, hc)
	return nil
}

// evidenceProbeMethod keeps the verifier non-mutating: a POST/PUT/PATCH/DELETE
// operation is probed with OPTIONS, never with the operation's own verb.
func evidenceProbeMethod(method string) (string, string) {
	upper := strings.ToUpper(strings.TrimSpace(method))
	switch upper {
	case "", "GET":
		return http.MethodGet, ""
	case "HEAD":
		return http.MethodHead, ""
	case "OPTIONS":
		return http.MethodOptions, ""
	default:
		return http.MethodOptions, upper + " operation; OPTIONS probe"
	}
}

// evidenceSecurityState reads the operation's own security key. "unknown" means
// the key is absent (it may inherit a document-level requirement); only an
// explicit null/empty array is treated as public.
func evidenceSecurityState(detail string) string {
	if strings.TrimSpace(detail) == "" {
		return "unknown"
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(detail), &raw); err != nil {
		return "unknown"
	}
	sec, ok := raw["security"]
	if !ok {
		return "unknown"
	}
	return classifySecurity(sec)
}

func evidenceGlobalSecurity(detail string) string {
	if strings.TrimSpace(detail) == "" {
		return "unknown"
	}
	var doc struct {
		Security json.RawMessage `json:"security"`
	}
	if err := json.Unmarshal([]byte(detail), &doc); err != nil {
		return "unknown"
	}
	if len(doc.Security) == 0 {
		return "public"
	}
	return classifySecurity(doc.Security)
}

func effectiveEvidenceSecurity(detail, global string) string {
	state := evidenceSecurityState(detail)
	if state != "unknown" {
		return state
	}
	if global != "" {
		return global
	}
	return "unknown"
}

func classifySecurity(sec json.RawMessage) string {
	trimmed := strings.TrimSpace(string(sec))
	if trimmed == "null" || trimmed == "[]" {
		return "public"
	}
	var arr []map[string][]string
	if err := json.Unmarshal(sec, &arr); err == nil && len(arr) == 0 {
		return "public"
	}
	return "auth"
}

func normalizeEvidenceSources(raw []string) ([]string, error) {
	allowed := map[string]bool{
		evidence.SourceOpenAPI:     true,
		evidence.SourceWayback:     true,
		evidence.SourceCertSpotter: true,
		evidence.SourceRapidDNS:    true,
		evidence.SourceURLScan:     true,
		"commoncrawl":              true,
		"archived-bundles":         true,
	}
	if len(raw) == 0 {
		return []string{evidence.SourceOpenAPI, evidence.SourceWayback}, nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		source := strings.ToLower(strings.TrimSpace(item))
		if source == "" || seen[source] {
			continue
		}
		if !allowed[source] {
			return nil, fmt.Errorf("unknown evidence source %q (allowed: openapi, wayback, certspotter, rapiddns, urlscan, commoncrawl, archived-bundles)", source)
		}
		seen[source] = true
		out = append(out, source)
	}
	if len(out) == 0 {
		return []string{evidence.SourceOpenAPI, evidence.SourceWayback}, nil
	}
	return out, nil
}

func splitEvidenceSources(sources []string) (target, public []string) {
	for _, source := range sources {
		if source == evidence.SourceOpenAPI {
			target = append(target, source)
		} else {
			public = append(public, source)
		}
	}
	return target, public
}

func hasDomainEvidenceSource(sources []string) bool {
	for _, source := range sources {
		switch source {
		case evidence.SourceCertSpotter, evidence.SourceRapidDNS, evidence.SourceURLScan, "commoncrawl", "archived-bundles":
			return true
		}
	}
	return false
}

func unionHosts(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range lists {
		for _, host := range list {
			if host == "" || seen[host] {
				continue
			}
			seen[host] = true
			out = append(out, host)
		}
	}
	sort.Strings(out)
	return out
}

func selectEvidenceHosts(sc *platform.Scan, requested []string, max int) []string {
	if max <= 0 {
		max = 25
	}
	if max > 50 {
		max = 50
	}
	excluded := map[string]bool{}
	for _, h := range sc.Excluded {
		excluded[strings.ToLower(strings.TrimSpace(h))] = true
	}
	available := map[string]platform.HostRow{}
	for _, h := range sc.Hosts {
		name := strings.ToLower(strings.TrimSpace(h.Host))
		if name == "" || h.OutOfScope || excluded[name] {
			continue
		}
		if h.Status != "alive" && h.Status != "alive_restricted" {
			continue
		}
		if h.Code == 0 {
			continue
		}
		available[name] = h
	}
	capList := func(list []string) []string {
		if len(list) > max {
			list = list[:max]
		}
		return list
	}
	if len(requested) > 0 {
		seen := map[string]bool{}
		out := make([]string, 0, len(requested))
		for _, raw := range requested {
			name := strings.ToLower(strings.TrimSpace(raw))
			if name == "" || seen[name] {
				continue
			}
			if _, ok := available[name]; !ok {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
		return capList(out)
	}
	preferred := make([]string, 0, len(available))
	rest := make([]string, 0, len(available))
	for name, row := range available {
		if isEvidenceAPIHost(row) {
			preferred = append(preferred, name)
		} else {
			rest = append(rest, name)
		}
	}
	sort.Strings(preferred)
	sort.Strings(rest)
	if len(preferred) == 0 {
		return capList(rest)
	}
	return capList(preferred)
}

func isEvidenceAPIHost(h platform.HostRow) bool {
	name := strings.ToLower(h.Host)
	for _, needle := range []string{
		"api", "swagger", "openapi", "graphql", "gateway", "docs", "developer",
		"portal", "mcp", "market-data", "orders", "callback", "service", "prices",
	} {
		if strings.Contains(name, needle) {
			return true
		}
	}
	loc := strings.ToLower(h.Location)
	return strings.Contains(loc, "swagger") || strings.Contains(loc, "api-docs") || strings.Contains(loc, "openapi")
}

func evidenceHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           netguard.DialContext,
			TLSClientConfig:       &cryptotls.Config{InsecureSkipVerify: true, MinVersion: cryptotls.VersionTLS12}, //nolint:gosec
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     false,
		},
	}
}

func atoiDefault(raw string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fallback
	}
	return n
}

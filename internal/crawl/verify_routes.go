package crawl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"jsscan/internal/signals"
)

// Soft404Baseline describes a known "not found" response so soft-404s are not
// counted as live endpoints during route verification.
type Soft404Baseline struct {
	StatusCode    int
	BodyHash      string
	ContentLength int64
}

// matchSoft404 reports whether a response matches a soft-404 baseline. Matching
// is conservative: an exact body-hash match, or (when no hash is available) the
// same status with a body length within 2% of the baseline.
func matchSoft404(status int, bodyHash string, length int64, base *Soft404Baseline) bool {
	if base == nil || base.StatusCode == 0 || status != base.StatusCode {
		return false
	}
	if base.BodyHash != "" {
		return bodyHash == base.BodyHash
	}
	if base.ContentLength > 0 {
		diff := length - base.ContentLength
		if diff < 0 {
			diff = -diff
		}
		return float64(diff) <= float64(base.ContentLength)*0.02
	}
	return false
}

// RouteVerifier handles active verification of unverified JS route candidates.
type RouteVerifier struct {
	client           *http.Client
	allowedHosts     map[string]bool
	excludedPatterns []*regexp.Regexp
	perHostDelay     time.Duration
	hostMu           sync.Map // host -> *hostVerifierState
	maxPerHost       int
	verifiedCount    int
	maxTotal         int
	soft404          *Soft404Baseline
	baselines        sync.Map // host -> *Soft404Baseline (probed per host)
	// Observed supplies test values the crawl itself saw (IDs, UUIDs, slugs),
	// used to hydrate route-template placeholders instead of probing literals
	// like ":id". Nil is allowed: static defaults take over.
	Observed *ObservedValues
}

type hostVerifierState struct {
	lastAt   time.Time
	verified int
	mu       sync.Mutex
}

// VerifyResult holds the result of a route verification.
type VerifyResult struct {
	Route    URLRecord
	Verified bool
	Error    error
}

// NewRouteVerifier creates a new RouteVerifier for the given crawl options.
func NewRouteVerifier(opts Options, client *http.Client) *RouteVerifier {
	// Build allowed hosts from seeds and options
	allowedHosts := make(map[string]bool)
	for _, h := range opts.AllowedHosts {
		host := strings.ToLower(strings.TrimSpace(h))
		if host != "" {
			if u, err := url.Parse("http://" + host); err == nil {
				host = u.Hostname()
			}
			allowedHosts[host] = true
		}
	}

	// Compile excluded patterns
	var excludedPatterns []*regexp.Regexp
	for _, pattern := range opts.ExcludedPatterns {
		if re, err := regexp.Compile(pattern); err == nil {
			excludedPatterns = append(excludedPatterns, re)
		}
	}

	maxPerHost := 200 // cap per host
	maxTotal := 2000  // cap total

	if opts.Mode == ModeMax {
		maxPerHost = 500
		maxTotal = 5000
	}
	if opts.Unlimited {
		// 0 means no cap here; the enforcement below skips when the cap is not positive.
		maxPerHost = 0
		maxTotal = 0
	}

	return &RouteVerifier{
		client:           client,
		allowedHosts:     allowedHosts,
		excludedPatterns: excludedPatterns,
		perHostDelay:     opts.PerHostDelay,
		maxPerHost:       maxPerHost,
		maxTotal:         maxTotal,
		soft404:          opts.Soft404,
	}
}

// VerifyRoutes verifies a list of unverified route candidates.
// It returns the verified routes and updates the original slice in-place.
func (rv *RouteVerifier) VerifyRoutes(ctx context.Context, routes []URLRecord) ([]URLRecord, []VerifyResult) {
	if len(routes) == 0 {
		return nil, nil
	}

	var results []VerifyResult
	var verified []URLRecord

	// Group routes by host for per-host limiting
	byHost := make(map[string][]URLRecord)
	for _, r := range routes {
		byHost[r.Host] = append(byHost[r.Host], r)
	}

	// Process each host
	for host, hostRoutes := range byHost {
		if rv.maxTotal > 0 && rv.verifiedCount >= rv.maxTotal {
			break
		}

		// Cap per host
		if rv.maxPerHost > 0 && len(hostRoutes) > rv.maxPerHost {
			hostRoutes = hostRoutes[:rv.maxPerHost]
		}

		// Probe an unlikely path once per host to learn its soft-404 response,
		// so "not found" shells are not mistaken for live endpoints.
		if _, ok := rv.baselines.Load(host); !ok {
			rv.waitHost(ctx, host)
			rv.probeBaseline(ctx, host, hostRoutes[0])
		}

		for _, route := range hostRoutes {
			if rv.maxTotal > 0 && rv.verifiedCount >= rv.maxTotal {
				break
			}

			// Skip if already verified (shouldn't happen, but safety check)
			if !route.Unverified {
				continue
			}

			// Check scope
			if !InScope(route.URL, rv.allowedHosts, rv.excludedPatterns) {
				continue
			}

			// Resolve the route URL
			resolvedURL := rv.resolveRouteURL(route)
			if resolvedURL == "" {
				continue
			}
			// HTTP GET cannot confirm a websocket channel; realtime rows belong to the
			// opt-in WS probe, not to this verifier.
			lowerResolved := strings.ToLower(resolvedURL)
			if strings.HasPrefix(lowerResolved, "ws://") || strings.HasPrefix(lowerResolved, "wss://") {
				continue
			}

			// Wait for per-host delay
			rv.waitHost(ctx, host)

			// Send probe
			verifiedRoute, err := rv.probeRoute(ctx, resolvedURL, route)
			if err != nil {
				results = append(results, VerifyResult{Route: route, Verified: false, Error: err})
				continue
			}

			if verifiedRoute != nil {
				verified = append(verified, *verifiedRoute)
				results = append(results, VerifyResult{Route: route, Verified: true})
				rv.verifiedCount++
			} else {
				results = append(results, VerifyResult{Route: route, Verified: false})
			}
		}
	}

	return verified, results
}

// tmplPlaceholderRe matches the placeholder forms the route pipeline emits or
// collects: the empty `{}` from template literals, jsluice's `EXPR`, a named
// `:id` segment, and a named `{oid}` segment. A scheme separator (`://`) never
// matches, because the name part requires a leading letter.
var tmplPlaceholderRe = regexp.MustCompile(`\{\}|EXPR|:[a-zA-Z_][a-zA-Z0-9_]{0,30}|\{[a-zA-Z_][a-zA-Z0-9_]{0,30}\}`)

// hydrate replaces every route-template placeholder with a value of the kind
// its position or name implies: an observed exemplar when the crawl has seen
// one, otherwise the safe static default. Seeing `"1"` rather than `:id` in
// the probe means servers route-recognise the request instead of handing it to
// their 404 page or an auth redirect with a junk segment.
func hydrateTemplateTokens(raw string, observed *ObservedValues) string {
	return tmplPlaceholderRe.ReplaceAllStringFunc(raw, func(tok string) string {
		kind := KindInt
		switch tok {
		case "{}", "EXPR":
			kind = KindInt
		default:
			kind = KindFromPlaceholderName(strings.Trim(tok, ":{}"))
		}
		if v := observed.get(kind); v != "" {
			return v
		}
		return defaultValues[kind]
	})
}

// resolveRouteURL resolves a relative route URL to an absolute URL, hydrating
// route-template placeholders en route.
func (rv *RouteVerifier) resolveRouteURL(route URLRecord) string {
	raw := strings.TrimSpace(route.URL)
	if raw == "" {
		return ""
	}
	if containsTmplToken(raw) {
		raw = hydrateTemplateTokens(raw, rv.Observed)
	}

	// If already absolute, use as-is
	if u, err := url.Parse(raw); err == nil && u.IsAbs() {
		return raw
	}

	// Resolve relative to the source URL
	source, err := url.Parse(route.Source)
	if err != nil {
		return ""
	}
	resolved := source.ResolveReference(&url.URL{Path: raw})
	return resolved.String()
}

func containsTmplToken(s string) bool {
	return strings.ContainsAny(s, ":{}E") && tmplPlaceholderRe.MatchString(s)
}

// probeBaseline requests an unlikely path to learn a host's soft-404
// fingerprint. Failures store an empty baseline so verification still proceeds.
func (rv *RouteVerifier) probeBaseline(ctx context.Context, host string, sample URLRecord) {
	rv.baselines.Store(host, &Soft404Baseline{})
	u, err := url.Parse(rv.resolveRouteURL(sample))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return
	}
	probe := u.Scheme + "://" + u.Host + "/jsscan-soft404-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probe, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", signals.UserAgentForHost(host))
	req.Header.Set("Accept", "application/json, */*;q=0.8")
	req.Close = true

	resp, err := rv.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	hash := sha256.Sum256(bodyBytes)
	rv.baselines.Store(host, &Soft404Baseline{
		StatusCode:    resp.StatusCode,
		BodyHash:      hex.EncodeToString(hash[:]),
		ContentLength: int64(len(bodyBytes)),
	})
}

// waitHost enforces per-host delay between requests.
func (rv *RouteVerifier) waitHost(ctx context.Context, host string) {
	val, _ := rv.hostMu.LoadOrStore(host, &hostVerifierState{})
	st := val.(*hostVerifierState)

	st.mu.Lock()
	defer st.mu.Unlock()

	if d := rv.perHostDelay - time.Since(st.lastAt); d > 0 {
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
	}
	st.lastAt = time.Now()
}

// probeRoute verifies one route without ever sending a write verb. A route
// whose method is GET/HEAD/OPTIONS is probed once with it. A route the source
// typed as POST/PUT/PATCH/DELETE is fingerprinted with OPTIONS — the write verb
// is never sent at an endpoint the crawl has not already seen answered — and
// the source's verb stays on the record. A route with no method is OPTIONS-probed
// and records the verb the server advertises in Allow/Access-Control-Allow-Methods;
// if OPTIONS is refused, GET is the one safe fallback.
func (rv *RouteVerifier) probeRoute(ctx context.Context, rawURL string, originalRoute URLRecord) (*URLRecord, error) {
	method := strings.ToUpper(strings.TrimSpace(originalRoute.Method))
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		rec, _, err := rv.probeOnce(ctx, method, rawURL, originalRoute)
		return rec, err
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		rec, _, err := rv.probeOnce(ctx, http.MethodOptions, rawURL, originalRoute)
		if err != nil || rec == nil {
			return nil, err
		}
		// OPTIONS proved presence; the source names the verb.
		rec.Method = method
		return rec, nil
	default:
		rec, allow, err := rv.probeOnce(ctx, http.MethodOptions, rawURL, originalRoute)
		if err != nil {
			return nil, err
		}
		if rec != nil {
			if allow != "" {
				rec.Method = allow
			}
			return rec, nil
		}
		// OPTIONS answered 404/405: GET is the one safe fallback.
		rec, _, err = rv.probeOnce(ctx, http.MethodGet, rawURL, originalRoute)
		return rec, err
	}
}

// probeOnce sends one request and reports its verified record when the response
// is distinct from a "not here" answer. Statuses 404 and 405 read as "wrong
// method, no endpoint evidence" and returns nil so the next attempt runs.
func (rv *RouteVerifier) probeOnce(ctx context.Context, method, rawURL string, originalRoute URLRecord) (*URLRecord, string, error) {
	// Route verification never sends a write verb. This guard is structural:
	// the rule is about the request, not about which caller remembered it.
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		return nil, "", fmt.Errorf("route verification refuses %s", method)
	}

	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", signals.UserAgentForHost(hostOf(rawURL)))
	req.Header.Set("Accept", "application/json, */*;q=0.8")
	req.Close = true

	// Use the verifier's client
	resp, err := rv.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	// Read limited body for hash
	bodyBytes := make([]byte, 0, 8192)
	buf := make([]byte, 1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			bodyBytes = append(bodyBytes, buf[:n]...)
			if len(bodyBytes) >= 8192 {
				break
			}
		}
		if rerr != nil {
			break
		}
	}

	// Compute body hash
	hash := sha256.Sum256(bodyBytes)
	bodyHash := hex.EncodeToString(hash[:])

	ct := resp.Header.Get("Content-Type")
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}

	// Reject soft-404 shell responses so they are not reported as live.
	length := int64(len(bodyBytes))
	if b, ok := rv.baselines.Load(originalRoute.Host); ok {
		if base, _ := b.(*Soft404Baseline); matchSoft404(resp.StatusCode, bodyHash, length, base) {
			return nil, "", nil
		}
	}
	if matchSoft404(resp.StatusCode, bodyHash, length, rv.soft404) {
		return nil, "", nil
	}

	// 404 and 405 mean the endpoint did not answer under this method; either the
	// route does not exist or the method is refused — neither proves presence.
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return nil, "", nil
	}

	// An OPTIONS probe names the verbs the server advertises. This is the only
	// way the crawl learns a route's method when the source never stated it,
	// without sending a write request at an unfingerprinted endpoint.
	allow := chooseAllowedMethod(resp.Header.Get("Allow"))
	if allow == "" {
		allow = chooseAllowedMethod(resp.Header.Get("Access-Control-Allow-Methods"))
	}

	// Create verified route record
	verified := &URLRecord{
		Host:          originalRoute.Host,
		URL:           rawURL,
		StatusCode:    resp.StatusCode,
		ContentType:   ct,
		Kind:          "route",
		Source:        originalRoute.Source,
		Method:        method,
		CandidateType: originalRoute.CandidateType,
		Unverified:    false,
		BodyHash:      bodyHash,
	}

	return verified, allow, nil
}

// allowedMethodRe finds the verbs in an Allow header.
var allowedMethodRe = regexp.MustCompile(`(?i)\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\b`)

// chooseAllowedMethod names the verb a route records from an Allow list. A write
// verb is preferred because it is the fact the source could not state; GET/HEAD
// are the fallback. OPTIONS is not a business verb and is never chosen.
func chooseAllowedMethod(header string) string {
	seen := make(map[string]bool, 7)
	for _, m := range allowedMethodRe.FindAllString(header, -1) {
		seen[strings.ToUpper(m)] = true
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodGet, http.MethodHead} {
		if seen[m] {
			return m
		}
	}
	return ""
}

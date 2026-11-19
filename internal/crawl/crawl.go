package crawl

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"jsscan/internal/auth"
	"jsscan/internal/netguard"
	"jsscan/internal/ratelimit"
	"jsscan/internal/secrets"
	"jsscan/internal/signals"
)

const (
	defaultConcurrency     = 20
	defaultReqTimeout      = 8 * time.Second
	defaultPerHostDelay    = 100 * time.Millisecond
	maxBodyBytes           = 1 << 20 // 1 MiB per response
	maxBodyBytesJS         = 8 << 20 // JS/HTML window: constants sit deep inside a bundle
	maxTotalBodyBytes      = 256 << 20
	maxScanRequests        = 5000
	maxScanRouteCandidates = 20000
	maxDataFileFetches     = 300
	// maxExternalScripts bounds the third-party pass: cross-host scripts are analysed only
	// when explicitly enabled, and only this many per crawl.
	maxExternalScripts = 200
	maxScanDuration    = 10 * time.Minute
	userAgent          = "jsscan/1.0 (authorized security assessment)"
)

// InScope checks if a URL's host is within the allowed scope (seeds + allowed hosts).
// It also validates against excluded patterns and static asset extensions.
func InScope(raw string, allowedHosts map[string]bool, excludedPatterns []*regexp.Regexp) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}

	// Check if host is in allowed scope
	if !allowedHosts[host] {
		return false
	}

	// Check excluded patterns (applied to full URL)
	path := u.EscapedPath()
	fullURL := strings.ToLower(u.String())
	for _, pattern := range excludedPatterns {
		if pattern.MatchString(path) || pattern.MatchString(fullURL) {
			return false
		}
	}

	// Filter out static asset extensions
	if isStaticAsset(path) {
		return false
	}

	return true
}

// isStaticAsset checks if the URL path ends with a common static asset extension.
// Data/config file types (JSON, XML, YAML, logs, env, etc.) are deliberately NOT
// listed here: they are fetched so they can be scanned for exposed secrets.
func isStaticAsset(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	staticExts := map[string]bool{
		".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
		".svg": true, ".webp": true, ".ico": true, ".woff": true, ".woff2": true,
		".ttf": true, ".eot": true, ".otf": true, ".mp4": true, ".webm": true,
		".mp3": true, ".wav": true, ".ogg": true, ".pdf": true, ".zip": true,
		".tar": true, ".gz": true, ".rar": true, ".7z": true, ".exe": true,
		".msi": true, ".dmg": true, ".pkg": true, ".apk": true, ".iso": true,
		".img": true, ".bin": true, ".dat": true, ".db": true, ".sqlite": true,
		".mdb": true, ".accdb": true, ".tmp": true, ".swp": true, ".swo": true,
		"~": true,
	}
	return staticExts[ext]
}

// headerBlock renders a response header set as text for the secret scan,
// leaving out the cookies: the session in a Set-Cookie is the operator's own
// when the crawl is authenticated, and the operator's credentials do not
// travel into the store.
func headerBlock(h http.Header) []byte {
	if len(h) == 0 {
		return nil
	}
	var b bytes.Buffer
	for name, values := range h {
		if strings.EqualFold(name, "cookie") || strings.EqualFold(name, "set-cookie") {
			continue
		}
		for _, v := range values {
			b.WriteString(name)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// isDataAsset reports whether a path is a text data/config file that should be
// fetched and scanned even though it is neither a page nor a script.
func isDataAsset(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".xml", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf",
		".log", ".bak", ".csv", ".tsv":
		return true
	}
	return false
}

// seedKey generates a normalized key for seed deduplication.
func seedKey(host, scheme string) string {
	return strings.ToLower(host) + "|" + strings.ToLower(scheme)
}

// SeedHost is one in-scope alive target.
type SeedHost struct {
	Host   string `json:"host"`
	Scheme string `json:"scheme,omitempty"` // "https" or "http"; empty => prefer https
	// Boost adjusts every URL this host contributes in the priority queue:
	// negative crawls it ahead of equal-URL-type peers (a host that fingerprinted
	// as a JS app), positive pushes it back (a 401/403 host whose every fetch
	// answers a login page). 0 is neutral.
	Boost int `json:"boost,omitempty"`
}

// URLRecord is one discovered responding URL.
type URLRecord struct {
	Host          string `json:"host"`
	URL           string `json:"url"`
	StatusCode    int    `json:"status_code"`
	ContentType   string `json:"content_type,omitempty"`
	Title         string `json:"title,omitempty"`
	Kind          string `json:"kind"`   // page|js|other
	Source        string `json:"source"` // seed|link|script|robots|sitemap
	Method        string `json:"method,omitempty"`
	CandidateType string `json:"candidate_type,omitempty"`
	Unverified    bool   `json:"unverified,omitempty"`
	BodyHash      string `json:"body_hash,omitempty"`
}

// Options controls a Crawl run.
type Options struct {
	Mode           Mode
	Concurrency    int
	RequestTimeout time.Duration
	PerHostDelay   time.Duration
	Transport      http.RoundTripper
	// SkipURLs are already-seen URLs (normalized or raw) to skip on resume. The crawl refuses
	// them outright: on a resume they were fetched moments ago in the same run, so re-fetching
	// them is pure waste.
	SkipURLs []string
	// Frontier is the pending queue a stopped run captured (Result.Frontier). A
	// resume passes it back so the crawl continues with the URLs that run had
	// already discovered but not fetched. Without it a resume starts from the
	// host seeds — whose pages are now in the skip list — so the links only
	// those pages carry could never be rediscovered and the pending work is
	// silently lost.
	Frontier []FrontierItem
	// SeenHashes maps a normalized URL to the body hash recorded for it by an earlier run. A
	// re-crawl passes its history this way instead of as a skip list, because a body can change
	// behind a URL that does not, and only fetching it can say which happened. Known URLs are
	// therefore re-fetched; if the hash still matches, the body is traversed — links and scripts
	// followed, row refreshed — but not analysed again. A URL whose hash differs, or which is
	// absent here, is analysed in full.
	SeenHashes map[string]string
	// Progress reports completed fetch work; total is unknown because crawling discovers more work.
	Progress func(completed int)
	// OnRoutes receives newly extracted, in-scope JS route candidates as each script is fetched.
	OnRoutes func(sourceURL string, routes []URLRecord)
	// OnSecrets receives secrets extracted from JS files.
	OnSecrets func(sourceURL string, secrets []secrets.Secret)
	// OnParams receives extracted parameters (query, body, GraphQL, path) from JS files.
	OnParams func(sourceURL string, params []ParamRecord)
	// OnSourceNames receives the original identifiers a source map names (its
	// `names[]` array), so a minified bundle's symbols can be persisted.
	OnSourceNames func(sourceURL string, names []string)
	// OnFindings receives passive observations about a response the crawl has already
	// fetched — missing security headers, weak cookies, DOM sinks, exposed leak files,
	// an API specification, the WAF in front of the host. It is called with bytes in
	// hand and issues no request of its own.
	OnFindings func(sourceURL string, findings []signals.Finding)
	// MaxRequests and MaxDuration bound what this run does. Already-crawled URLs carried in
	// the resume skip list are not charged against them.
	MaxRequests int
	MaxDuration time.Duration
	// Unlimited removes the request, duration, depth, per-host, data-file and
	// external-script ceilings, the aggregate body budget, and the route-candidate
	// guards (per-file and run-level), because the user has chosen coverage over memory.
	Unlimited bool
	// AllowedExternalHosts narrows the third-party pass when it is non-empty: only
	// cross-host scripts served from these hosts (shown as hostnames, bare or with
	// a scheme) are fetched. Empty keeps the flag's original behaviour — everything
	// recorded, up to the pass cap.
	AllowedExternalHosts []string
	// IgnoreRobots ignores robots.txt Disallow rules while fetching. It changes nothing
	// else: sitemap locations listed in robots.txt are still read, because those are
	// discovery rather than restriction. Off by default — honouring a target's crawl
	// directives is the polite default, and turning this on is an explicit choice.
	IgnoreRobots bool
	// FetchExternalScripts runs a bounded second pass over cross-host <script src> URLs, which
	// discovery records as candidates but never fetches: a page-controlled URL must not be able
	// to send the crawler to a host of the page's choosing. Bounded by maxExternalScripts. Off
	// by default, because fetching another origin's assets is a wider blast radius than
	// crawling the target, and the results land out of scope in the URL listing.
	FetchExternalScripts bool
	// AuthConfig holds authentication configuration for the crawl.
	AuthConfig *auth.AuthConfig
	// SecondaryAuth is the second identity for the auth-diff pass: replayed alongside
	// AuthConfig instead of an anonymous client, so two real roles (admin vs. low-priv)
	// can be compared. Nil keeps the authenticated-versus-anonymous default.
	SecondaryAuth *auth.AuthConfig
	// AllowedHosts restricts crawling to specific hosts (derived from seeds if empty).
	AllowedHosts []string
	// ExcludedPatterns are regex patterns for URLs to exclude from crawling.
	ExcludedPatterns []string
	// Soft404 is a known "not found" response used to reject soft-404 routes
	// during verification. Optional; a per-host baseline is also probed.
	Soft404 *Soft404Baseline
	// AuthDiff turns on the opt-in differential replay: after route verification,
	// each verified route is requested once through the crawl's authenticated
	// client and once unauthenticated, and endpoints where both contexts answer
	// the same 2xx with structurally equal bodies are flagged potential_bac.
	// Off by default — replaying requests at a target under two identities is a
	// decision, never a default.
	AuthDiff bool
	// StallPages stops the crawl after this many consecutive fetched pages that
	// produced no new secrets, routes or parameters. A site with an unbounded
	// URL space (pagination, session tokens in URLs) never empties its frontier;
	// this is the automatic stop for a run that has stopped finding anything.
	// 0 disables the gate.
	StallPages int
}

// FrontierItem is one discovered-but-not-yet-fetched URL. A stopped run
// captures its pending queue into Result.Frontier; a resume passes it back in
// Options.Frontier so the work continues instead of restarting from the seeds.
type FrontierItem struct {
	URL      string `json:"url"`
	Host     string `json:"host"`
	Scheme   string `json:"scheme"`
	Source   string `json:"source"`
	Depth    int    `json:"depth"`
	Priority int    `json:"priority"`
}

// Result is the crawl output.
type Result struct {
	Mode Mode        `json:"mode"`
	URLs []URLRecord `json:"urls"`
	// Frontier is the pending queue when the run stopped; nil for a run that
	// finished. Persist it and pass it back in Options.Frontier to resume.
	Frontier []FrontierItem   `json:"frontier,omitempty"`
	Secrets  []secrets.Secret `json:"secrets,omitempty"`
	Counts   map[string]int   `json:"counts"`
	Warnings []string         `json:"warnings,omitempty"`
	// AuthDiff carries the differential replay findings, populated only when
	// Options.AuthDiff was set.
	AuthDiff []AuthDiffResult `json:"auth_diff,omitempty"`
	// AuthDiffCoverage says what the replay did, so a run with no findings can
	// still say what it covered.
	AuthDiffCoverage AuthDiffCoverage `json:"auth_diff_coverage,omitempty"`
	// ModuleBindings are the one-hop export→import facts resolved over the
	// modules this run analysed; the runner persists them.
	ModuleBindings []ModuleBinding `json:"module_bindings,omitempty"`
}

// transportWithFallback returns the given transport, or a netguard-pinned
// default built from the crawl options when none was supplied. Every active
// stage (route verification, the differential replay) rides the same dialer so
// scope pinning cannot silently lapse.
func transportWithFallback(rt http.RoundTripper, opts Options) http.RoundTripper {
	if rt == nil {
		rt = &http.Transport{
			Proxy:               nil,
			DialContext:         netguard.DialContext,
			MaxIdleConns:        opts.Concurrency,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 5 * time.Second,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
			ForceAttemptHTTP2:   true,
			DisableKeepAlives:   true,
			DisableCompression:  true,
		}
	}
	// Every target-facing client (crawl, route verification, the differential
	// replay) rides the same browser-shaped header profile. Wrapping a transport
	// that is already wrapped is harmless: the profile only fills headers that
	// are absent.
	return signals.BrowserTransport(rt)
}

type queueItem struct {
	url      string
	host     string
	scheme   string
	depth    int
	priority int
	source   string
	index    int
}

type pqueue []*queueItem

func (pq pqueue) Len() int { return len(pq) }
func (pq pqueue) Less(i, j int) bool {
	if pq[i].priority != pq[j].priority {
		return pq[i].priority < pq[j].priority
	}
	return pq[i].depth < pq[j].depth
}
func (pq pqueue) Swap(i, j int) {
	pq[i], pq[j] = pq[j], pq[i]
	pq[i].index = i
	pq[j].index = j
}
func (pq *pqueue) Push(x any) {
	it := x.(*queueItem)
	it.index = len(*pq)
	*pq = append(*pq, it)
}
func (pq *pqueue) Pop() any {
	old := *pq
	n := len(old)
	it := old[n-1]
	old[n-1] = nil
	it.index = -1
	*pq = old[:n-1]
	return it
}

type hostState struct {
	scheme    string
	fetched   int
	scheduled int
	lastAt    time.Time
	mu        sync.Mutex
	robots    []robotsRule
	seeded    bool
	fallback  bool
	// probes counts config-path probes scheduled for this host, against
	// maxConfigProbesPerHost. Guarded by the crawl's mu, like scheduled.
	probes int
}

type byteBudget struct {
	used  atomic.Int64
	limit int64
}

func (b *byteBudget) reserve(want int64) int64 {
	for {
		used := b.used.Load()
		if used >= b.limit {
			return 0
		}
		claim := min(want, b.limit-used)
		if b.used.CompareAndSwap(used, used+claim) {
			return claim
		}
	}
}

// Crawl spiders same-host pages from seeds using the selected mode.
func Crawl(ctx context.Context, seeds []SeedHost, opts Options) (*Result, error) {
	if opts.Mode == "" {
		opts.Mode = ModeMild
	}
	if _, err := ParseMode(string(opts.Mode)); err != nil {
		return nil, err
	}
	limits := opts.Mode.Limits()
	if opts.Unlimited {
		// No depth or per-host ceiling, so an unlimited scan crawls like Max mode.
		limits.MaxDepth = 0
		limits.MaxURLsPerHost = 0
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = defaultConcurrency
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = defaultReqTimeout
	}
	if opts.PerHostDelay <= 0 {
		opts.PerHostDelay = defaultPerHostDelay
	}
	// Unlimited is authoritative: it wins over any cap that was passed in, so "no limits"
	// cannot be silently downgraded to a 5,000-request crawl.
	if opts.Unlimited {
		opts.MaxRequests = 1 << 62
		opts.MaxDuration = 0
	} else {
		if opts.MaxRequests <= 0 {
			opts.MaxRequests = maxScanRequests
		}
		if opts.MaxDuration <= 0 {
			opts.MaxDuration = maxScanDuration
		}
	}
	parentCtx := ctx
	if opts.MaxDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.MaxDuration)
		defer cancel()
	}

	// The stall gate cancels through its own func so a max-duration timeout and
	// a stall stop are independent ways to end the same context.
	ctx, stallCancel := context.WithCancel(ctx)
	defer stallCancel()

	// bodyShapes remembers the body extraction recorded for an endpoint, keyed by
	// METHOD + path. The auth-diff replay reads it after the crawl loop, so a replay
	// sends a body the server will accept instead of "{}" — an empty object gets a 400
	// from any validating endpoint, which makes the comparison say nothing. Written
	// from the concurrent analysis workers, hence the mutex.
	bodyShapes := make(map[string]string)
	bodyTypes := make(map[string]string)
	var bodyShapesMu sync.Mutex
	// The one-hop binding registry: each analysed module's exports and imports,
	// resolved once the queue has drained.
	var moduleMu sync.Mutex
	moduleExports := make(map[string][]ModuleExport)
	moduleImports := make(map[string][]ModuleImport)

	// Build allowedHosts map from seeds and opts.AllowedHosts
	allowedHosts := make(map[string]bool)
	for _, s := range seeds {
		host := strings.ToLower(strings.TrimSpace(s.Host))
		if host != "" {
			// Normalize to hostname only (strip port) for consistent matching
			if u, err := url.Parse("http://" + host); err == nil {
				host = u.Hostname()
			}
			allowedHosts[host] = true
		}
	}
	for _, h := range opts.AllowedHosts {
		host := strings.ToLower(strings.TrimSpace(h))
		if host != "" {
			if u, err := url.Parse("http://" + host); err == nil {
				host = u.Hostname()
			}
			allowedHosts[host] = true
		}
	}

	// Per-host queue bias from the live stage's verdicts: JS-app hosts crawl
	// ahead, restricted hosts crawl last. The boost rides every URL the host
	// contributes — its robots, pages and scripts alike.
	hostBoost := make(map[string]int, len(seeds))
	for _, seed := range seeds {
		host := strings.ToLower(strings.TrimSpace(seed.Host))
		if host == "" {
			continue
		}
		if u, err := url.Parse("http://" + host); err == nil {
			host = u.Hostname()
		}
		if seed.Boost != 0 {
			hostBoost[host] = seed.Boost
		}
	}

	// Compile excluded patterns
	var excludedPatterns []*regexp.Regexp
	for _, pattern := range opts.ExcludedPatterns {
		if re, err := regexp.Compile(pattern); err == nil {
			excludedPatterns = append(excludedPatterns, re)
		}
	}

	client := &http.Client{
		// One browser-shaped header profile for every target-facing request. The
		// per-host User-Agent was already realistic; this adds the rest of the
		// headers a browser sends so a crawl request does not look like a bare Go
		// client. Static and consistent — no rotation or WAF-specific behaviour.
		Transport: transportWithFallback(opts.Transport, opts),
		Timeout:   opts.RequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if via[0].URL.Hostname() != "" && !strings.EqualFold(via[0].URL.Hostname(), req.URL.Hostname()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	if opts.AuthConfig != nil {
		opts.AuthConfig.ApplyToClient(client)
		if opts.AuthConfig.FormLogin != nil {
			if err := opts.AuthConfig.Login(ctx, client); err != nil {
				return nil, fmt.Errorf("auth login failed: %w", err)
			}
		}
		opts.AuthConfig.StartTokenRefresher(ctx, client)
	}

	res := &Result{
		Mode:   opts.Mode,
		URLs:   make([]URLRecord, 0, 128),
		Counts: map[string]int{},
	}

	var (
		mu        sync.Mutex
		pq        pqueue
		seen      = map[string]struct{}{}
		recorded  = map[string]struct{}{}
		hosts     = map[string]*hostState{}
		queued    atomic.Int64
		completed atomic.Int64
		scheduled atomic.Int64
		// frontier is the pending queue captured when the run is cancelled. It
		// is written by the dispatcher under mu and read after it joins.
		frontier       []FrontierItem
		limitHit       atomic.Bool
		hostLimitHit   atomic.Bool
		routeLimitHit  atomic.Bool
		dataScheduled  atomic.Int64
		probeScheduled atomic.Int64
		configProbes   atomic.Int64
		configHits     atomic.Int64
		reTraversed    atomic.Int64
		rescanned      atomic.Int64
		// Stall gate state: pages completed since the last page that produced a
		// new secret, route or parameter. stallSeen dedupes findings crawl-wide
		// (the same bundle re-analysed is not a new finding); stallCounts tallies
		// the new items each page URL emitted, keyed by the sourceURL the
		// callbacks carry, which is the job's own URL.
		emptyPages  atomic.Int64
		stallSeen   sync.Map
		stallCounts sync.Map
		stallOnce   sync.Once
		// rootBodyHashes tracks the body hash of each host's root page (/) so that
		// config-probe hits that return the same body (catch-all SPA / soft-404) are
		// suppressed rather than recorded as real findings.
		rootBodyHashesMu sync.Mutex
		rootBodyHashes   = map[string]string{}
	)
	// snapshotFrontier copies the pending queue the dispatcher captured on
	// cancellation. The lock keeps the read race-free even when the run finished
	// normally (the frontier is empty then).
	snapshotFrontier := func() []FrontierItem {
		mu.Lock()
		defer mu.Unlock()
		if len(frontier) == 0 {
			return nil
		}
		return append([]FrontierItem(nil), frontier...)
	}
	budgetLimit := int64(maxTotalBodyBytes)
	if opts.Unlimited {
		budgetLimit = 1 << 62
	}
	budget := &byteBudget{limit: budgetLimit}
	// Already-crawled URLs are marked seen so a resume does not re-fetch them. They must NOT
	// be charged against this run's request or per-host budgets: history is not work this run
	// performs, and charging it made every re-crawl weaker until it fetched nothing at all
	// while still reporting success.
	for _, raw := range opts.SkipURLs {
		norm := NormalizeURL(raw)
		if norm == "" {
			norm = strings.TrimSpace(raw)
		}
		if norm == "" {
			continue
		}
		seen[norm] = struct{}{}
		recorded[norm] = struct{}{}
	}
	// A re-crawl passes its history as URL→hash instead of as a skip list: nothing is refused, so
	// the traversal front door stays open, and each known URL is judged after it is fetched.
	// Keys are normalized the same way the URLs looked up are, since a stored URL and a queued
	// URL can differ by case, port, fragment or trailing slash.
	seenHashes := make(map[string]string, len(opts.SeenHashes))
	for raw, hash := range opts.SeenHashes {
		if hash == "" {
			continue
		}
		key := NormalizeURL(raw)
		if key == "" {
			key = strings.TrimSpace(raw)
		}
		if key == "" {
			continue
		}
		seenHashes[key] = hash
	}
	heap.Init(&pq)
	// Resume: restore the pending frontier before anything else. These URLs were
	// discovered by the stopped run and never fetched — they are the work a
	// resume exists to continue. The scope check runs again (the target's
	// exclusions can change between runs), and each is marked seen so the seed
	// walk below cannot duplicate it.
	for _, f := range opts.Frontier {
		if f.URL == "" || f.Host == "" {
			continue
		}
		if !InScope(f.URL, allowedHosts, excludedPatterns) {
			continue
		}
		norm := NormalizeURL(f.URL)
		if norm == "" {
			norm = strings.TrimSpace(f.URL)
		}
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		heap.Push(&pq, &queueItem{
			url:      f.URL,
			host:     f.Host,
			scheme:   f.Scheme,
			depth:    f.Depth,
			priority: f.Priority,
			source:   f.Source,
		})
		queued.Add(1)
	}
	jobs := make(chan *queueItem, opts.Concurrency*2)

	enqueue := func(raw, source, host, scheme string, depth int) {
		if raw == "" || host == "" {
			return
		}
		// Pre-enqueue scope/exclusion guard
		if !InScope(raw, allowedHosts, excludedPatterns) {
			return
		}
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		pathLower := strings.ToLower(u.Path)
		if isJunkPath(pathLower) && !isJSURL(raw) {
			return
		}
		norm := NormalizeURL(raw)
		if norm == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if _, ok := seen[norm]; ok {
			return
		}
		isProbe := isProbeSource(source)
		// A probe is charged against its own budget rather than the crawl's, because it is a
		// deliberate and bounded set of guesses. Charging it to the discovery budget let the
		// guesses starve the crawl: at seed time the probes were enqueued first, the request
		// cap was reached, and the page's own script was then refused at enqueue — the crawl
		// fetched nothing but probes and looked like it had worked.
		if !isProbe && (scheduled.Load() >= int64(opts.MaxRequests) || budget.used.Load() >= budget.limit) {
			limitHit.Store(true)
			return
		}
		if limits.MaxDepth > 0 && depth > limits.MaxDepth {
			return
		}
		// Probes are bounded per host and per run instead, and are still rate limited when
		// fetched. The per-host and data-file ceilings are discovery ceilings, so they do not
		// apply either.
		if isProbe {
			// The per-host ceiling is the size of the path list, so it never
			// binds. The per-run ceiling is a real budget, and an unlimited
			// crawl lifts it like every other one.
			if !opts.Unlimited && probeScheduled.Load() >= maxConfigProbesPerRun {
				return
			}
			if st := hosts[host]; st != nil {
				st.probes++
				if st.probes > maxConfigProbesPerHost {
					return
				}
			}
			probeScheduled.Add(1)
		} else if limits.MaxURLsPerHost > 0 {
			if st := hosts[host]; st != nil && st.scheduled >= limits.MaxURLsPerHost {
				hostLimitHit.Store(true)
				return
			}
		}
		if !isProbe && isDataAsset(pathLower) && !opts.Unlimited {
			if dataScheduled.Load() >= maxDataFileFetches {
				return
			}
			dataScheduled.Add(1)
		}
		seen[norm] = struct{}{}
		heap.Push(&pq, &queueItem{
			url:      DisplayURL(norm, scheme),
			host:     host,
			scheme:   scheme,
			depth:    depth,
			priority: probePriorityFor(source, raw) + hostBoost[host],
			source:   source,
		})
		queued.Add(1)
		// The discovery counters step over probes for the same reason as the caps above: a
		// probe must not push the crawl past its request or per-host budget.
		if !isProbe {
			scheduled.Add(1)
			if st := hosts[host]; st != nil {
				st.scheduled++
			}
		}
	}

	record := func(rec URLRecord) bool {
		key := NormalizeURL(rec.URL)
		if key == "" {
			key = rec.URL
		}
		if rec.Kind == "route" {
			key = "route\x00" + strings.ToLower(rec.Host) + "\x00" + key
		}
		mu.Lock()
		defer mu.Unlock()
		if _, ok := recorded[key]; ok {
			return false
		}
		if rec.Kind == "route" {
			// An unlimited scan lifts the run-level candidate cap along with the
			// per-file guard in extractJSRoutes.
			if !opts.Unlimited && res.Counts["route"] >= maxScanRouteCandidates {
				routeLimitHit.Store(true)
				return false
			}
		} else if !isProbeSource(rec.Source) && res.Counts["urls"] >= opts.MaxRequests {
			// Count what this run recorded, not len(recorded): that map also holds the
			// already-crawled URLs loaded from the skip list, so history would trip the cap
			// instantly and the crawl would record nothing.
			limitHit.Store(true)
			return false
		}
		recorded[key] = struct{}{}
		res.URLs = append(res.URLs, rec)
		// Probe rows are not charged against the discovery row count either, and must not
		// inflate it: they are bounded by their own budget, and letting 39 guesses push the
		// count to the cap had the crawler refuse to record the pages it went out to find.
		if !isProbeSource(rec.Source) {
			res.Counts["urls"]++
		}
		res.Counts[rec.Kind]++
		return true
	}

	// Routes are recorded unconditionally: extraction is tied to the crawl's output
	// (res.URLs), and OnRoutes is only the live notification. A consumer that
	// wanted no route rows would still want the URLs table, and the audit test
	// relies on this separation.
	scanJS := func(sourceURL string, js []byte, depth int) {
		// A one-hop binding is a fact the module states: what it exports and
		// what it imports. It is read here, where every module (including the
		// unminified originals a source map carries) passes through.
		if exps, imps := ExtractModuleBindings(js); len(exps) > 0 || len(imps) > 0 {
			moduleMu.Lock()
			moduleExports[sourceURL] = exps
			moduleImports[sourceURL] = imps
			moduleMu.Unlock()
		}
		analysis := analyzeJSBody(sourceURL, js, hosts, opts.Unlimited)
		if len(analysis.Routes) > 0 {
			added := make([]URLRecord, 0, len(analysis.Routes))
			for _, candidate := range analysis.Routes {
				if record(candidate) {
					added = append(added, candidate)
				}
			}
			if len(added) > 0 && opts.OnRoutes != nil {
				opts.OnRoutes(sourceURL, added)
			}
		}
		if len(analysis.Secrets) > 0 && opts.OnSecrets != nil {
			opts.OnSecrets(sourceURL, analysis.Secrets)
		}
		if opts.OnParams != nil && len(analysis.Params) > 0 {
			bodyShapesMu.Lock()
			for _, p := range analysis.Params {
				if p.Type == "body_json" && p.BodyShape != "" && p.Endpoint != "" {
					key := bodyShapeKey(p.Method, p.Endpoint)
					bodyShapes[key] = p.BodyShape
					if p.ContentType != "" {
						bodyTypes[key] = p.ContentType
					}
				}
			}
			bodyShapesMu.Unlock()
			opts.OnParams(sourceURL, analysis.Params)
		}
		if opts.OnFindings != nil && len(analysis.Findings) > 0 {
			opts.OnFindings(sourceURL, analysis.Findings)
		}

		// Scripts the browser loads outside the document — a service worker,
		// importScripts(), a Worker — are fetched and analysed like any other
		// script: the fetch handler and the libraries are where an app's own
		// API calls hide. The same host and robots rules as <script src>
		// discovery apply; enqueue's scope guard and dedupe do the rest.
		for _, w := range workerScriptURLs(js) {
			abs := resolveURL(sourceURL, w)
			if abs == "" {
				continue
			}
			u, err := url.Parse(abs)
			if err != nil {
				continue
			}
			host := strings.ToLower(u.Hostname())
			if !sameHost(sourceURL, abs) || !allowedByRobots(host, abs, hosts) {
				continue
			}
			enqueue(abs, "worker-script", host, u.Scheme, depth+1)
		}
	}

	// Seed deduplication
	seedSeen := make(map[string]bool)

	for _, s := range seeds {
		host := strings.ToLower(strings.TrimSpace(s.Host))
		if host == "" {
			continue
		}
		scheme := strings.ToLower(strings.TrimSpace(s.Scheme))
		tryHTTPFallback := scheme == ""
		if scheme != "http" && scheme != "https" {
			scheme = "https"
		}
		// Deduplicate seeds by host+scheme
		key := seedKey(host, scheme)
		if seedSeen[key] {
			continue
		}
		seedSeen[key] = true
		mu.Lock()
		hosts[host] = &hostState{scheme: scheme, fallback: tryHTTPFallback}
		mu.Unlock()
		enqueue(scheme+"://"+host+"/robots.txt", "robots", host, scheme, 0)
	}

	// Emit a one-time warning when the degraded !cgo route extractor is active so the
	// operator knows they will see fewer route candidates than a cgo build produces.
	if mode := jsRoutesMode(); mode != "jsluice (cgo)" {
		res.Warnings = append(res.Warnings, "JS route extractor: "+mode+"; rebuild with CGO_ENABLED=1 for full AST-aware extraction")
	}

	if queued.Load() == 0 {
		res.Counts["urls"] = 0
		if limitHit.Load() {
			res.Warnings = append(res.Warnings, fmt.Sprintf("crawl request or response-size limit reached (%d requests / %d MiB)", opts.MaxRequests, maxTotalBodyBytes>>20))
		}
		if hostLimitHit.Load() {
			res.Warnings = append(res.Warnings, fmt.Sprintf("per-host URL limit reached (%d)", limits.MaxURLsPerHost))
		}
		res.Frontier = snapshotFrontier()
		return res, nil
	}

	// Per-host pacing is a rate limiter rather than a fixed sleep, so a host that asks to
	// be slowed down can actually be slowed down. The rate starts at one request per
	// PerHostDelay and only ever falls. With a sub-millisecond PerHostDelay — which is what
	// the tests set — the limiter's own refill tick would impose a delay nobody asked for,
	// so pacing is skipped there while penalties are still recorded.
	paceHosts := opts.PerHostDelay > time.Millisecond
	throttle := ratelimit.NewMultiLimiter()
	defer throttle.Close()
	baseRate := 1 / opts.PerHostDelay.Seconds()

	// Per-host bookkeeping for the two reactions that depend on history: a 403 that
	// follows a 200 is a host starting to block us, and a recognised edge vendor means
	// the host rate-limits from the outset. Separate mutex from mu so the response path
	// never contends with the queue.
	var reactMu sync.Mutex
	sawOK := map[string]bool{}
	firstBlockAt := map[string]int{}
	requestsSeen := map[string]int{}
	wafHalved := map[string]bool{}

	waitHost := func(host string) {
		if !paceHosts || ctx.Err() != nil {
			return
		}
		_ = throttle.Wait(ctx, host, baseRate, 1)
	}

	// noteResponse reacts to what a host said about itself. Every reaction only ever
	// lowers that host's rate: a 429 is an instruction, a first 403-after-200 is the
	// shape of a WAF engaging, and a recognised vendor means the host is behind
	// something that throttles. It is called with the response already in hand, so it
	// costs no requests of its own.
	noteResponse := func(host, url string, status int, headers http.Header) {
		reactMu.Lock()
		requestsSeen[host]++
		n := requestsSeen[host]
		if status == http.StatusOK {
			sawOK[host] = true
		}
		blockedNow := false
		if status == http.StatusForbidden && sawOK[host] {
			if _, done := firstBlockAt[host]; !done {
				firstBlockAt[host] = n
				blockedNow = true
			}
		}
		reactMu.Unlock()

		switch {
		case status == http.StatusTooManyRequests:
			throttle.Penalize(host, retryAfterFrom(headers))
		case blockedNow:
			throttle.Penalize(host, 0)
			if opts.OnFindings != nil {
				opts.OnFindings(url, []signals.Finding{{
					Kind: signals.KindWAF, Severity: signals.SevInfo, Host: host, URL: url,
					Evidence: fmt.Sprintf("HTTP 403 after %d request(s) that had answered 200", n),
					Detail:   "A host that had been answering stopped: the shape of a WAF or rate limit engaging rather than a dead host.",
				}})
			}
		}

		if signals.FingerprintWAF(headers, host) != nil {
			reactMu.Lock()
			already := wafHalved[host]
			wafHalved[host] = true
			reactMu.Unlock()
			if !already {
				throttle.Penalize(host, 0)
			}
		}
	}

	takeFetchSlot := func(host string, probe bool) bool {
		mu.Lock()
		defer mu.Unlock()
		st := hosts[host]
		if st == nil {
			st = &hostState{}
			hosts[host] = st
		}
		// A probe is bounded by its own budget rather than the host's, and it is not a
		// discovery fetch, so it does not spend the host's fetch allowance either.
		if probe {
			return true
		}
		if limits.MaxURLsPerHost > 0 && st.fetched >= limits.MaxURLsPerHost {
			return false
		}
		st.fetched++
		return true
	}

	// Dispatcher pops priority queue into job channel.
	var dispWG sync.WaitGroup
	dispWG.Add(1)
	go func() {
		defer dispWG.Done()
		defer close(jobs)
		for {
			if ctx.Err() != nil {
				// Capture the pending queue instead of discarding it. A resume
				// continues from this frontier; without it the discovered-but-
				// unfetched work is lost and the run restarts from the seeds.
				// Items already handed to workers (in jobs) are in flight and are
				// not captured — at most a handful.
				mu.Lock()
				for pq.Len() > 0 {
					it := heap.Pop(&pq).(*queueItem)
					frontier = append(frontier, FrontierItem{
						URL:      it.url,
						Host:     it.host,
						Scheme:   it.scheme,
						Source:   it.source,
						Depth:    it.depth,
						Priority: it.priority,
					})
					queued.Add(-1)
				}
				mu.Unlock()
				return
			}
			mu.Lock()
			if pq.Len() == 0 {
				left := queued.Load()
				mu.Unlock()
				if left == 0 {
					return
				}
				time.Sleep(5 * time.Millisecond)
				continue
			}
			it := heap.Pop(&pq).(*queueItem)
			mu.Unlock()
			select {
			case <-ctx.Done():
				queued.Add(-1)
				return
			case jobs <- it:
			}
		}
	}()

	scheduleSeed := func(host string) {
		mu.Lock()
		st := hosts[host]
		mu.Unlock()
		if st == nil {
			return
		}
		st.mu.Lock()
		if st.seeded {
			st.mu.Unlock()
			return
		}
		st.seeded = true
		scheme, fallback := st.scheme, st.fallback
		st.mu.Unlock()
		if allowedByRobots(host, scheme+"://"+host+"/", hosts) {
			enqueue(scheme+"://"+host+"/", "seed", host, scheme, 0)
		}
		if allowedByRobots(host, scheme+"://"+host+"/sitemap.xml", hosts) {
			enqueue(scheme+"://"+host+"/sitemap.xml", "sitemap", host, scheme, 0)
		}
		if fallback {
			if allowedByRobots(host, "http://"+host+"/", hosts) {
				enqueue("http://"+host+"/", "seed", host, "http", 0)
			}
		}
		// Config paths nothing links to. Bounded per host and per run, and only 2xx
		// responses are recorded, so a host that answers none of them leaves no trace in
		// the URL listing beyond the request count.
		for _, p := range configProbePaths {
			if !allowedByRobots(host, scheme+"://"+host+p, hosts) {
				continue
			}
			enqueue(scheme+"://"+host+p, "config-probe", host, scheme, 0)
		}
	}

	// The conditional half of the config probe: a stack the root page names gets its
	// own credential-bearing paths. It runs after the root response, so a host that
	// matches nothing never pays for them.
	scheduleFingerprintProbes := func(host, scheme string, headers http.Header, body string) {
		for _, p := range configProbeExtraPaths(headers, body) {
			if !allowedByRobots(host, scheme+"://"+host+p, hosts) {
				continue
			}
			enqueue(scheme+"://"+host+p, "config-probe", host, scheme, 0)
		}
	}

	// A response cut at a read window is named once per URL, then counted: on a
	// bundle-heavy estate every script would otherwise emit its own warning.
	var truncMu sync.Mutex
	truncCount := 0
	addTrunc := func(url, why string) {
		truncMu.Lock()
		defer truncMu.Unlock()
		if truncCount < 10 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("crawl: %s: %s", url, why))
		}
		truncCount++
	}

	process := func(it *queueItem) {
		defer queued.Add(-1)
		if ctx.Err() != nil {
			return
		}
		if !takeFetchSlot(it.host, isProbeSource(it.source)) {
			return
		}
		waitHost(it.host)
		rec, body, ct, headers, ok, trunc := fetch(ctx, client, it.url, budget)
		if trunc != "" {
			addTrunc(it.url, trunc)
		}
		if opts.Progress != nil {
			opts.Progress(int(completed.Add(1)))
		}
		if !ok {
			if it.source == "robots" {
				scheduleSeed(it.host)
			}
			return
		}
		if isProbeSource(it.source) {
			// A probe earns a row only when it actually returned a document. Recording the
			// 404s and 403s would add thousands of dead rows to a many-host scan's listing.
			configProbes.Add(1)
			if rec.StatusCode < 200 || rec.StatusCode >= 300 {
				return
			}
			// Suppress catch-all soft-404s: if the probe body is byte-identical to the
			// root page body the site returned for "/", this path is handled by a
			// catch-all router (e.g. a SPA) and is not a real config endpoint.
			rootBodyHashesMu.Lock()
			rootHash := rootBodyHashes[it.host]
			rootBodyHashesMu.Unlock()
			if rootHash != "" && rec.BodyHash == rootHash {
				return
			}
			// A SPA can answer every unknown path with 200 text/html and a body
			// that differs only in the path it echoes back, so the hash
			// comparison alone is not enough: the count then reads "741
			// returned a document" for a site that returned none. The content
			// type and the body's own shape are the fact — an HTML document is
			// the site's shell, not a config file. A config file served with a
			// wrong content type still counts, because its body is not HTML.
			if isHTMLDocument(ct, body) {
				return
			}
			configHits.Add(1)
		}
		// Store the root page body hash so subsequent config-probe responses can be
		// compared against it to detect catch-all handlers.
		if it.source == "seed" && (strings.HasSuffix(it.url, "/") || strings.HasSuffix(it.url, it.host)) && rec.BodyHash != "" {
			rootBodyHashesMu.Lock()
			if _, already := rootBodyHashes[it.host]; !already {
				rootBodyHashes[it.host] = rec.BodyHash
			}
			rootBodyHashesMu.Unlock()
		}
		// The root response is the fingerprint for the conditional config paths.
		if it.source == "seed" && isRootURL(it.url) {
			scheduleFingerprintProbes(it.host, it.scheme, headers, body)
		}
		rec.Host = it.host
		rec.Source = it.source
		switch {
		case isJSURL(it.url) || strings.Contains(ct, "javascript"):
			rec.Kind = "js"
		case strings.Contains(ct, "html") || rec.Title != "" || bodyLooksHTML(body):
			rec.Kind = "page"
		default:
			rec.Kind = "other"
		}
		record(rec)
		// What the host said about itself shapes the rest of this crawl: slow it down if
		// it asked, and record a WAF engaging. Nothing here issues a request.
		noteResponse(it.host, it.url, rec.StatusCode, headers)

		// A body byte-identical to the one recorded last time has nothing new to teach us: its
		// routes, parameters and secrets were all extracted then, from the same bytes. So skip
		// the analysis and keep the traversal — the row is refreshed with the hash of what came
		// back, its links and scripts are still followed, and the bodies behind those are
		// compared in turn. This is what lets a re-crawl of a changed target stay cheap without
		// going blind: the alternative, refusing to fetch a URL because it was seen before, is
		// what stopped a re-crawl from reaching the traversal front door at all.
		unchanged := false
		if stored, ok := seenHashes[NormalizeURL(rec.URL)]; ok && stored != "" {
			reTraversed.Add(1)
			if stored == rec.BodyHash {
				unchanged = true
			} else {
				rescanned.Add(1)
			}
		}

		// Passive findings, from the response already in hand: the headers, the cookies
		// they set, the WAF in front of the host, and the body's own shape. Nothing here
		// issues a request, which is why this runs whether or not confirmation was asked
		// for. A body byte-identical to last time was already analysed, so it is skipped
		// for the same reason its routes and secrets are.
		if !unchanged && opts.OnFindings != nil {
			found := signals.AnalyzeHeaders(headers, it.url)
			found = append(found, signals.AnalyzeCookies(headers, it.url)...)
			found = append(found, signals.FingerprintWAF(headers, it.host)...)
			found = append(found, signals.ClassifyLeak(it.url, body)...)
			found = append(found, signals.ParseOpenAPI(it.url, []byte(body))...)
			found = append(found, signals.AnalyzeJWT(body, it.url)...)
			if len(found) > 0 {
				opts.OnFindings(it.url, found)
			}
		}

		// The response headers carry credentials too: an API key echoed back, a
		// token in a header, a service account id. Only the typed detectors run
		// here — a header block is a small, typed surface, and the entropy
		// family would turn every session id into a finding. Cookie and
		// Set-Cookie are excluded: when the crawl carries the operator's own
		// credentials, the session that comes back is the operator's, not the
		// target's (see the redaction rule in the changelog).
		if !unchanged && opts.OnSecrets != nil {
			if found := secrets.ExtractTyped(headerBlock(headers), it.url); len(found) > 0 {
				opts.OnSecrets(it.url, found)
			}
		}

		// A source map's body is not scanned as a plain body: the source-map
		// branch below scans the original code, and it knows which file that
		// code came from. Scanning the map here too would find the same
		// value first, and the finding would keep the map as its file.
		isSourceMap := strings.HasSuffix(strings.ToLower(it.url), ".map") || it.source == "source-map"

		switch rec.Kind {
		case "js":
			if !unchanged && !isSourceMap {
				scanJS(it.url, []byte(body), it.depth)
			}
			// GraphQL endpoint detection and introspection (Intermediate and Max modes)
			if !unchanged && (opts.Mode == ModeIntermediate || opts.Mode == ModeMax) && opts.OnParams != nil {
				// Check if this JS file or its source URL indicates a GraphQL endpoint
				if IsGraphQLEndpoint(it.url) || IsGraphQLResponse(body, ct) {
					// Probe for GraphQL introspection
					if result := ProbeGraphQL(ctx, client, it.url); result != nil && result.IsGraphQL {
						if result.Introspected && len(result.Params) > 0 {
							opts.OnParams(it.url, result.Params)
							res.Warnings = append(res.Warnings, fmt.Sprintf("GraphQL introspection enabled on %s: %d schema fields extracted", it.url, len(result.Params)))
						} else {
							note := "introspection disabled"
							if result.APQEnabled {
								note += ", APQ enabled"
							}
							res.Warnings = append(res.Warnings, fmt.Sprintf("GraphQL endpoint detected on %s (%s)", it.url, note))
						}
						if len(result.Suggestions) > 0 {
							res.Warnings = append(res.Warnings, fmt.Sprintf("GraphQL typo suggestion(s) on %s: %s", it.url, strings.Join(result.Suggestions, "; ")))
						}
						// A 401 on __typename followed by a 200 on __schema means the
						// endpoint gates the cheap query and leaves introspection
						// open — a finding in its own right, whatever the full probe did.
						if result.SchemaExposedUnauth && opts.OnFindings != nil {
							opts.OnFindings(it.url, []signals.Finding{{
								Kind:     signals.KindGraphQL,
								Severity: signals.SevHigh,
								Host:     it.host,
								URL:      it.url,
								Evidence: "{__schema{queryType{name}}}",
								Detail:   "graphql_schema_exposed_unauthenticated — __schema answered after the __typename probe returned 401",
							}})
						}
						// The introspection payload, when the response carried one, is
						// read for sensitive type and field names. No extra query is sent —
						// the schema bytes come from the probe that just ran.
						if opts.OnFindings != nil && len(result.SchemaJSON) > 0 {
							if gf := signals.AnalyzeGraphQL(it.url, result.SchemaJSON); len(gf) > 0 {
								opts.OnFindings(it.url, gf)
							}
						}
					}
				}
			}
			// Discover and fetch source maps (Intermediate and Max modes)
			if opts.Mode == ModeIntermediate || opts.Mode == ModeMax {
				smURL := extractSourceMapURL(headers, body, it.url)
				if smURL != "" && sameHost(it.url, smURL) && allowedByRobots(it.host, smURL, hosts) {
					enqueue(smURL, "source-map", it.host, it.scheme, it.depth)
				}
			}
			// Next.js manifests name their own chunk files; enqueue them the way
			// webpack chunks are, so the app's own bundles get analysed too.
			if (opts.Mode == ModeIntermediate || opts.Mode == ModeMax || opts.Unlimited) && opts.OnRoutes != nil {
				for _, chunk := range extractNextChunkURLs(body, it.url) {
					if sameHost(it.url, chunk) && allowedByRobots(it.host, chunk, hosts) {
						enqueue(chunk, "chunk", it.host, it.scheme, it.depth)
					}
				}
			}
			// Discover webpack/vite chunks (Intermediate and Max modes)
			if opts.Mode == ModeIntermediate || opts.Mode == ModeMax {
				chunks := extractWebpackChunks(body, it.url)
				chunks = append(chunks, extractViteChunks(body, it.url)...)
				for _, chunk := range chunks {
					if strings.HasPrefix(chunk, "webpack-chunk:") {
						continue // Chunk ID only, can't resolve without manifest
					}
					if sameHost(it.url, chunk) && allowedByRobots(it.host, chunk, hosts) {
						enqueue(chunk, "chunk", it.host, it.scheme, it.depth)
					}
				}
			}
		case "page":
			// Inline <script> blocks frequently hold API keys and runtime config.
			if !unchanged {
				for _, js := range extractInlineScripts(body) {
					scanJS(it.url, []byte(js), it.depth)
				}
			}
			// SSR hydration payloads (__NEXT_DATA__ / __NUXT__) carry the client's
			// route table and sometimes inlined config: routes become candidates,
			// string values pass through the secret scan.
			if !unchanged {
				for _, blob := range extractHydrationJSON(body) {
					added := make([]URLRecord, 0, 8)
					for _, rec := range hydrationRoutes(blob, it.url) {
						if record(rec) {
							added = append(added, rec)
						}
					}
					if len(added) > 0 && opts.OnRoutes != nil {
						opts.OnRoutes(it.url, added)
					}
					if opts.OnSecrets != nil {
						if found := secrets.ExtractSecrets([]byte(blob), it.url); len(found) > 0 {
							opts.OnSecrets(it.url, found)
						}
					}
				}
			}
			// The markup itself carries secrets too: data-* attributes, meta tags,
			// comments and preload URLs. Scan it as text, but not through scanJS —
			// route and parameter extraction over markup produces junk.
			if !unchanged && opts.OnSecrets != nil {
				if found := secrets.ExtractSecrets([]byte(body), it.url); len(found) > 0 {
					opts.OnSecrets(it.url, found)
				}
			}
		case "route":
			// A route candidate that answered with JavaScript (a service worker,
			// for example /sw.js) is a script the browser will execute. Analyse it
			// like a JS file instead of scanning it as opaque text; a non-JS route
			// body keeps the text scan below.
			if !unchanged && (isJSURL(it.url) || strings.Contains(strings.ToLower(ct), "javascript")) {
				scanJS(it.url, []byte(body), it.depth)
			} else if !unchanged && (isTextContent(ct) || looksLikeText(body)) && opts.OnSecrets != nil {
				if found := secrets.ExtractSecrets([]byte(body), it.url); len(found) > 0 {
					opts.OnSecrets(it.url, found)
				}
			}
		default:
			// A WebAssembly module is a binary: its printable runs hold endpoint
			// paths and sometimes a provider key. Extract them instead of scanning
			// the module as text.
			if !unchanged && isWasmBody(body) {
				scanWasm(it.url, []byte(body), opts.OnSecrets, func(raw string) {
					abs := resolveURL(it.url, raw)
					if abs != "" && sameHost(it.url, abs) && allowedByRobots(it.host, abs, hosts) {
						enqueue(abs, "wasm", it.host, it.scheme, it.depth)
					}
				})
			} else if !unchanged && !isSourceMap && (isTextContent(ct) || isDataAsset(it.url) || looksLikeText(body)) && opts.OnSecrets != nil {
				if found := secrets.ExtractSecrets([]byte(body), it.url); len(found) > 0 {
					opts.OnSecrets(it.url, found)
				}
			}
		}
		// Handle source map responses
		if isSourceMap {
			if strings.Contains(ct, "json") || strings.Contains(ct, "javascript") {
				if payload, err := parseSourceMap([]byte(body)); err == nil && payload != nil {
					// Persist the original identifiers: a minified bundle calls
					// everything a/b/c, and these are the names the source used.
					if len(payload.Names) > 0 && opts.OnSourceNames != nil {
						opts.OnSourceNames(it.url, capSourceNames(payload.Names))
					}
					// Extract original source files from source map. A source whose
					// content is embedded is already in hand (scanned below) and is
					// not fetched again. A bundler-scheme source (webpack://) is now
					// attempted at its rooted path: reachability decides, rather
					// than the scheme disqualifying it.
					for i, src := range payload.Sources {
						if src == "" {
							continue
						}
						if i < len(payload.SourcesContent) && strings.TrimSpace(payload.SourcesContent[i]) != "" {
							continue
						}
						srcURL := reachableSourceURL(it.url, src)
						if srcURL == "" || srcURL == it.url {
							continue
						}
						if sameHost(it.url, srcURL) && allowedByRobots(it.host, srcURL, hosts) {
							enqueue(srcURL, "original-source", it.host, it.scheme, it.depth)
						}
					}
					// Scan embedded original sources (sourcesContent) directly: they
					// hold pre-bundled code that may leak secrets even when the
					// separate source files are not reachable. The finding is
					// attributed to the original file, not to the map: the map is
					// where the bytes travelled, the original file is where the
					// code lives.
					for i, content := range payload.SourcesContent {
						if strings.TrimSpace(content) == "" {
							continue
						}
						name := ""
						if i < len(payload.Sources) {
							name = payload.Sources[i]
						}
						scanJS(originalSourceURL(it.url, name), []byte(content), it.depth)
					}
				}
			}
		}

		base, err := url.Parse(it.url)
		if err != nil {
			return
		}
		nextDepth := it.depth + 1
		canFollow := limits.MaxDepth == 0 || nextDepth <= limits.MaxDepth
		pathLower := strings.ToLower(base.Path)

		switch {
		case strings.HasSuffix(pathLower, "robots.txt"):
			// IgnoreRobots leaves the rule set empty, so allowedByRobots allows everything by
			// construction rather than needing a bypass at each of its call sites. Sitemaps
			// below are still read either way: those are discovery, not a restriction.
			if !opts.IgnoreRobots {
				rules := parseRobotsPolicy(body)
				if st := hosts[it.host]; st != nil {
					st.mu.Lock()
					st.robots = rules
					st.mu.Unlock()
				}
			}
			for _, sm := range parseRobots(base, body) {
				if sameHost(it.url, sm) && allowedByRobots(it.host, sm, hosts) {
					enqueue(sm, "sitemap", it.host, it.scheme, it.depth)
				}
			}
			scheduleSeed(it.host)
		case strings.Contains(pathLower, "sitemap") && (strings.Contains(ct, "xml") ||
			strings.Contains(body, "<urlset") || strings.Contains(body, "<sitemapindex")):
			for _, loc := range parseSitemap(base, body) {
				if sameHost(it.url, loc) && allowedByRobots(it.host, loc, hosts) {
					enqueue(loc, "sitemap", it.host, it.scheme, nextDepth)
				}
			}
		case strings.Contains(ct, "html") || bodyLooksHTML(body):
			ex := extractHTML(base, body)
			for _, s := range ex.Scripts {
				if sameHost(it.url, s) && allowedByRobots(it.host, s, hosts) {
					enqueue(s, "script", it.host, it.scheme, nextDepth)
				} else if isJSURL(s) {
					// Keep external script URLs as candidates, but do not make an
					// out-of-scope request based on page-controlled markup.
					record(URLRecord{Host: hostOf(s), URL: s, Kind: "js", Source: "external-script"})
				}
			}
			if canFollow {
				for _, l := range ex.Links {
					if sameHost(it.url, l) && allowedByRobots(it.host, l, hosts) {
						enqueue(l, "link", it.host, it.scheme, nextDepth)
					}
				}
			}
		}
	}

	// runExternalScriptPass fetches and analyses the cross-host scripts that discovery recorded
	// as candidates. It runs after the crawl has drained, so it can never take queue slots or
	// budget from discovery — the second lesson from the config-path probe. Bounded by
	// maxExternalScripts, and charged against the request cap like any other post-crawl work.
	runExternalScriptPass := func() {
		mu.Lock()
		var targets []string
		seenTarget := make(map[string]bool, 16)
		for _, rec := range res.URLs {
			if rec.Source != "external-script" || rec.URL == "" || seenTarget[rec.URL] {
				continue
			}
			seenTarget[rec.URL] = true
			targets = append(targets, rec.URL)
		}
		mu.Unlock()
		if len(targets) == 0 {
			return
		}
		// An unlimited scan lifts the pass cap, matching the other budget lifts.
		externalCap := maxExternalScripts
		if opts.Unlimited {
			externalCap = len(targets)
		}
		if len(targets) > externalCap {
			targets = targets[:externalCap]
		}
		// Scope tightening: with a non-empty allow-list, only third-party hosts the
		// user named are fetched. Default (empty list) keeps the flag's original reach.
		externalAllowed := make(map[string]bool, len(opts.AllowedExternalHosts))
		for _, h := range opts.AllowedExternalHosts {
			externalAllowed[strings.ToLower(hostOf(h))] = true
		}
		if len(externalAllowed) > 0 {
			filtered := targets[:0]
			for _, target := range targets {
				if externalAllowed[strings.ToLower(hostOf(target))] {
					filtered = append(filtered, target)
				}
			}
			targets = filtered
		}
		// Give each third-party host a state, so waitHost paces requests to it like any other
		// host instead of firing at full speed.
		for _, target := range targets {
			host := hostOf(target)
			scheme := "https"
			if strings.HasPrefix(target, "http://") {
				scheme = "http"
			}
			mu.Lock()
			if hosts[host] == nil {
				hosts[host] = &hostState{scheme: scheme}
			}
			mu.Unlock()
		}
		analyzed, failed, nonText := 0, 0, 0
		stopped := ""
		for _, target := range targets {
			if ctx.Err() != nil {
				stopped = ctx.Err().Error()
				break
			}
			if scheduled.Load() >= int64(opts.MaxRequests) {
				limitHit.Store(true)
				stopped = "request cap reached"
				break
			}
			scheduled.Add(1)
			waitHost(hostOf(target))
			_, body, ct, _, ok, _ := fetch(ctx, client, target, budget)
			if !ok {
				failed++
				continue
			}
			if !isTextContent(ct) && !looksLikeText(body) {
				nonText++
				continue
			}
			analyzed++
			scanJS(target, []byte(body), 0)
		}
		res.Counts["external_script"] = analyzed
		if analyzed > 0 || failed > 0 || stopped != "" {
			summary := fmt.Sprintf("third-party scripts: %d of %d fetched and analysed", analyzed, len(targets))
			if failed > 0 || nonText > 0 {
				summary += fmt.Sprintf(" (%d unreachable, %d non-text)", failed, nonText)
			}
			if stopped != "" {
				summary += ", stopped: " + stopped
			}
			res.Warnings = append(res.Warnings, summary)
		}
	}

	if opts.StallPages > 0 {
		noteFinding := func(kind, key, sourceURL string) {
			if _, dup := stallSeen.LoadOrStore(kind+"\x00"+key, struct{}{}); dup {
				return
			}
			v, _ := stallCounts.LoadOrStore(sourceURL, &atomic.Int64{})
			v.(*atomic.Int64).Add(1)
		}
		if opts.OnSecrets != nil {
			orig := opts.OnSecrets
			opts.OnSecrets = func(sourceURL string, found []secrets.Secret) {
				for _, sec := range found {
					noteFinding("s", sec.Type+"\x00"+sec.Value, sourceURL)
				}
				orig(sourceURL, found)
			}
		}
		if opts.OnRoutes != nil {
			orig := opts.OnRoutes
			opts.OnRoutes = func(sourceURL string, routes []URLRecord) {
				for _, route := range routes {
					noteFinding("r", NormalizeURL(route.URL), sourceURL)
				}
				orig(sourceURL, routes)
			}
		}
		if opts.OnParams != nil {
			orig := opts.OnParams
			opts.OnParams = func(sourceURL string, params []ParamRecord) {
				for _, param := range params {
					noteFinding("p", param.Name+"\x00"+param.Type+"\x00"+param.Endpoint, sourceURL)
				}
				orig(sourceURL, params)
			}
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < opts.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range jobs {
				process(it)
				if opts.StallPages <= 0 {
					continue
				}
				var n int64
				if v, ok := stallCounts.LoadAndDelete(it.url); ok {
					n = v.(*atomic.Int64).Load()
				}
				if n > 0 {
					emptyPages.Store(0)
					continue
				}
				// Config probes are bounded guesses, not pages: an empty probe
				// says nothing about whether the crawl is still finding things,
				// and ~50 of them in a row would trip the gate instantly. A probe
				// that did produce findings still resets the streak above.
				if isProbeSource(it.source) {
					continue
				}
				if c := emptyPages.Add(1); c >= int64(opts.StallPages) {
					stallOnce.Do(func() {
						stallCancel()
						log.Printf("crawl: stopped after %d consecutive pages with no new findings (stall_pages=%d)", c, opts.StallPages)
					})
				}
			}
		}()
	}
	dispWG.Wait()
	wg.Wait()

	if opts.FetchExternalScripts {
		runExternalScriptPass()
	}

	// A re-crawl reports what it re-traversed and what actually changed, so "the scan found
	// nothing new" can be distinguished from "the scan never looked".
	truncMu.Lock()
	truncExtra := truncCount - 10
	truncMu.Unlock()
	if truncExtra > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("crawl: %d more response(s) were truncated at a read window", truncExtra))
	}

	if n := reTraversed.Load(); n > 0 {
		res.Counts["re_traversed"] = int(n)
		res.Counts["rescanned"] = int(rescanned.Load())
		res.Warnings = append(res.Warnings, fmt.Sprintf("re-traverse: %d known URL(s) re-fetched, %d changed and analysed again", n, rescanned.Load()))
	}

	if probes := configProbes.Load(); probes > 0 {
		res.Counts["config_probe"] = int(probes)
		res.Counts["config_hit"] = int(configHits.Load())
		res.Warnings = append(res.Warnings, fmt.Sprintf("config-path probe: %d request(s), %d returned a document", probes, configHits.Load()))
	}

	// Active route verification runs in every mode: the pass is bounded by its own caps
	// (200 per host / 2,000 total, raised in Max, lifted under unlimited), so a Mild
	// crawl verifies what its shallow depth finds without widening its request budget.
	// ws-discovery rows stay out — a websocket channel is what the opt-in realtime
	// probe dials, not what an HTTP GET can confirm.
	if opts.OnRoutes != nil {
		// Collect all unverified routes
		var unverifiedRoutes []URLRecord
		for _, rec := range res.URLs {
			if rec.Kind == "route" && rec.Unverified && rec.Source != "ws-discovery" {
				unverifiedRoutes = append(unverifiedRoutes, rec)
			}
		}

		if len(unverifiedRoutes) > 0 {
			// Create a client for verification
			verifyClient := &http.Client{
				Transport: transportWithFallback(opts.Transport, opts),
				Timeout:   opts.RequestTimeout,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					if len(via) >= 5 {
						return fmt.Errorf("too many redirects")
					}
					if via[0].URL.Hostname() != "" && !strings.EqualFold(via[0].URL.Hostname(), req.URL.Hostname()) {
						return http.ErrUseLastResponse
					}
					return nil
				},
			}

			// Apply auth if configured
			if opts.AuthConfig != nil {
				opts.AuthConfig.ApplyToClient(verifyClient)
			}

			verifier := NewRouteVerifier(opts, verifyClient)
			verifier.Observed = CollectObservedValues(res.URLs)
			verifiedRoutes, verifyResults := verifier.VerifyRoutes(ctx, unverifiedRoutes)

			// Update the results with verified routes
			for _, vr := range verifiedRoutes {
				// Find and update the original route in res.URLs
				for i := range res.URLs {
					if res.URLs[i].Kind == "route" && res.URLs[i].Unverified &&
						res.URLs[i].URL == vr.URL && res.URLs[i].Host == vr.Host {
						res.URLs[i] = vr
						break
					}
				}
				// Also call OnRoutes with the newly verified route
				opts.OnRoutes(vr.Source, []URLRecord{vr})
			}

			verifiedCount := 0
			for _, vr := range verifyResults {
				if vr.Verified {
					verifiedCount++
				}
			}
			if verifiedCount > 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("verified %d JS route candidates (%d total)", verifiedCount, len(unverifiedRoutes)))
			}

			// The differential replay is its own decision and its own stage: opt-in,
			// capped, and only over what verification just proved present.
			res.AuthDiffCoverage.Enabled = opts.AuthDiff
			res.AuthDiffCoverage.Candidates = len(verifiedRoutes)
			if opts.AuthDiff && len(verifiedRoutes) > 0 {
				authDiffClient := &http.Client{
					Transport: transportWithFallback(opts.Transport, opts),
					Timeout:   opts.RequestTimeout,
					CheckRedirect: func(req *http.Request, via []*http.Request) error {
						if len(via) >= 5 {
							return fmt.Errorf("too many redirects")
						}
						if via[0].URL.Hostname() != "" && !strings.EqualFold(via[0].URL.Hostname(), req.URL.Hostname()) {
							return http.ErrUseLastResponse
						}
						return nil
					},
				}
				if opts.AuthConfig != nil {
					opts.AuthConfig.ApplyToClient(authDiffClient)
				}
				bodyShapesMu.Lock()
				shapes := make(map[string]string, len(bodyShapes))
				for k, v := range bodyShapes {
					shapes[k] = v
				}
				types := make(map[string]string, len(bodyTypes))
				for k, v := range bodyTypes {
					types[k] = v
				}
				bodyShapesMu.Unlock()
				authDiffRows, replayable, sweepStats := runAuthDiff(ctx, opts, authDiffClient, verifiedRoutes, verifier.Observed, shapes, types)
				res.AuthDiff = authDiffRows
				res.AuthDiffCoverage.Replayed = len(authDiffRows)
				res.AuthDiffCoverage.Capped = replayable > len(authDiffRows)
				res.AuthDiffCoverage.CreateReadAttempts = sweepStats.attempts
				res.AuthDiffCoverage.CreateReadConfirmed = sweepStats.confirmed
				if len(authDiffRows) > 0 {
					res.AuthDiffCoverage.SecondIdentity = authDiffRows[0].SecondID
				}
				if n := len(res.AuthDiff); n > 0 {
					bac := 0
					for _, r := range res.AuthDiff {
						if r.Verdict == AuthDiffPotentialBAC {
							bac++
						}
					}
					note := fmt.Sprintf("auth-differential replay: %d skeleton(s) replayed, %d potential unauthorized access", n, bac)
					// Say how much of the verified set was replayed. "60 of 412" is
					// a sample; "412 of 412" is a sweep, and the two must not
					// read the same.
					if replayable > n {
						note += fmt.Sprintf(" (of %d replayable verified route(s) — %d not replayed)", replayable, replayable-n)
					}
					res.Warnings = append(res.Warnings, note)
				}
				// The create/read sweep reports even when it found nothing: ten
				// objects created and every second-identity read refused is a real
				// cross-user result, not silence.
				if sweepStats.attempts > 0 {
					note := fmt.Sprintf("create/read sweep: %d object(s) created as the primary identity and read back", sweepStats.attempts)
					switch {
					case sweepStats.confirmed > 0:
						note += fmt.Sprintf(" — %d read by the second identity (cross-user leak)", sweepStats.confirmed)
					case sweepStats.walls > 0:
						note += fmt.Sprintf("; every second-identity read was refused (%d wall(s))", sweepStats.walls)
					default:
						note += "; no second-identity read returned a matching body"
					}
					res.Warnings = append(res.Warnings, note)
				}
			}
		}
	}

	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil {
			res.Warnings = append(res.Warnings, "crawl time limit reached; partial results kept")
		} else {
			res.Warnings = append(res.Warnings, "crawl cancelled")
		}
	}
	if limitHit.Load() {
		res.Warnings = append(res.Warnings, fmt.Sprintf("crawl request or response-size limit reached (%d requests / %d MiB)", opts.MaxRequests, maxTotalBodyBytes>>20))
	}
	if hostLimitHit.Load() {
		res.Warnings = append(res.Warnings, fmt.Sprintf("per-host URL limit reached (%d)", limits.MaxURLsPerHost))
	}
	if routeLimitHit.Load() {
		res.Warnings = append(res.Warnings, fmt.Sprintf("JavaScript route candidate limit reached (%d)", maxScanRouteCandidates))
	}
	// Counts["urls"] counts verified, fetched URLs only; JS route candidates are
	// reported separately under Counts["route"]. record() already incremented these
	// per append, but recompute from the final slice so a dedupe or a merge can
	// never leave the summary and the data disagreeing.
	//
	// A route is counted as an endpoint, not as a row: the same path read out
	// of three bundles — or found on three hosts — is one endpoint. The row
	// count is kept beside it as route_rows, because the rows are the
	// evidence.
	res.Counts["urls"] = 0
	res.Counts["route"] = 0
	res.Counts["route_rows"] = 0
	endpoints := map[string]struct{}{}
	for _, rec := range res.URLs {
		if rec.Kind == "route" {
			res.Counts["route_rows"]++
			endpoints[rec.URL] = struct{}{}
			continue
		}
		res.Counts["urls"]++
	}
	res.Counts["route"] = len(endpoints)
	moduleMu.Lock()
	res.ModuleBindings = ResolveModuleBindings(moduleExports, moduleImports)
	moduleMu.Unlock()
	if res.Counts == nil {
		res.Counts = map[string]int{}
	}
	res.Counts["module_bindings"] = len(res.ModuleBindings)
	res.Frontier = snapshotFrontier()
	return res, nil
}

func bodyLooksHTML(body string) bool {
	l := strings.ToLower(body)
	return strings.Contains(l, "<html") || strings.Contains(l, "<a ") || strings.Contains(l, "<script")
}

// isHTMLDocument reports whether a config probe's response is an HTML
// document — the site's shell, not a config file.
//
// The content type is the fact when it is present, and the body has to agree:
// a config file served with a wrong text/html content type has a body that is
// not HTML, so it still counts as a document. When the content type is absent,
// only a body that opens as a document is a shell — a value that merely
// contains the word "<script" is not.
func isHTMLDocument(contentType, body string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.Contains(ct, "html") {
		return bodyLooksHTML(body)
	}
	if ct != "" {
		return false
	}
	t := strings.ToLower(strings.TrimSpace(body))
	return strings.HasPrefix(t, "<!doctype") || strings.HasPrefix(t, "<html")
}

// JSAnalysis is what the crawler's own extractors find in one JavaScript body.
type JSAnalysis struct {
	Routes   []URLRecord
	Params   []ParamRecord
	Secrets  []secrets.Secret
	Findings []signals.Finding
}

// analyzeJSBody is the crawl's scanJS core without recording or callbacks: one
// constant-propagation pass, one parse, then the routes, parameters, secret
// labels and passive findings the crawler already extracts from a fetched
// script. inScope is the crawl's host map, so a candidate on an out-of-scope
// host is still refused.
func analyzeJSBody(sourceURL string, js []byte, inScope map[string]*hostState, unlimited bool) JSAnalysis {
	// One constant-propagation pass up front: endpoints built from module
	// constants arrive resolved, so every extractor below sees the concrete
	// literal the runtime would build. Secrets keep the original bytes.
	extractBody := propagateConstants(js)
	// One parse, three readers: the routes, the parameters and the secret labels
	// all read the same tree. Parsing is the expensive part.
	file := newJSFile(extractBody)
	var out JSAnalysis
	out.Routes = extractJSRoutes(file, sourceURL, inScope, unlimited)
	out.Routes = append(out.Routes, extractNextManifestRoutes(string(extractBody), sourceURL)...)
	out.Routes = append(out.Routes, extractRealtimeEndpoints(string(extractBody), sourceURL)...)

	labels := extractValueLabels(file)
	out.Secrets = secrets.ExtractSecretsWithLabels(js, sourceURL, labels)

	queryParams, bodyParams, graphqlParams := paramsFromAST(file, sourceURL)
	pathParams := extractPathParams(string(extractBody), sourceURL)
	out.Params = make([]ParamRecord, 0, len(queryParams)+len(bodyParams)+len(graphqlParams)+len(pathParams))
	out.Params = append(out.Params, queryParams...)
	out.Params = append(out.Params, bodyParams...)
	out.Params = append(out.Params, graphqlParams...)
	out.Params = append(out.Params, pathParams...)
	for i := range out.Params {
		p := &out.Params[i]
		p.Bound = strings.TrimSpace(p.Endpoint) != ""
		p.ValueKind = KindFromPlaceholderName(p.Name)
		if p.Occurrences == 0 {
			p.Occurrences = 1
		}
	}

	out.Findings = signals.AnalyzeJS(sourceURL, string(js))
	// A JWT is a secret whose structure is itself the finding, so the structural
	// check runs over the values the detector just returned.
	for _, sec := range out.Secrets {
		out.Findings = append(out.Findings, signals.AnalyzeJWT(sec.Value, sourceURL)...)
	}
	return out
}

// AnalyzeJSBody runs the crawler's own extractors on a JavaScript body the crawl
// did not fetch — an archived bundle. hosts are the in-scope host names a route
// candidate may target; an empty list drops every host-qualified candidate.
// It fetches nothing and records nothing.
func AnalyzeJSBody(sourceURL string, js []byte, hosts []string, unlimited bool) JSAnalysis {
	inScope := make(map[string]*hostState, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host != "" {
			inScope[host] = &hostState{}
		}
	}
	return analyzeJSBody(sourceURL, js, inScope, unlimited)
}

func allowedByRobots(host, raw string, hosts map[string]*hostState) bool {
	st := hosts[host]
	if st == nil {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	st.mu.Lock()
	rules := append([]robotsRule(nil), st.robots...)
	st.mu.Unlock()
	best, allowed := -1, true
	for _, rule := range rules {
		if !rule.matcher.MatchString(path) {
			continue
		}
		if rule.specificity > best || rule.specificity == best && rule.allow {
			best, allowed = rule.specificity, rule.allow
		}
	}
	return allowed
}

// retryAfterFrom reads a Retry-After header into a duration. Only the delta-seconds form
// is honoured; an HTTP-date is left to the limb's own backoff, because a clock
// disagreement must not turn into an unbounded wait.
func retryAfterFrom(h http.Header) time.Duration {
	const ceiling = 10 * time.Second
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			if d := time.Duration(secs) * time.Second; d < ceiling {
				return d
			}
			return ceiling
		}
	}
	return 0
}

// fetch reads a URL and reports, as its last return value, why the body it
// returned is not the whole body ("" when it is). The caps are silent otherwise:
// a 1 MiB window on a 12 MiB bundle looks exactly like a complete 1 MiB bundle.
func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func fetch(ctx context.Context, client *http.Client, raw string, budget *byteBudget) (URLRecord, string, string, http.Header, bool, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return URLRecord{}, "", "", nil, false, ""
	}
	// The User-Agent is per host and browser-like; the transport's browser
	// profile fills Accept (inferred from the path), Accept-Language and the
	// Sec-Fetch-* headers, so a script fetch looks like a browser's subresource
	// request rather than a crawler's.
	req.Header.Set("User-Agent", signals.UserAgentForHost(hostOf(raw)))

	resp, err := client.Do(req)
	if err != nil {
		if isTimeoutErr(err) {
			log.Printf("crawl: request timed out after %v: %s", client.Timeout, raw)
		}
		return URLRecord{}, "", "", nil, false, ""
	}
	defer resp.Body.Close()
	ct := resp.Header.Get("Content-Type")
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	claim := budget.reserve(maxBodyBytes)
	if claim <= 0 {
		return URLRecord{}, "", "", nil, false, ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, claim))
	// Hand back the part of the claim the body did not use. The sign matters: adding the
	// unread remainder charged the budget roughly a megabyte per *request* instead of per
	// *byte*, so the 256 MiB ceiling was reached after ~256 fetches and every fetch after that
	// returned false in silence while the crawl carried on reporting success.
	budget.used.Add(int64(len(body)) - claim)

	// A bundle or page that filled the first window has more behind it, and the
	// constants worth having sit deep inside. Read a second window for JS/HTML,
	// bounded by maxBodyBytesJS and by the same aggregate budget.
	trunc := ""
	hasMore := func() bool {
		one := make([]byte, 1)
		n, _ := resp.Body.Read(one)
		return n > 0
	}
	extendable := isJSURL(raw) || strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "html") || bodyLooksHTML(string(body))
	firstFull := int64(len(body)) == claim
	if firstFull && claim < maxBodyBytes && hasMore() {
		trunc = fmt.Sprintf("read stopped by the aggregate body budget at %d KiB", claim>>10)
	}
	if trunc == "" && firstFull && claim == maxBodyBytes && extendable {
		extra := budget.reserve(maxBodyBytesJS - maxBodyBytes)
		if extra <= 0 {
			if hasMore() {
				trunc = "truncated at 1 MiB (aggregate body budget exhausted)"
			}
		} else {
			more, _ := io.ReadAll(io.LimitReader(resp.Body, extra))
			body = append(body, more...)
			budget.used.Add(int64(len(more)) - extra)
			if int64(len(more)) == extra && int64(len(body)) == maxBodyBytesJS && hasMore() {
				trunc = fmt.Sprintf("truncated at %d MiB (JS/HTML window)", maxBodyBytesJS>>20)
			}
		}
	}
	if trunc == "" && firstFull && claim == maxBodyBytes && !extendable && hasMore() {
		trunc = "truncated at 1 MiB (non-JS/HTML window)"
	}
	title := ""
	if strings.Contains(ct, "html") || bodyLooksHTML(string(body)) {
		if m := reTitle.FindStringSubmatch(string(body)); len(m) == 2 {
			title = strings.TrimSpace(stripTags(m[1]))
		}
	}
	final := raw
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL.String()
	}
	return URLRecord{
		Host:        hostOf(final),
		URL:         final,
		StatusCode:  resp.StatusCode,
		ContentType: ct,
		Title:       title,
		// Recorded for every fetched body, so a later run can tell a body it has already
		// analysed from one that changed behind an unchanged URL. Without it a re-crawl has no
		// way to know what is new except by URL, and a stable URL that changed underneath is
		// invisible.
		BodyHash: hex.EncodeToString(sum256(body)),
	}, string(body), ct, resp.Header, true, trunc
}

// sum256 returns the SHA-256 of a body.
func sum256(body []byte) []byte {
	sum := sha256.Sum256(body)
	return sum[:]
}

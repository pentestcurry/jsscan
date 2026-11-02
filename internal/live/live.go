// Package live decides which enumerated names are real hosts.
//
// Enumeration produces candidates. Liveness answers the next question: of those names,
// which resolve, and which speak HTTP. A name that does not resolve is not a host — CT
// remembers certificates for names that used to exist, and active scanners invent names
// that never did. This stage is what separates the two.
//
// Status meanings:
//
//   - alive:       DNS resolved and at least one of HTTP/HTTPS answered
//   - no_http:     DNS resolved, but neither HTTP nor HTTPS answered. The reason names
//     the failure class per scheme (refused, timeout, tls-error, reset) and any
//     alternative port that accepted a connection.
//   - dangling:    the name has a CNAME whose target no longer resolves. The record
//     outlived the resource it pointed at.
//   - dns_only:    no address record, but other record types (MX, TXT, NS) exist, so
//     the name is a live DNS entity with nothing to connect to
//   - dead:        every resolver agreed the name does not exist
//   - not_checked: the name was skipped (invalid, duplicate of an earlier entry, or
//     the run was cancelled before this host was reached)
package live

import (
	"context"
	"crypto/sha256"
	cryptotls "crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"jsscan/internal/dns"
	"jsscan/internal/enum"
	"jsscan/internal/netguard"
	"jsscan/internal/signals"
	"jsscan/internal/tls"
)

type Status string

const (
	StatusAlive           Status = "alive"
	StatusAliveRestricted Status = "alive_restricted"
	StatusWildcardClone   Status = "wildcard_clone"
	// StatusDangling: the name has a CNAME whose target no longer resolves. The
	// record outlived the resource it pointed at.
	StatusDangling Status = "dangling"
	// StatusDNSOnly: no address record, but other record types exist (MX, TXT, NS).
	// The name is a live DNS entity even though nothing connects to it.
	StatusDNSOnly    Status = "dns_only"
	StatusDead       Status = "dead"
	StatusNoHTTP     Status = "no_http"
	StatusNotChecked Status = "not_checked"
)

type Host struct {
	Host       string              `json:"host"`
	Status     Status              `json:"status"`
	IPs        []string            `json:"ips,omitempty"`
	Code       int                 `json:"code,omitempty"`
	Location   string              `json:"location,omitempty"`
	TLSValid   *bool               `json:"tls_valid,omitempty"`
	Reason     string              `json:"reason,omitempty"`
	ElapsedMS  int64               `json:"elapsed_ms"`
	TLSInfo    *tls.TLSInfo        `json:"tls_info,omitempty"`
	CNAME      string              `json:"cname,omitempty"`
	DNSRecords map[string][]string `json:"dns_records,omitempty"`
	TechHints  []string            `json:"tech_hints,omitempty"`
	// ECHAdvertised is true when the host's HTTPS RR carries an `ech`
	// SvcParam. It is a DNS fact, not a TLS one, and costs one DoH query.
	ECHAdvertised      bool   `json:"ech_adserved,omitempty"`
	ResponseHash       string `json:"response_hash,omitempty"`
	ContentLength      int64  `json:"content_length,omitempty"`
	OpenPorts          []int  `json:"open_ports,omitempty"`
	TakeoverProvider   string `json:"takeover_provider,omitempty"`
	TakeoverClaimable  bool   `json:"takeover_claimable,omitempty"`
	TakeoverVulnerable bool   `json:"takeover_vulnerable,omitempty"`
	Warning            string `json:"warning,omitempty"`
	// findings are the passive observations made about this host's response. They are
	// unexported because they travel on the Result, not on the host row: the store
	// persists hosts, and findings have their own table.
	findings []signals.Finding
}

type Counts struct {
	Total      int `json:"total"`
	Alive      int `json:"alive"`
	Dangling   int `json:"dangling"`
	DNSOnly    int `json:"dns_only"`
	Dead       int `json:"dead"`
	NoHTTP     int `json:"no_http"`
	NotChecked int `json:"not_checked"`
}

type Result struct {
	Domain   string   `json:"domain"`
	Hosts    []Host   `json:"hosts"`
	Counts   Counts   `json:"counts"`
	Warnings []string `json:"warnings,omitempty"`
	// Findings are the security-header, cookie and WAF observations made from the
	// probe responses. They are collected here so the runner can persist them with
	// the crawl's own findings at save time; nothing extra was requested to get them.
	Findings []signals.Finding `json:"findings,omitempty"`
}

// recordResolver is the optional half of a resolver that can answer non-address
// record types. Resolvers that do not implement it simply skip record probing.
type recordResolver interface {
	LookupMX(ctx context.Context, host string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, host string) ([]string, error)
	LookupNS(ctx context.Context, host string) ([]*net.NS, error)
}

type netResolver struct{}

func (netResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

func (netResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	cname, err := net.DefaultResolver.LookupCNAME(ctx, host)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(cname, "."), nil
}

func (netResolver) LookupMX(ctx context.Context, host string) ([]*net.MX, error) {
	return net.DefaultResolver.LookupMX(ctx, host)
}

func (netResolver) LookupTXT(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, host)
}

func (netResolver) LookupNS(ctx context.Context, host string) ([]*net.NS, error) {
	return net.DefaultResolver.LookupNS(ctx, host)
}

// serverResolver resolves through one specific DNS server, so a verdict can be
// cross-checked against a second and third opinion without a DNS library.
type serverResolver struct {
	server string
}

func (s serverResolver) resolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: defaultResolveTimeout}
			return d.DialContext(ctx, "udp", s.server)
		},
	}
}

func (s serverResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return s.resolver().LookupHost(ctx, host)
}

func (s serverResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	cname, err := s.resolver().LookupCNAME(ctx, host)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(cname, "."), nil
}

// Options controls a Check run. Zero value is usable: concurrency and timeouts get
// sensible defaults.
type Options struct {
	// Concurrency is the number of hosts probed at once. Default 64.
	Concurrency int
	// ResolveTimeout bounds one DNS lookup. Default 3s.
	ResolveTimeout time.Duration
	// ProbeTimeout bounds one HTTP(S) attempt. Default 5s.
	ProbeTimeout time.Duration
	// Resolver overrides the system DNS resolver. Tests inject a fake. It is the
	// shared dns.Resolver so this stage and the rest of the pipeline speak one
	// abstraction; live adds only the optional recordResolver half on top.
	Resolver dns.Resolver
	// Resolvers are extra DNS servers (host:port) consulted only for names the
	// primary resolver failed, so a single resolver's outage cannot mark a live
	// name dead. Empty disables cross-checking.
	Resolvers []string
	// NXDOMAINQuorum confirms a CNAME target the resolver called NXDOMAIN against
	// two independent DoH resolvers. Nil keeps the resolver's answer (tests and
	// offline runs); the runner wires dns.DoHQuorum.
	NXDOMAINQuorum dns.QuorumFunc
	// ECHLookup asks whether a host publishes an ECH config in its HTTPS RR.
	// Nil disables the lookup (tests and offline runs); the runner wires
	// dns.ECHAdvertised. Only alive hosts are asked, at most MaxECHLookups per
	// run (default maxECHLookupsPerRun).
	ECHLookup     dns.ECHFunc
	MaxECHLookups int
	// ResolveAttempts bounds retries for transient DNS failures. Default 2.
	ResolveAttempts int
	// ProbePorts are TCP ports swept when a host resolves but answers neither
	// HTTP nor HTTPS. Defaults to defaultProbePorts; Deep replaces them with a
	// wider set.
	ProbePorts []int
	// Deep swaps the default port set for the wide one. Off by default so an
	// ordinary scan keeps its speed.
	Deep bool
	// Transport overrides the HTTP transport. When nil, Check builds one tuned for
	// short-lived probes: no keep-alives across hosts, no redirects followed.
	Transport http.RoundTripper
	// Progress is called after each host finishes probing.
	Progress func(done, total int)
	// WildcardMatcher optionally filters out wildcard DNS clones.
	// When provided, hosts matching the wildcard fingerprint are marked
	// as "wildcard_clone" and excluded from downstream stages.
	WildcardMatcher *WildcardMatcher
}

// WildcardMatcher holds the fingerprint of a wildcard DNS response
// for downstream clone detection.
type WildcardMatcher struct {
	// IPs are the IP addresses returned by the wildcard DNS resolution
	IPs map[string]struct{}
	// StatusCode is the HTTP status code from probing a wildcard subdomain
	StatusCode int
	// ResponseHash is the SHA256 hash of the normalized response body
	ResponseHash string
	// ContentLength is the length of the response body
	ContentLength int64
}

const (
	defaultConcurrency     = 64
	defaultResolveTimeout  = 3 * time.Second
	defaultProbeTimeout    = 5 * time.Second
	defaultResolveAttempts = 2
	resolveRetryBackoff    = 400 * time.Millisecond
	userAgent              = "jsscan/1.0 (authorized security assessment)"
	// browserUserAgent is tried once when the plain probe times out or is reset:
	// WAFs routinely drop unknown agents, and a blocked probe looks identical to a
	// dead host.
	browserUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
	portProbeTimeout = 1500 * time.Millisecond
)

// defaultProbePorts are the common alternative service ports tried only after both
// HTTP and HTTPS failed on a name that resolved.
var defaultProbePorts = []int{8080, 8443, 8000, 3000, 9090, 4443}

// deepProbePorts is the wider sweep used with Options.Deep: common web, API and
// admin surfaces. Database ports are deliberately excluded.
var deepProbePorts = []int{
	80, 443, 3000, 3001, 4443, 5000, 5601, 6443, 7001, 7002, 8000, 8001,
	8080, 8081, 8088, 8443, 8444, 8888, 9000, 9090, 9091, 9200, 9300, 9443, 10443,
}

const (
	// sweepBudget bounds the whole port sweep for one host, so a host that drops
	// packets cannot stall the stage: it simply tests fewer ports.
	sweepBudget     = 8 * time.Second
	deepSweepBudget = 20 * time.Second
)

// Reused bool pointers so every alive HTTPS host does not allocate a fresh bool.
var (
	boolTrue  = true
	boolFalse = false
)

// Check probes hosts for DNS and HTTP(S) liveness.
//
// domain is recorded on the result for provenance; it is not used to filter hosts —
// filtering belongs to enumeration. hosts may contain duplicates and junk; both are
// handled here so a caller can pass an enum name list straight through.
func Check(ctx context.Context, domain string, hosts []string, opts Options) (*Result, error) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = defaultConcurrency
	}
	if opts.ResolveTimeout <= 0 {
		opts.ResolveTimeout = defaultResolveTimeout
	}
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = defaultProbeTimeout
	}
	if opts.Resolver == nil {
		opts.Resolver = netResolver{}
	}

	baseTransport := opts.Transport
	if baseTransport == nil {
		baseTransport = newProbeTransport()
	}
	client := &http.Client{
		// The browser profile gives every probe the header set a browser sends
		// (Accept-Language, Sec-Fetch-*, Upgrade-Insecure-Requests) on top of the
		// per-host browser User-Agent, so a probe does not look like a bare Go
		// client. It is a static profile, not a WAF-bypass mechanism.
		Transport: signals.BrowserTransport(baseTransport),
		Timeout:   opts.ProbeTimeout,
		// Capture the redirect rather than chasing it. Location is evidence; following
		// it would double the probe budget and hide where the host itself pointed.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Deduplicate while preserving first-seen order. A second copy of the same name
	// costs a full probe and adds nothing — counted in warnings, not probed again.
	seen := make(map[string]struct{}, len(hosts))
	ordered := make([]string, 0, len(hosts))
	dupes := 0
	invalid := 0
	for _, raw := range hosts {
		h := normalizeHost(raw)
		if h == "" {
			invalid++
			continue
		}
		if _, ok := seen[h]; ok {
			dupes++
			continue
		}
		seen[h] = struct{}{}
		ordered = append(ordered, h)
	}
	// Sort before probing so the result is already ordered — skips a second pass over
	// Host structs (with nested slices) after every worker finishes.
	slices.Sort(ordered)

	res := &Result{
		Domain: strings.ToLower(strings.TrimSpace(domain)),
		Hosts:  make([]Host, len(ordered)),
	}
	if dupes > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("skipped %d duplicate host name(s)", dupes))
	}
	if invalid > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("skipped %d invalid host name(s)", invalid))
	}

	if len(ordered) == 0 {
		res.Counts = Counts{Total: 0}
		return res, nil
	}

	workers := opts.Concurrency
	if workers > len(ordered) {
		workers = len(ordered)
	}

	jobs := make(chan int, workers)
	var wg sync.WaitGroup
	var cancelled atomic.Bool
	var completed atomic.Int64

	worker := func() {
		defer wg.Done()
		for i := range jobs {
			host := ordered[i]
			if ctx.Err() != nil {
				cancelled.Store(true)
				res.Hosts[i] = Host{Host: host, Status: StatusNotChecked, Reason: "cancelled"}
				continue
			}
			res.Hosts[i] = probeOne(ctx, host, opts, client)
			if opts.Progress != nil {
				opts.Progress(int(completed.Add(1)), len(ordered))
			}
		}
	}

	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go worker()
	}

enqueue:
	for i := range ordered {
		select {
		case <-ctx.Done():
			for k := i; k < len(ordered); k++ {
				res.Hosts[k] = Host{Host: ordered[k], Status: StatusNotChecked, Reason: "cancelled"}
			}
			cancelled.Store(true)
			break enqueue
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()

	if cancelled.Load() {
		if err := ctx.Err(); err != nil && !errors.Is(err, context.Canceled) {
			res.Warnings = append(res.Warnings, "run ended early: "+err.Error())
		} else {
			res.Warnings = append(res.Warnings, "run cancelled before all hosts were checked")
		}
	}

	finalise(res)
	if opts.ECHLookup != nil {
		applyECH(ctx, res.Hosts, opts.ECHLookup, opts.MaxECHLookups)
	}
	return res, nil
}

func newProbeTransport() *http.Transport {
	return &http.Transport{
		Proxy:       nil,
		DialContext: netguard.DialContext,
		// InsecureSkipVerify lets us reach hosts with expired or mismatched certs.
		// TLS validity is recorded separately from aliveness: a host serving HTTPS
		// with a bad cert is still alive.
		TLSClientConfig:       &cryptotls.Config{InsecureSkipVerify: true, MinVersion: cryptotls.VersionTLS12}, //nolint:gosec
		TLSHandshakeTimeout:   5 * time.Second,
		DisableKeepAlives:     true,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          0,
		IdleConnTimeout:       0,
		ResponseHeaderTimeout: 5 * time.Second,
		ExpectContinueTimeout: 0,
	}
}

// isTransientDNS reports whether a lookup failure is worth retrying. NXDOMAIN is a
// real answer and is not retried; timeouts and temporary failures are.
func isTransientDNS(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsTimeout || dnsErr.IsTemporary
	}
	return errors.Is(err, context.DeadlineExceeded)
}

// resolveHost resolves a name with retries, then falls back to the configured extra
// resolvers. It returns the addresses and, when there are none, the reason to record.
// A single resolver's bad minute must not be enough to call a live name dead.
func resolveHost(ctx context.Context, host string, opts Options) ([]string, string) {
	primary := opts.Resolver
	if primary == nil {
		primary = netResolver{}
	}
	attempts := opts.ResolveAttempts
	if attempts <= 0 {
		attempts = defaultResolveAttempts
	}

	reason := "no addresses"
	for i := 0; i < attempts; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, reason
			case <-time.After(resolveRetryBackoff):
			}
		}
		rctx, cancel := context.WithTimeout(ctx, opts.ResolveTimeout)
		ips, err := primary.LookupHost(rctx, host)
		cancel()
		switch {
		case err == nil && len(ips) > 0:
			return ips, ""
		case err != nil:
			reason = dnsReason(err)
			if !isTransientDNS(err) {
				i = attempts // NXDOMAIN: no point retrying
			}
		default:
			reason = "no addresses"
		}
	}

	for _, addr := range opts.Resolvers {
		rctx, cancel := context.WithTimeout(ctx, opts.ResolveTimeout)
		ips, err := serverResolver{server: addr}.LookupHost(rctx, host)
		cancel()
		if err == nil && len(ips) > 0 {
			return ips, ""
		}
	}
	return nil, reason
}

// lookupExtraRecords collects non-address records for a name that has no address.
// A name carrying MX, TXT or NS records is still a live DNS entity, which is a
// different fact from "dead" and deserves to be recorded as such.
func lookupExtraRecords(ctx context.Context, r dns.Resolver, host string, timeout time.Duration) map[string][]string {
	rr, ok := r.(recordResolver)
	if !ok {
		return nil
	}
	if timeout <= 0 {
		timeout = defaultResolveTimeout
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out := map[string][]string{}
	if mxs, err := rr.LookupMX(rctx, host); err == nil && len(mxs) > 0 {
		for _, mx := range mxs {
			out["MX"] = append(out["MX"], strings.TrimSuffix(mx.Host, "."))
		}
	}
	if txts, err := rr.LookupTXT(rctx, host); err == nil && len(txts) > 0 {
		out["TXT"] = txts
	}
	if nss, err := rr.LookupNS(rctx, host); err == nil && len(nss) > 0 {
		for _, ns := range nss {
			out["NS"] = append(out["NS"], strings.TrimSuffix(ns.Host, "."))
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// withRecord appends one record to a record map, allocating it when needed.
func withRecord(recs map[string][]string, key, value string) map[string][]string {
	if value == "" {
		return recs
	}
	if recs == nil {
		recs = map[string][]string{}
	}
	recs[key] = append(recs[key], value)
	return recs
}

// recordKeys renders the record types present, sorted, for a reason string.
func recordKeys(recs map[string][]string) string {
	keys := make([]string, 0, len(recs))
	for k := range recs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return strings.Join(keys, ",")
}

// sweepPorts TCP-connects a small set of alternative ports on one address and
// returns those that accepted. It reports the ports only; whether the service is
// HTTP is a separate question. An address is dialled rather than the name so the
// connection cannot be re-pointed by a second lookup. Budget bounds the whole sweep,
// because a host that silently drops packets would otherwise consume one timeout
// per port.
func sweepPorts(ctx context.Context, addr string, ports []int, timeout, budget time.Duration) []int {
	var open []int
	deadline := time.Now().Add(budget)
	for _, p := range ports {
		if time.Now().After(deadline) {
			break
		}
		d := net.Dialer{Timeout: timeout}
		cctx, cancel := context.WithTimeout(ctx, timeout)
		conn, err := d.DialContext(cctx, "tcp", net.JoinHostPort(addr, fmt.Sprint(p)))
		cancel()
		if err != nil {
			continue
		}
		_ = conn.Close()
		open = append(open, p)
	}
	return open
}

func probeOne(ctx context.Context, host string, opts Options, client *http.Client) Host {
	start := time.Now()
	out := Host{Host: host}

	// Resolve CNAME chain
	cname, err := resolveCNAMEChain(ctx, opts.Resolver, host)
	if err == nil && cname != "" {
		out.CNAME = cname
	}

	ips, dnsFail := resolveHost(ctx, host, opts)
	if len(ips) == 0 {
		// No address. The name can still be a live DNS entity, or a CNAME whose
		// target outlived the resource it pointed at.
		records := lookupExtraRecords(ctx, opts.Resolver, host, opts.ResolveTimeout)
		if out.CNAME != "" {
			records = withRecord(records, "CNAME", out.CNAME)
		}
		out.DNSRecords = records

		if out.CNAME != "" {
			out.Status = StatusDangling
			out.Reason = "cname target does not resolve"
			// The provider is worth recording even when the hostname cannot be claimed, so the
			// row says where the record points without claiming a takeover that is impossible.
			provider, claimable, vulnerable := CheckTakeover(ctx, out.CNAME, "", 0, opts.Resolver, opts.NXDOMAINQuorum)
			if provider != "" {
				out.TakeoverProvider = provider
				out.TakeoverClaimable = claimable
				out.TakeoverVulnerable = vulnerable
				out.Reason = "dangling cname -> " + provider
				if !claimable {
					out.Reason += " (provider hostname not claimable)"
				}
				if vulnerable {
					out.Warning = "subdomain takeover candidate: " + host + " -> " + provider
				}
			}
			out.ElapsedMS = time.Since(start).Milliseconds()
			return out
		}

		if len(records) > 0 {
			out.Status = StatusDNSOnly
			out.Reason = "no address; records present: " + recordKeys(records)
			out.ElapsedMS = time.Since(start).Milliseconds()
			return out
		}

		out.Status = StatusDead
		out.Reason = dnsFail
		out.ElapsedMS = time.Since(start).Milliseconds()
		return out
	}
	if len(ips) > 1 {
		slices.Sort(ips)
	}
	out.IPs = ips

	// Check DNS-only wildcard match: all resolved IPs are in wildcard IPs
	if opts.WildcardMatcher != nil && isWildcardDNSMatch(ips, opts.WildcardMatcher) {
		// We still need to probe HTTP to confirm, but mark for potential wildcard
		// The HTTP probe will make the final determination
	}

	// HTTPS first: most live hosts terminate TLS, and many plain-HTTP listeners only
	// redirect. Trying HTTPS once avoids a wasted HTTP round-trip on the common path.
	httpsRes := httpProbe(ctx, client, "https", host)
	if !httpsRes.ok && isRetryableProbe(httpsRes.fail) {
		// A dropped probe and a filtered User-Agent look the same from here.
		httpsRes = httpProbeAs(ctx, client, "https", host, browserUserAgent)
	}
	if hit := httpsRes; hit.ok {
		// Compute response hash and content length for wildcard matching and persistence
		hash := sha256.Sum256([]byte(hit.body))
		out.ResponseHash = hex.EncodeToString(hash[:])
		out.ContentLength = int64(len(hit.body))

		// Check HTTP wildcard match
		if opts.WildcardMatcher != nil && isWildcardHTTPMatch(hit, opts.WildcardMatcher, out.ResponseHash, out.ContentLength) {
			out.Status = StatusWildcardClone
			out.Code = hit.code
			out.Location = hit.location
			out.TLSValid = boolPtr(hit.tlsValid)
			out.Reason = "matched wildcard profile"
			out.ElapsedMS = time.Since(start).Milliseconds()
			return out
		}

		// Classify 401/403 as alive_restricted to preserve them for downstream analysis
		if hit.code == 401 || hit.code == 403 {
			out.Status = StatusAliveRestricted
		} else {
			out.Status = StatusAlive
		}
		out.Code = hit.code
		out.Location = hit.location
		out.TLSValid = boolPtr(hit.tlsValid)
		out.Reason = hit.reason

		// Perform detailed TLS analysis
		if tlsInfo, err := tls.AnalyzeTLS(ctx, host, 443); err == nil {
			out.TLSInfo = tlsInfo
		}

		// Extract technology hints from response
		out.TechHints = extractTechHints(hit.headers, hit.body, out.TLSInfo)
		// Security-header, cookie and edge-vendor observations, from the response
		// already in hand. No extra request is made to obtain them.
		pageURL := "https://" + host + "/"
		out.findings = append(out.findings, signals.AnalyzeHeaders(hit.headers, pageURL)...)
		out.findings = append(out.findings, signals.AnalyzeCookies(hit.headers, pageURL)...)
		out.findings = append(out.findings, signals.FingerprintWAF(hit.headers, host)...)

		// Check for subdomain takeover
		if provider, claimable, vulnerable := CheckTakeover(ctx, out.CNAME, hit.body, hit.code, opts.Resolver, opts.NXDOMAINQuorum); vulnerable {
			out.TakeoverProvider = provider
			out.TakeoverClaimable = claimable
			out.TakeoverVulnerable = true
			out.Reason = "potential subdomain takeover: " + provider
			if claimable {
				out.Warning = "subdomain takeover detected: " + host + " -> " + provider
			}
		}

		out.ElapsedMS = time.Since(start).Milliseconds()
		return out
	}
	httpRes := httpProbe(ctx, client, "http", host)
	if !httpRes.ok && isRetryableProbe(httpRes.fail) {
		httpRes = httpProbeAs(ctx, client, "http", host, browserUserAgent)
	}
	if hit := httpRes; hit.ok {
		// Compute response hash and content length for wildcard matching and persistence
		hash := sha256.Sum256([]byte(hit.body))
		out.ResponseHash = hex.EncodeToString(hash[:])
		out.ContentLength = int64(len(hit.body))

		// Check HTTP wildcard match
		if opts.WildcardMatcher != nil && isWildcardHTTPMatch(hit, opts.WildcardMatcher, out.ResponseHash, out.ContentLength) {
			out.Status = StatusWildcardClone
			out.Code = hit.code
			out.Location = hit.location
			out.Reason = "matched wildcard profile"
			out.ElapsedMS = time.Since(start).Milliseconds()
			return out
		}

		// Classify 401/403 as alive_restricted to preserve them for downstream analysis
		if hit.code == 401 || hit.code == 403 {
			out.Status = StatusAliveRestricted
		} else {
			out.Status = StatusAlive
		}
		out.Code = hit.code
		out.Location = hit.location
		out.Reason = hit.reason

		// Extract technology hints from response
		out.TechHints = extractTechHints(hit.headers, hit.body, nil)
		pageURL := "http://" + host + "/"
		out.findings = append(out.findings, signals.AnalyzeHeaders(hit.headers, pageURL)...)
		out.findings = append(out.findings, signals.AnalyzeCookies(hit.headers, pageURL)...)
		out.findings = append(out.findings, signals.FingerprintWAF(hit.headers, host)...)

		// Check for subdomain takeover
		if provider, claimable, vulnerable := CheckTakeover(ctx, out.CNAME, hit.body, hit.code, opts.Resolver, opts.NXDOMAINQuorum); vulnerable {
			out.TakeoverProvider = provider
			out.TakeoverClaimable = claimable
			out.TakeoverVulnerable = true
			out.Reason = "potential subdomain takeover: " + provider
			if claimable {
				out.Warning = "subdomain takeover detected: " + host + " -> " + provider
			}
		}

		out.ElapsedMS = time.Since(start).Milliseconds()
		return out
	}

	// DNS resolved but no HTTP response - check DNS-only wildcard match
	if opts.WildcardMatcher != nil && isWildcardDNSMatch(ips, opts.WildcardMatcher) {
		out.Status = StatusWildcardClone
		out.Reason = "matched wildcard profile (dns-only)"
		out.ElapsedMS = time.Since(start).Milliseconds()
		return out
	}

	// Nothing answered on 80/443. Plenty of services never listen there, so try the
	// common alternatives before writing the host off as unreachable.
	ports := opts.ProbePorts
	if len(ports) == 0 {
		ports = defaultProbePorts
		if opts.Deep {
			ports = deepProbePorts
		}
	}
	budget := sweepBudget
	if opts.Deep {
		budget = deepSweepBudget
	}
	if open := sweepPorts(ctx, ips[0], ports, portProbeTimeout, budget); len(open) > 0 {
		out.OpenPorts = open
		for _, p := range open {
			switch p {
			case 443, 8443, 4443, 9443:
				if info, err := tls.AnalyzeTLS(ctx, host, p); err == nil && out.TLSInfo == nil {
					out.TLSInfo = info
				}
			}
		}
	}

	if provider, claimable, vulnerable := CheckTakeover(ctx, out.CNAME, "", 0, opts.Resolver, opts.NXDOMAINQuorum); vulnerable {
		out.TakeoverProvider = provider
		out.TakeoverClaimable = claimable
		out.TakeoverVulnerable = true
		out.Reason = "potential subdomain takeover: " + provider
		if claimable {
			out.Warning = "subdomain takeover detected: " + host + " -> " + provider
		}
	}

	out.Status = StatusNoHTTP
	reason := fmt.Sprintf("dns ok; https=%s http=%s", schemeFail(httpsRes), schemeFail(httpRes))
	if len(out.OpenPorts) > 0 {
		reason = fmt.Sprintf("%s; open ports %v", reason, out.OpenPorts)
	}
	out.Reason = reason
	out.ElapsedMS = time.Since(start).Milliseconds()
	return out
}

// isWildcardDNSMatch checks if all resolved IPs for a host are contained
// within the wildcard profile's IP set.
func isWildcardDNSMatch(ips []string, matcher *WildcardMatcher) bool {
	if matcher == nil || len(matcher.IPs) == 0 {
		return false
	}
	for _, ip := range ips {
		if _, ok := matcher.IPs[ip]; !ok {
			return false
		}
	}
	return true
}

// isWildcardHTTPMatch checks if an HTTP response matches the wildcard profile.
// Match criteria: same status code AND (same response hash OR content length within ±2%).
func isWildcardHTTPMatch(hit httpHit, matcher *WildcardMatcher, responseHash string, contentLength int64) bool {
	if matcher == nil {
		return false
	}
	if hit.code != matcher.StatusCode {
		return false
	}
	// Exact hash match
	if matcher.ResponseHash != "" && responseHash == matcher.ResponseHash {
		return true
	}
	// Content length within ±2%
	if matcher.ContentLength > 0 && contentLength > 0 {
		diff := float64(contentLength) - float64(matcher.ContentLength)
		if diff < 0 {
			diff = -diff
		}
		threshold := float64(matcher.ContentLength) * 0.02
		if diff <= threshold {
			return true
		}
	}
	return false
}

// resolveCNAMEChain follows CNAME records and returns the final canonical name.
func resolveCNAMEChain(ctx context.Context, resolver dns.Resolver, host string) (string, error) {
	visited := make(map[string]bool)
	current := host
	for i := 0; i < 10; i++ { // Max 10 hops to prevent infinite loops
		if visited[current] {
			break
		}
		visited[current] = true

		cname, err := resolver.LookupCNAME(ctx, current)
		if err != nil {
			break
		}
		cname = strings.TrimSuffix(cname, ".")
		if cname == "" || cname == current {
			break
		}
		current = cname
	}
	if current != host {
		return current, nil
	}
	return "", nil
}

type httpHit struct {
	ok       bool
	code     int
	location string
	tlsValid bool
	reason   string
	// fail classifies a transport failure: refused, timeout, tls-error, reset or
	// error. Empty when the probe succeeded.
	fail    string
	headers http.Header
	body    string
}

// classifyProbeErr names a transport failure so "nothing is listening there" can be
// told apart from "these packets are being dropped". Refused means try another port;
// timeout usually means a firewall and is not worth chasing.
func classifyProbeErr(err error) string {
	if err == nil {
		return ""
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	}
	var recordErr cryptotls.RecordHeaderError
	if errors.As(err, &recordErr) || strings.Contains(err.Error(), "tls:") {
		return "tls-error"
	}
	return "error"
}

// schemeFail renders one probe attempt for the operator-facing reason string.
func schemeFail(h httpHit) string {
	if h.ok {
		return "ok"
	}
	if h.fail == "" {
		return "error"
	}
	return h.fail
}

// isRetryableProbe reports whether a failure is worth one retry with a different
// User-Agent. WAFs commonly drop unknown agents, which is indistinguishable from a
// dead host on the first attempt.
func isRetryableProbe(class string) bool {
	return class == "timeout" || class == "reset" || class == "error"
}

func httpProbe(ctx context.Context, client *http.Client, scheme, host string) httpHit {
	return httpProbeAs(ctx, client, scheme, host, signals.UserAgentForHost(host))
}

func httpProbeAs(ctx context.Context, client *http.Client, scheme, host, agent string) httpHit {
	u := scheme + "://" + host + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return httpHit{fail: "error"}
	}
	req.Header.Set("User-Agent", agent)
	req.Header.Set("Accept", "*/*")
	// Prefer closing so the next host does not inherit a pooled connection to a
	// different name that happened to share an IP.
	req.Close = true

	resp, err := client.Do(req)
	if err != nil {
		return httpHit{fail: classifyProbeErr(err)}
	}
	// Read limited body for tech fingerprinting. The cap is the wildcard
	// fingerprint's cap: both sides must hash the same bytes or the clone
	// filter can never match a page larger than the smaller read.
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, enum.WildcardBodyCap))
	_ = resp.Body.Close()

	body := string(bodyBytes)

	hit := httpHit{
		ok:       true,
		code:     resp.StatusCode,
		location: resp.Header.Get("Location"),
		reason:   "http " + resp.Status,
		headers:  resp.Header,
		body:     body,
	}
	if scheme == "https" {
		hit.tlsValid = tlsLeafValid(resp.TLS, host)
	}
	return hit
}

// tlsLeafValid reports whether the peer presented a chain the system trusts for host.
//
// The transport dials with InsecureSkipVerify so expired and mismatched certs still
// count as alive. Validity is a separate signal: Verify against the system roots
// (plus any intermediates the peer sent) rather than trusting hostname match alone.
func tlsLeafValid(state *cryptotls.ConnectionState, host string) bool {
	if state == nil || len(state.PeerCertificates) == 0 {
		return false
	}
	if len(state.VerifiedChains) > 0 {
		return true
	}
	opts := x509.VerifyOptions{DNSName: host}
	if len(state.PeerCertificates) > 1 {
		opts.Intermediates = x509.NewCertPool()
		for _, cert := range state.PeerCertificates[1:] {
			opts.Intermediates.AddCert(cert)
		}
	}
	_, err := state.PeerCertificates[0].Verify(opts)
	return err == nil
}

func dnsReason(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		switch {
		case dnsErr.IsNotFound:
			return "nxdomain"
		case dnsErr.IsTimeout:
			return "dns timeout"
		case dnsErr.IsTemporary:
			return "dns temporary failure"
		}
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "dns timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	default:
		return "dns error"
	}
}

func normalizeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// ASCII hostnames only need a cheap byte walk; ToLower allocates a copy even when
	// the input is already lowercase, which is the common path after enum.
	s = asciiLower(s)
	if strings.HasPrefix(s, "*.") {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	// Strip port. Bracketed IPv6 is not a useful liveness target for this stage.
	if strings.HasPrefix(s, "[") {
		return ""
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.IndexByte(s, ' ') >= 0 {
		return ""
	}
	return s
}

func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := make([]byte, len(s))
			copy(b, s)
			b[i] = c + ('a' - 'A')
			for j := i + 1; j < len(s); j++ {
				if c := b[j]; c >= 'A' && c <= 'Z' {
					b[j] = c + ('a' - 'A')
				}
			}
			return string(b)
		}
	}
	return s
}

// extractTechHints identifies technologies from HTTP response headers and body.
// Returns a slice of detected technology names (e.g., "nginx", "react", "cloudflare").
func extractTechHints(headers http.Header, body string, tlsInfo *tls.TLSInfo) []string {
	var hints []string
	seen := make(map[string]bool)

	add := func(h string) {
		h = strings.ToLower(h)
		if !seen[h] {
			seen[h] = true
			hints = append(hints, h)
		}
	}

	// Server header
	if server := headers.Get("Server"); server != "" {
		add(server)
	}

	// X-Powered-By
	if xpb := headers.Get("X-Powered-By"); xpb != "" {
		add(xpb)
	}

	// Via header (proxies/CDNs)
	if via := headers.Get("Via"); via != "" {
		add(via)
	}

	// X-Forwarded-For / X-Real-IP (proxies)
	if xff := headers.Get("X-Forwarded-For"); xff != "" {
		add("proxy")
	}

	// Cloudflare headers
	if cf := headers.Get("CF-Ray"); cf != "" {
		add("cloudflare")
	}
	if headers.Get("CF-Cache-Status") != "" {
		add("cloudflare")
	}

	// AWS headers
	if headers.Get("X-Amz-Cf-Id") != "" || headers.Get("X-Amz-Cf-Pop") != "" {
		add("aws_cloudfront")
	}
	if headers.Get("X-Amz-Request-Id") != "" {
		add("aws_s3")
	}

	// Google Cloud
	if headers.Get("X-Goog-") != "" || strings.HasPrefix(headers.Get("Server"), "Google") {
		add("google_cloud")
	}

	// Microsoft Azure
	if headers.Get("X-Ms-Request-Id") != "" || strings.HasPrefix(headers.Get("Server"), "Microsoft") {
		add("azure")
	}

	// Fastly
	if headers.Get("Fastly-Debug-Digest") != "" || strings.Contains(headers.Get("Via"), "fastly") {
		add("fastly")
	}

	// Akamai
	if strings.Contains(headers.Get("Server"), "Akamai") || headers.Get("X-Akamai-") != "" {
		add("akamai")
	}

	// Vercel / Next.js
	if headers.Get("X-Vercel-") != "" || strings.Contains(headers.Get("Server"), "Vercel") {
		add("vercel")
	}
	if strings.Contains(body, "next.js") || strings.Contains(body, "__NEXT_DATA__") {
		add("nextjs")
	}

	// Netlify
	if headers.Get("X-Nf-Request-Id") != "" || strings.Contains(headers.Get("Server"), "Netlify") {
		add("netlify")
	}

	// Heroku
	if headers.Get("X-Request-Id") != "" && strings.Contains(headers.Get("Server"), "Heroku") {
		add("heroku")
	}

	// Kong API Gateway
	if headers.Get("X-Kong-") != "" {
		add("kong")
	}

	// NGINX
	if strings.Contains(strings.ToLower(headers.Get("Server")), "nginx") {
		add("nginx")
	}

	// Apache
	if strings.Contains(strings.ToLower(headers.Get("Server")), "apache") {
		add("apache")
	}

	// IIS
	if strings.Contains(strings.ToLower(headers.Get("Server")), "iis") {
		add("iis")
	}

	// Caddy
	if strings.Contains(strings.ToLower(headers.Get("Server")), "caddy") {
		add("caddy")
	}

	// PHP
	if headers.Get("X-Powered-By") != "" && strings.Contains(strings.ToLower(headers.Get("X-Powered-By")), "php") {
		add("php")
	}

	// Python frameworks
	if strings.Contains(strings.ToLower(headers.Get("Server")), "gunicorn") ||
		strings.Contains(strings.ToLower(headers.Get("Server")), "uvicorn") {
		add("python")
	}

	// Node.js
	if strings.Contains(strings.ToLower(headers.Get("Server")), "express") ||
		strings.Contains(strings.ToLower(headers.Get("Server")), "node") {
		add("nodejs")
	}

	// React / Vue / Angular from body
	lowerBody := strings.ToLower(body)
	if strings.Contains(lowerBody, "react") || strings.Contains(lowerBody, "__react") {
		add("react")
	}
	if strings.Contains(lowerBody, "vue") || strings.Contains(lowerBody, "__vue") {
		add("vue")
	}
	if strings.Contains(lowerBody, "ng-") || strings.Contains(lowerBody, "angular") {
		add("angular")
	}

	// Webpack
	if strings.Contains(lowerBody, "webpack") {
		add("webpack")
	}

	// TLS-based hints
	if tlsInfo != nil && len(tlsInfo.Certificates) > 0 {
		for _, cert := range tlsInfo.Certificates {
			for _, dnsName := range cert.DNSNames {
				if strings.Contains(dnsName, "cloudfront") {
					add("aws_cloudfront")
				}
				if strings.Contains(dnsName, "herokuapp") {
					add("heroku")
				}
				if strings.Contains(dnsName, "netlify") {
					add("netlify")
				}
				if strings.Contains(dnsName, "vercel") {
					add("vercel")
				}
			}
			if strings.Contains(cert.Issuer, "Let's Encrypt") {
				add("letsencrypt")
			}
			if strings.Contains(cert.Issuer, "DigiCert") {
				add("digicert")
			}
		}
	}

	return hints
}

func finalise(res *Result) {
	var c Counts
	c.Total = len(res.Hosts)
	for i := range res.Hosts {
		switch res.Hosts[i].Status {
		case StatusAlive:
			c.Alive++
		case StatusDangling:
			c.Dangling++
		case StatusDNSOnly:
			c.DNSOnly++
		case StatusDead:
			c.Dead++
		case StatusNoHTTP:
			c.NoHTTP++
		case StatusNotChecked:
			c.NotChecked++
		}
		if res.Hosts[i].Warning != "" {
			res.Warnings = append(res.Warnings, res.Hosts[i].Warning)
		}
		// Lift each host's passive findings onto the result; the host row itself is
		// persisted elsewhere and has no column for them.
		if len(res.Hosts[i].findings) > 0 {
			res.Findings = append(res.Findings, res.Hosts[i].findings...)
		}
	}
	res.Counts = c
	slices.Sort(res.Warnings)
}

func boolPtr(v bool) *bool {
	if v {
		return &boolTrue
	}
	return &boolFalse
}

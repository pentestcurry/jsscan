package vdp

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// LookupOptions configures Lookup. The zero value checks only the target's
// security.txt; platform matching needs DumpsDir, the own-site probe needs
// Probe.
type LookupOptions struct {
	// HTTP is the client used for every discovery fetch. nil means
	// http.DefaultClient.
	HTTP *http.Client

	// DumpsDir is the directory holding the cached platform scope dumps.
	// Empty skips platform matching entirely and the record says so.
	DumpsDir string

	// DumpsTTL is how old a cached dump may be before Lookup attempts a
	// refresh. Zero means 6 hours.
	DumpsTTL time.Duration

	// Probe enables the bounded own-site disclosure probe. It runs only when
	// the other layers came up empty (no fetched policy document, no
	// platform-hosted programme covering the domain).
	Probe bool

	// PolicyFetchCap bounds how many policy documents Lookup fetches, in
	// priority order (security.txt policy, registry, platform pages). Zero
	// means 3. Every skipped URL is noted.
	PolicyFetchCap int
}

const (
	defaultDumpsTTL       = 6 * time.Hour
	defaultPolicyFetchCap = 3
	// probeRawCap bounds the total probe body bytes kept in the record; pages
	// past the budget keep their URL and status with a note that the body was
	// omitted.
	probeRawCap = 2 << 20
)

// Lookup discovers what authorises a scan of domain: the target's own
// security.txt (and the policy page it names), the platform scope dumps plus
// the disclose.io registry, and — only when nothing else was found — a
// bounded own-site probe for a self-hosted disclosure page. It always returns
// a record; "no programme found" and "discovery was blocked" are distinct,
// recorded outcomes (see Record.Verdict).
func Lookup(ctx context.Context, domain string, opts LookupOptions) *Record {
	hc := opts.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	rec := &Record{FetchedAt: time.Now()}
	domain = normalizeHost(domain)
	rec.Domain = domain
	if domain == "" {
		rec.Note("empty domain — nothing to look up")
		return rec
	}

	// Layer 1: the target's own security.txt.
	st, err := FetchSecurityTxt(ctx, hc, domain)
	if err != nil {
		rec.SecurityTxtError = err.Error()
		rec.Note("security.txt: " + err.Error())
	} else if st != nil {
		rec.SecurityTxt = st
		if exp, perr := time.Parse(time.RFC3339, st.Expires); st.Expires != "" && perr == nil && time.Now().After(exp) {
			rec.Note("security.txt expired on " + exp.UTC().Format("2006-01-02"))
		}
	}

	// Layer 2: platform scope dumps + disclose.io registry.
	if opts.DumpsDir != "" {
		ttl := opts.DumpsTTL
		if ttl <= 0 {
			ttl = defaultDumpsTTL
		}
		ensured, eerr := EnsureDumps(ctx, hc, opts.DumpsDir, ttl)
		if eerr != nil {
			rec.Note("platform dumps: " + eerr.Error())
		}
		programs, status := LoadMatches(opts.DumpsDir, domain)
		rec.Programs = programs
		refresh := map[string]string{}
		for _, s := range ensured {
			if s.Error != "" {
				refresh[s.Platform] = s.Error
			}
		}
		for i := range status {
			if status[i].Error == "" {
				if e, ok := refresh[status[i].Platform]; ok {
					status[i].Error = e
				}
			}
		}
		rec.Datasets = status
	} else {
		rec.Note("platform dumps not configured — platform programmes were not checked")
	}

	// Policy documents: security.txt first, then the registry, then platform
	// programme pages, strongest relation first.
	type cand struct {
		url, source string
		rank        int
	}
	var cands []cand
	seen := map[string]bool{}
	add := func(u, source string, rank int) {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		cands = append(cands, cand{u, source, rank})
	}
	if st := rec.SecurityTxt; st != nil {
		add(st.Policy, "security.txt", 100)
	}
	for _, p := range rec.Programs {
		if !p.InScopeMatch() {
			continue
		}
		if p.Platform == "disclose.io" {
			add(p.URL, "disclose.io", 90)
			continue
		}
		add(p.URL, p.Platform, platformRelationRank(p))
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].rank != cands[j].rank {
			return cands[i].rank > cands[j].rank
		}
		return cands[i].source < cands[j].source
	})
	capN := opts.PolicyFetchCap
	if capN <= 0 {
		capN = defaultPolicyFetchCap
	}
	for i, c := range cands {
		if i >= capN {
			rec.Note(fmt.Sprintf("policy fetch cap (%d) reached; not fetched: %s", capN, c.url))
			continue
		}
		pp := FetchPolicyPage(ctx, hc, c.url)
		pp.Source = c.source
		rec.PolicyPages = append(rec.PolicyPages, pp)
		// A page that advertises its own markdown rendition gets that form
		// stored too: same document, the shape its operator offers to agents.
		if md := alternateMarkdownURL(pp.URL, pp.Raw); md != "" && md != pp.URL {
			mpp := FetchPolicyPage(ctx, hc, md)
			mpp.Source = c.source + " (markdown)"
			rec.PolicyPages = append(rec.PolicyPages, mpp)
		}
	}

	// Layer 3: own-site probe, only when still nothing found.
	if opts.Probe {
		switch {
		case hasPolicyBody(rec):
			// A policy document was already read; the probe would add noise.
		case hasPlatformCoverage(rec):
			// A platform-hosted programme covers the domain; the probe adds little.
		default:
			hits := ProbePaths(ctx, hc, "https://"+domain, DisclosurePaths)
			rec.Probe = capProbeRaw(hits)
			served := 0
			for _, h := range rec.Probe {
				if h.Status == http.StatusOK {
					served++
				}
			}
			rec.Note(fmt.Sprintf("own-site probe ran: %d of %d candidate paths served", served, len(DisclosurePaths)))
		}
	}

	return rec
}

// platformRelationRank ranks a programme's strongest in-scope relation to the
// queried domain (exact over wildcard over parent over child) so the most
// specific programme's page is fetched first.
func platformRelationRank(p Program) int {
	r := 1
	for _, m := range p.Matched {
		if m.Kind != "out-of-scope" && relateRank[m.Kind] > r {
			r = relateRank[m.Kind]
		}
	}
	return r
}

// hasPolicyBody reports whether any policy document was served with a body.
func hasPolicyBody(r *Record) bool {
	for _, pp := range r.PolicyPages {
		if pp.Status == http.StatusOK && pp.Raw != "" {
			return true
		}
	}
	return false
}

// hasPlatformCoverage reports whether a platform-hosted programme (not merely
// a registry association) claims the domain. disclose.io entries point at
// policies, they are not hosted programmes, so they do not suppress the probe.
func hasPlatformCoverage(r *Record) bool {
	for _, p := range r.Programs {
		if p.Platform != "disclose.io" && p.InScopeMatch() {
			return true
		}
	}
	return false
}

// capProbeRaw keeps served bodies within probeRawCap total; pages past the
// budget keep their URL and status with a note that the body was omitted.
func capProbeRaw(hits []PathHit) []PathHit {
	budget := probeRawCap
	for i := range hits {
		if hits[i].Raw == "" {
			continue
		}
		if len(hits[i].Raw) <= budget {
			budget -= len(hits[i].Raw)
			continue
		}
		hits[i].Note = strings.TrimSpace(hits[i].Note + " body omitted (record cap)")
		hits[i].Raw = ""
	}
	return hits
}

package enum

import (
	"context"
	"sync"
	"time"

	"jsscan/internal/dns"
)

// ResolveReport records what the resolution pass found.
//
// The measurement is the point. "Confirmed" counts the sources that agreed on
// a name, not the hosts that exist — and a corroborated fabrication looks
// exactly like a corroborated host. A name that resolves is a host; a name
// that does not is either a fabrication or a host that is gone, and the two
// are worth telling apart.
//
// Nothing is dropped here. A name that does not resolve is not a fabrication
// on its own, and the live stage still probes it: "this name is dead" is
// evidence too.
type ResolveReport struct {
	// Names is how many names were considered.
	Names int `json:"names"`
	// Resolved is how many of them have an address.
	Resolved int `json:"resolved"`
	// Unresolved is how many the resolver proved do not exist.
	Unresolved int `json:"unresolved"`
	// Unverified is how many were left unanswered: a timeout or a resolver
	// failure, which is not proof of absence.
	Unverified int `json:"unverified,omitempty"`
	// LookedUp is how many names were actually resolved (the budget may
	// have run out).
	LookedUp int `json:"looked_up,omitempty"`
	// SourceResolves counts, per source, the names it reported that resolve.
	// A source whose names all resolve is a source to trust.
	SourceResolves map[string]int `json:"source_resolves,omitempty"`
	// SourceTotals counts, per source, the names it reported in total.
	SourceTotals map[string]int `json:"source_totals,omitempty"`
}

// ResolveNames resolves every name and reports how many of them exist.
//
// It never drops: the report is the deliverable. The lookups are cheap (DNS
// only, no HTTP) but not free, so a budget bounds them and the names past it
// are counted as unverified rather than as absent.
func ResolveNames(ctx context.Context, names []Name, r Resolver, opt FilterOptions) ResolveReport {
	report := ResolveReport{Names: len(names)}
	if len(names) == 0 {
		return report
	}
	if r == nil {
		r = dns.NetResolver{}
	}
	timeout := opt.LookupTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	limit := opt.MaxLookups
	if limit <= 0 {
		limit = 5000
	}
	if limit > len(names) {
		limit = len(names)
	}

	// 8 lookups at a time: enough to be quick, few enough to stay polite to
	// the resolver.
	const workers = 8
	results := make([]int, limit) // 0 = no answer, 1 = resolves, 2 = absent, 3 = unknown
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for i := 0; i < limit; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			lctx, cancel := context.WithTimeout(ctx, timeout)
			addrs, err := r.LookupHost(lctx, names[i].Name)
			cancel()
			switch {
			case err == nil && len(addrs) > 0:
				results[i] = 1
			case isAuthoritativeAbsent(err):
				results[i] = 2
			default:
				results[i] = 3
			}
		}(i)
	}
	wg.Wait()
	report.LookedUp = limit

	resolved := make([]bool, limit)
	for i, v := range results {
		switch v {
		case 1:
			report.Resolved++
			resolved[i] = true
		case 2:
			report.Unresolved++
		case 3:
			report.Unverified++
		}
	}
	report.Unverified += len(names) - limit

	// Attribute the resolutions to the sources that reported the name: a
	// source whose names resolve is a source to trust, and one whose names do
	// not is a source to check.
	report.SourceResolves = make(map[string]int)
	report.SourceTotals = make(map[string]int)
	for i, n := range names {
		for _, s := range n.Sources {
			report.SourceTotals[s]++
			if i < limit && resolved[i] {
				report.SourceResolves[s]++
			}
		}
	}
	return report
}

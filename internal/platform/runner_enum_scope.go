package platform

import (
	"context"
	"strings"
)

// withTargetHost makes sure the host the operator named is in the probe list.
//
// The enumeration drops the bare domain on purpose — the apex is not a
// subdomain — but the scan's own target is the one host that is in scope by
// definition. Without this, no scan ever probed its own target: across every
// upstox.com scan in the estate, upstox.com has zero host rows and zero URL
// rows while www.upstox.com has both.
//
// The scope filter never excludes the apex (vdp.HostScope.excludes returns
// false for the domain itself), so this host is always probed. A subdomain
// target keeps its own host: the operator named that host, not its apex.
func withTargetHost(domain string, hostList []string) []string {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if domain == "" {
		return hostList
	}
	for _, h := range hostList {
		if strings.EqualFold(strings.TrimSpace(h), domain) {
			return hostList
		}
	}
	return append([]string{domain}, hostList...)
}

// enumScopeCounts recomputes the enumeration's quality counts for the names
// the scan actually probed.
//
// The enumeration runs before the scope is known, so its own summary describes
// what the sources produced, not what the scan did: on upstox.com, 161 of 300
// names were excluded before a single request went out, and the summary still
// read "300 unique, 158 confirmed". These counts say what was in scope, and
// how well corroborated the in-scope names are — the numbers an operator can
// act on.
//
// The corroboration rule matches the enumeration's own: a name one source
// found is sole, anything more is confirmed.
func enumScopeCounts(names []NameRow, inScopeHosts []string) map[string]int {
	inScope := make(map[string]struct{}, len(inScopeHosts))
	for _, h := range inScopeHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		inScope[h] = struct{}{}
	}
	counts := map[string]int{
		"in_scope":           0,
		"out_of_scope":       0,
		"confirmed_in_scope": 0,
		"sole_in_scope":      0,
	}
	for _, n := range names {
		if _, ok := inScope[strings.ToLower(strings.TrimSpace(n.Name))]; !ok {
			counts["out_of_scope"]++
			continue
		}
		counts["in_scope"]++
		if len(n.Sources) == 1 {
			counts["sole_in_scope"]++
			continue
		}
		counts["confirmed_in_scope"]++
	}
	return counts
}

// enumNameTally is the enumeration's quality figures, recomputed over the
// names the scan actually holds.
type enumNameTally struct {
	// Counts are the estate-level figures: unique, confirmed, sole.
	Counts map[string]int
	// Names attributes the estate's names back to their sources.
	Names map[string]int
	// Sole counts, per source, the names no other source reported.
	Sole map[string]int
}

// tallyEnumNames recomputes the name-level counters and the per-source
// attribution over the names the scan holds.
//
// The corroboration counts are about the estate, so they have to describe one
// estate. A rescan merges two runs' names, and summing the counters would
// describe two estates at once: "307 confirmed of 301 unique names" is not a
// number. The same goes for the per-source attribution: it has to be
// recomputed over the same names, or the estate says "2 names are
// uncorroborated" while a source claims it supplied 197.
//
// The rule matches the enumeration's own: a name one source found is sole,
// anything more is confirmed.
func tallyEnumNames(names []NameRow) enumNameTally {
	tally := enumNameTally{
		Counts: map[string]int{
			"unique":    len(names),
			"confirmed": 0,
			"sole":      0,
		},
		Names: map[string]int{},
		Sole:  map[string]int{},
	}
	for _, n := range names {
		for _, src := range n.Sources {
			tally.Names[src]++
		}
		if len(n.Sources) == 1 {
			tally.Counts["sole"]++
			tally.Sole[n.Sources[0]]++
			continue
		}
		tally.Counts["confirmed"]++
	}
	return tally
}

// noteEnumScope records the scope-aware half of the enumeration summary.
//
// It reads and writes the summary alone: the full summary read runs the URL
// backfill, which is far too much work for four counters.
//
// It also recomputes the name-level counters and the per-source attribution,
// because they are about the same estate the scope counters describe: after a
// rescan the stored names are the union of two runs, and the summary has to
// speak about that one estate. The counters that are measurements rather than
// counts — the resolution pass and the sources' wall time — stay as the
// latest run reported them.
func (r *Runner) noteEnumScope(id string, inScopeHosts []string) {
	summary, err := r.Store.EnumSummary(id)
	if err != nil || summary == nil {
		return
	}
	names, err := r.Store.loadNames(context.Background(), id)
	if err != nil || len(names) == 0 {
		return
	}
	counts := enumScopeCounts(names, inScopeHosts)
	tally := tallyEnumNames(names)
	for k, v := range tally.Counts {
		counts[k] = v
	}
	if summary.Counts == nil {
		summary.Counts = map[string]int{}
	}
	for k, v := range counts {
		summary.Counts[k] = v
	}
	summary.SourceNameCounts = tally.Names
	summary.SourceSoleCounts = tally.Sole
	_ = r.Store.UpdateEnumSummary(id, *summary)
}

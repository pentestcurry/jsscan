// Package enum implements subdomain discovery for a single root domain.
//
// It answers one question — "what subdomains exist for this domain" — and nothing else.
// It does not fetch hosts, decide liveness, or judge scope. Those are separate stages that
// consume this output.
//
// Two invariants shape the design, both learned from watching the previous implementation
// produce confidently wrong numbers:
//
//  1. Every name carries the source that produced it. Six tools disagreeing about a host is
//     evidence; one tool emitting noise looks identical to that from the outside.
//
//  2. Anything a source drops, fails, or is refused for is counted. A partial result that
//     looks complete is worse than an error, because nobody goes looking for the difference.
package enum

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"jsscan/internal/dns"
)

// sourceTimeout bounds one source's collection. External tools
// (passive amass aggregates dozens of APIs) and blackholed
// networks can otherwise stall a single collector long after
// every other source finished, parking the whole enumeration
// stage. A timed-out source is recorded as an error for that
// source — the scan continues without it.
const sourceTimeout = 3 * time.Minute

// Resolver abstracts DNS so tests never touch the network.
type Resolver = dns.Resolver

var NetResolver = dns.NetResolver{}

// Source is one collector of candidate names.
//
// Sources report; they do not decide. A source that returns a name the target does not
// have is a fact about that source, recorded as such.
type Source interface {
	// Name identifies this source in the output's provenance.
	Name() string
	// ResolvesLiveDNS reports whether this source's names come from resolving names
	// against the target's DNS right now.
	//
	// This — not whether a source "generates" names — is what the wildcard stop keys on.
	// A catch-all answers every query, so any source that resolves live DNS inherits its
	// fabrications. That covers a wordlist sweep, and also a third party running their own
	// scanner from their own infrastructure: their resolver hits the same catch-all ours does.
	//
	// Certificate Transparency does not resolve live DNS. It reads certificates that were
	// genuinely issued for names that genuinely existed, so it survives a wildcard stop and
	// stays useful.
	ResolvesLiveDNS() bool
	// Collect returns raw, unnormalised records.
	Collect(ctx context.Context, domain string) ([]string, error)
}

// Attributed is implemented by a source that can name its own upstream data source.
//
// subfinder aggregates fifty-odd sources behind one binary and labels each result with which
// one produced it. Discarding that label is how 20,750 fabricated names once passed through
// unnoticed: the breakdown existed in the tool's output and we threw it away.
type Attributed interface {
	UpstreamCounts() map[string]int
}

// Result is the discovery output.
type Result struct {
	Domain string `json:"domain"`
	// Wildcarded is true when the domain has a catch-all DNS record. When true, sources
	// that resolve live DNS did not run — see SkippedSources.
	Wildcarded bool `json:"wildcarded"`
	// WildcardProfile captures the fingerprint of the wildcard DNS response
	// for downstream filtering of wildcard clones.
	WildcardProfile *WildcardProfile `json:"wildcard_profile,omitempty"`
	// Names are the deduplicated, normalised candidates.
	Names []Name `json:"names"`
	// WildcardPatterns are patterns sources reported, e.g. "*.example.com". These are never
	// hosts and are kept out of Names so nothing downstream tries to connect to one.
	WildcardPatterns []string `json:"wildcard_patterns,omitempty"`
	Counts           Counts   `json:"counts"`
	// SourceCounts and UpstreamCounts record what each collector returned.
	SourceCounts   map[string]int `json:"source_counts,omitempty"`
	UpstreamCounts map[string]int `json:"upstream_counts,omitempty"`
	// SourceNameCounts records how many final names each source contributed.
	// SourceSoleCounts records how many of those no other source confirmed.
	//
	// These are the numbers that describe a run's quality. Record counts do
	// not: a source can return five thousand records for a single name and
	// contribute nothing, while a source that found every name in the estate
	// may hold a fraction of the records.
	SourceNameCounts map[string]int `json:"source_name_counts,omitempty"`
	SourceSoleCounts map[string]int `json:"source_sole_counts,omitempty"`
	// SourceDurations records how long each source took, in milliseconds. A
	// source that burns the stage's wall clock for a handful of names is a
	// fact the operator needs, and the record counts cannot show it.
	SourceDurations map[string]int `json:"source_durations,omitempty"`
	// Resolution records how many of the discovered names exist. "Confirmed"
	// counts the sources that agreed, not the hosts that exist — a
	// corroborated fabrication looks exactly like a corroborated host.
	Resolution *ResolveReport `json:"resolution,omitempty"`
	// Dropped records the candidates the DNS check removed, and why.
	Dropped FilterReport `json:"dropped"`
	// Warnings are conditions that do not stop the run but that a reader must not miss.
	Warnings []string `json:"warnings,omitempty"`
	// SourceErrors and SkippedSources make a partial run visibly partial.
	SourceErrors   []SourceError `json:"source_errors,omitempty"`
	SkippedSources []Skip        `json:"skipped_sources,omitempty"`
}

// Name is one candidate and the sources that found it.
type Name struct {
	Name    string   `json:"name"`
	Sources []string `json:"sources"`
	// LowConfidence marks a surviving name a flood family produced: exactly one
	// source reported it inside a family whose drop rate proves the source was
	// generating names rather than finding them. The name is kept — the flag is
	// evidence for the store, which skips it, not a deletion here.
	LowConfidence bool `json:"low_confidence,omitempty"`
}

// Counts states what was dropped, so the unique figure can be read in context.
type Counts struct {
	// Collected is raw records before normalisation and dedupe.
	Collected int `json:"collected"`
	// Unique is distinct normalised names. Lower than Collected whenever sources returned
	// the same host in different formats, which is the normal case.
	Unique int `json:"unique"`
	// ExcludedAsWildcard counts pattern records, which are not hosts.
	ExcludedAsWildcard int `json:"excluded_as_wildcard"`
	// ExcludedAsApex counts records naming the bare domain, which is not a subdomain.
	ExcludedAsApex int `json:"excluded_as_apex"`
	// ExcludedOutOfDomain counts records naming a host under some other domain. Kept
	// separate from apex because it means something different: a source returning another
	// organisation's hostname is a fact about the source, not about our target.
	ExcludedOutOfDomain int `json:"excluded_out_of_domain"`
	// Confirmed counts names two or more sources agreed on. Sole counts names
	// exactly one source found. Together they say how much of the result is
	// corroborated, which is the only quality signal that survives a source
	// that pads its output.
	Confirmed int `json:"confirmed"`
	Sole      int `json:"sole"`
	// DroppedUnresolvable counts candidates removed because DNS proved the
	// name does not exist.
	DroppedUnresolvable int `json:"dropped_unresolvable"`
}

type SourceError struct {
	Source string `json:"source"`
	Err    string `json:"error"`
}

type Skip struct {
	Source string `json:"source"`
	Reason string `json:"reason"`
}

// Discover runs the sequence: wildcard probe, then every source, then merge.
//
// When the domain is wildcarded, sources that resolve live DNS are skipped rather than run.
// This is a stop, not a warning. A catch-all makes active enumeration produce fabrications
// that no later stage can distinguish from real hosts.
//
// Runnable sources collect concurrently. Wall time is dominated by the slowest source, not
// the sum — crt.sh and certspotter overlapping by tens of seconds was the usual case. Merge
// stays single-threaded and in source order so provenance and counts stay deterministic.
func Discover(ctx context.Context, domain string, sources []Source, r Resolver) (*Result, error) {
	return DiscoverWithProgress(ctx, domain, sources, r, nil)
}

// DiscoverOptions tunes the enumeration run. Unlimited removes the per-source
// timeout: a scan that chose coverage keeps waiting where a normal scan would cut
// a slow source off after sourceTimeout.
type DiscoverOptions struct {
	Unlimited bool
	// KeepUnresolvable keeps candidate names that carry a numeric label when
	// DNS proves they do not exist. Unlimited sets it: a run that asked for
	// coverage over ceilings keeps what a bounded run would drop.
	KeepUnresolvable bool
}

// DiscoverWithProgress reports source completion as the concurrent collectors finish.
func DiscoverWithProgress(ctx context.Context, domain string, sources []Source, r Resolver, progress func(done, total int, source string)) (*Result, error) {
	return DiscoverWithProgressOpts(ctx, domain, sources, r, progress, DiscoverOptions{})
}

// DiscoverWithProgressOpts is DiscoverWithProgress with an options struct.
func DiscoverWithProgressOpts(ctx context.Context, domain string, sources []Source, r Resolver, progress func(done, total int, source string), opts DiscoverOptions) (*Result, error) {
	d := NormalizeDomain(domain)
	if d == "" {
		return nil, fmt.Errorf("enum: %q is not a valid domain", domain)
	}
	if r == nil {
		r = dns.NetResolver{}
	}

	res := &Result{Domain: d}

	wild, err := WildcardProbe(ctx, d, r)
	if err != nil {
		// A failed probe is not a negative probe. Treating it as "not wildcarded" would let
		// enumeration proceed without the guard that makes its output trustworthy.
		return nil, fmt.Errorf("wildcard probe: %w", err)
	}
	res.Wildcarded = wild

	// Capture wildcard profile for downstream filtering
	if wild {
		profile, err := WildcardProbeProfile(ctx, d, r)
		if err != nil {
			// Profile capture failed but wildcard detection succeeded; log and continue
			res.Warnings = append(res.Warnings, fmt.Sprintf("wildcard profile capture failed: %v", err))
		} else {
			res.WildcardProfile = profile
		}
	}

	type collected struct {
		name      string
		raw       []string
		err       error
		upstreams map[string]int
		// durationMS is how long the source took, in milliseconds.
		durationMS int
	}

	runnable := make([]Source, 0, len(sources))
	for _, src := range sources {
		if wild && src.ResolvesLiveDNS() {
			res.SkippedSources = append(res.SkippedSources, Skip{
				Source: src.Name(),
				Reason: "domain has a catch-all DNS record; this source resolves names " +
					"against live DNS and would return fabrications",
			})
			continue
		}
		runnable = append(runnable, src)
	}

	out := make([]collected, len(runnable))
	completed := 0
	var progressMu sync.Mutex
	var wg sync.WaitGroup
	for i, src := range runnable {
		wg.Add(1)
		go func(i int, src Source) {
			defer wg.Done()
			c := collected{name: src.Name()}
			started := time.Now()
			// A normal scan cuts a slow source off after sourceTimeout; an unlimited
			// scan inherits the run timeout instead of paying the per-source cap.
			if opts.Unlimited {
				c.raw, c.err = src.Collect(ctx, d)
			} else {
				srcCtx, cancel := context.WithTimeout(ctx, sourceTimeout)
				c.raw, c.err = src.Collect(srcCtx, d)
				cancel()
				if srcCtx.Err() == context.DeadlineExceeded && c.err != nil {
					c.err = fmt.Errorf("timed out after %s", sourceTimeout)
				}
			}
			// How long the source took: a source that burns the stage's wall
			// clock for a handful of names is a fact the operator needs.
			c.durationMS = int(time.Since(started).Milliseconds())
			if c.err == nil {
				if att, ok := src.(Attributed); ok {
					c.upstreams = att.UpstreamCounts()
				}
			}
			out[i] = c
			if progress != nil {
				progressMu.Lock()
				completed++
				progress(completed, len(runnable), src.Name())
				progressMu.Unlock()
			}
		}(i, src)
	}
	wg.Wait()

	// Name index, built here and threaded through every merge. See merge.
	idx := make(map[string]int, 4096)
	for _, c := range out {
		if c.durationMS > 0 {
			if res.SourceDurations == nil {
				res.SourceDurations = make(map[string]int, len(out))
			}
			res.SourceDurations[c.name] = c.durationMS
		}
		if c.err != nil {
			res.SourceErrors = append(res.SourceErrors, SourceError{Source: c.name, Err: c.err.Error()})
			continue
		}
		merge(res, idx, c.name, c.raw, d)
		for up, n := range c.upstreams {
			if res.UpstreamCounts == nil {
				res.UpstreamCounts = make(map[string]int, len(c.upstreams))
			}
			res.UpstreamCounts[c.name+"/"+up] += n
		}
	}

	// A candidate that DNS proves does not exist cannot become a live host, so
	// it is removed before the live stage spends a probe on it. Absence has to
	// be proved: a timeout keeps the name.
	if !opts.KeepUnresolvable && !opts.Unlimited {
		kept, dropped := FilterUnresolvable(ctx, res.Names, r, FilterOptions{MaxLookups: 5000})
		if dropped.Dropped > 0 || dropped.Unverified > 0 {
			res.Names = kept
			res.Dropped = dropped
			markLowConfidence(res.Names, dropped)
			res.Warnings = append(res.Warnings, droppedWarning(dropped))
		}
	}

	// How many of the names actually exist. The corroboration counts say how
	// many sources agreed, which is not the same thing: a corroborated
	// fabrication looks exactly like a corroborated host. Nothing is dropped
	// here — the live stage still probes the names that do not resolve,
	// because "this name is dead" is evidence too.
	resolution := ResolveNames(ctx, res.Names, r, FilterOptions{MaxLookups: 5000})
	res.Resolution = &resolution

	finalise(res)
	warn(res)
	return res, nil
}

// droppedWarning says what the DNS check removed, and names the largest
// family so a reader can see the shape of the noise rather than a bare count.
func droppedWarning(report FilterReport) string {
	if report.Dropped == 0 {
		return ""
	}
	msg := fmt.Sprintf("dropped %d candidate name(s) that carry a numeric label and do not exist in DNS", report.Dropped)
	if len(report.Families) > 0 {
		big := report.Families[0]
		msg += fmt.Sprintf("; the largest family was %s (%d names)", big.Template, big.Dropped)
	}
	if report.Unverified > 0 {
		msg += fmt.Sprintf("; %d candidate(s) were left unverified because the DNS lookup budget ran out", report.Unverified)
	}
	return msg
}

// merge folds one source's raw records in, normalising as it goes.
//
// idx is the name→position index, built once and shared across every source. Without it
// each insert scans the accumulated slice, making a run quadratic: 20,000 records — a
// realistic figure, since subfinder has returned that many for one domain — cost 548ms
// alone, and 1.6s once two more sources reported the same names. The index makes every
// insert O(1), which is the difference between this being fast and being the slowest part
// of the run.
func merge(res *Result, idx map[string]int, source string, raw []string, domain string) {
	if res.SourceCounts == nil {
		res.SourceCounts = make(map[string]int)
	}
	res.SourceCounts[source] += len(raw)

	// Reserve once for the common case where most records become unique names. Grows are
	// cheap amortized; starting from zero forced ~14 reallocations on a 20k subfinder dump.
	if cap(res.Names) == 0 && len(raw) > 0 {
		res.Names = make([]Name, 0, len(raw))
	}

	for _, r := range raw {
		res.Counts.Collected++

		if IsWildcardRecord(r) {
			res.Counts.ExcludedAsWildcard++
			if p := NormalizeDomain(strings.TrimPrefix(strings.TrimSpace(r), "*.")); p != "" {
				res.WildcardPatterns = appendUnique(res.WildcardPatterns, "*."+p)
			}
			continue
		}
		n, _, ok := NormalizeSubdomain(r)
		if !ok {
			continue
		}
		if !underDomain(n, domain) {
			res.Counts.ExcludedOutOfDomain++
			continue
		}
		if n == domain {
			res.Counts.ExcludedAsApex++
			continue
		}
		if i, seen := idx[n]; seen {
			res.Names[i].Sources = appendUnique(res.Names[i].Sources, source)
			continue
		}
		idx[n] = len(res.Names)
		// Cap 4: a name rarely comes from more than a handful of sources. Pre-sizing
		// stops appendUnique from reallocating on every subsequent source that agrees.
		srcs := make([]string, 1, 4)
		srcs[0] = source
		res.Names = append(res.Names, Name{Name: n, Sources: srcs})
	}
}

func finalise(res *Result) {
	slices.SortFunc(res.Names, func(a, b Name) int {
		return strings.Compare(a.Name, b.Name)
	})
	for i := range res.Names {
		slices.Sort(res.Names[i].Sources)
	}
	slices.Sort(res.WildcardPatterns)
	slices.Sort(res.Warnings)
	res.Counts.Unique = len(res.Names)
	res.Counts.DroppedUnresolvable = res.Dropped.Dropped

	// Attribute the final names back to their sources. A name two sources
	// agree on is corroborated, not two findings.
	res.SourceNameCounts = make(map[string]int, len(res.SourceCounts))
	res.SourceSoleCounts = make(map[string]int, len(res.SourceCounts))
	for _, n := range res.Names {
		for _, src := range n.Sources {
			res.SourceNameCounts[src]++
		}
		if len(n.Sources) == 1 {
			res.Counts.Sole++
			res.SourceSoleCounts[n.Sources[0]]++
			continue
		}
		res.Counts.Confirmed++
	}
}

// warn flags results that are technically valid and practically untrustworthy.
//
// The case that motivated this: one upstream source inside subfinder produced 20,750 of
// 20,807 records for a domain with a single subdomain, none of them resolvable. Every name
// was well-formed and under the right domain, so nothing upstream rejected it, and the
// result looked like a thorough enumeration.
//
// A warning is not an error and drops nothing. A large domain genuinely can have thousands
// of names, and one upstream genuinely can be the best source available. What the warning
// establishes is that the number deserves a look before it is believed.
func warn(res *Result) {
	total := res.Counts.Collected
	if total == 0 {
		return
	}
	// A source is judged by the names only it found, not by the records it
	// returned. A source that returns five thousand copies of one name
	// dominates the record count and contributes nothing; a source that
	// supplied most of the estate's uncorroborated names is the one worth a
	// second look. The old rule (share of records) named the first and
	// stayed silent about the second.
	//
	// The warning only fires when the estate is MOSTLY uncorroborated. When
	// most names were confirmed by a second source, one source finding the
	// rest is normal, not a fault — and a warning that fires on every scan
	// teaches the reader to ignore warnings. Measured on the stored estate:
	// upstox (141 of 301 names uncorroborated) stays quiet; nokia (27,573
	// of 38,040) is named.
	if res.Counts.Sole*2 > res.Counts.Unique {
		for _, src := range sortedKeys(res.SourceSoleCounts) {
			n := res.SourceSoleCounts[src]
			if n < 2 || n*2 <= res.Counts.Sole {
				continue
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"source %q supplied %d of %d names that no other source confirmed (%d of %d names in the estate are uncorroborated); check its upstream breakdown before trusting these names",
				src, n, res.Counts.Sole, res.Counts.Sole, res.Counts.Unique))
		}
	}
	for _, k := range sortedKeys(res.UpstreamCounts) {
		if n := res.UpstreamCounts[k]; n*2 >= total && n > 100 {
			res.Warnings = append(res.Warnings, fmt.Sprintf(
				"upstream %q produced %d of %d records (%.0f%%); one upstream dominating the result usually means it generates names rather than reporting them",
				k, n, total, 100*float64(n)/float64(total)))
		}
	}
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func appendUnique(s []string, v string) []string {
	for _, e := range s {
		if e == v {
			return s
		}
	}
	return append(s, v)
}

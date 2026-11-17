package enum

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"time"

	"jsscan/internal/dns"
)

// This file decides which enumeration candidates are provably absent.
//
// The problem it solves: a source that generates names rather than reporting
// them can inflate a run without bound. The nokia.com scan produced 38,040
// names, 10,283 of them carrying an all-digit label, from one upstream's
// certificate feed — and not one of those was alive.
//
// The filter is deliberately not a name-shape heuristic. Dropping every
// all-digit-label name also drops five real hosts in the stored estate
// (202.tracking.e360.salesforce.com and friends), and corroboration does not
// separate them, because the fabricated names were reported by two sources.
//
// So absence is established by DNS, and only by DNS: a name is dropped when
// the resolver says the name does not exist. A timeout, a temporary failure
// or an empty answer is not proof of absence, and such a name is kept.

// FilterOptions tunes the pass.
type FilterOptions struct {
	// MaxLookups bounds how many candidates are resolved. Zero means no
	// bound. Names past the budget are kept unverified rather than dropped.
	MaxLookups int
	// LookupTimeout bounds one resolution. Default 3s.
	LookupTimeout time.Duration
}

// FilterReport records what the filter did. Nothing is dropped silently.
type FilterReport struct {
	// Candidates are names that carried a numeric label and were considered.
	Candidates int `json:"candidates"`
	// Dropped are candidates the resolver proved do not exist.
	Dropped int `json:"dropped"`
	// Kept are the names that survived.
	Kept int `json:"kept"`
	// Unverified are candidates left alone because the lookup budget ran out.
	Unverified int `json:"unverified,omitempty"`
	// Families groups the dropped names by shape, largest first.
	Families []FamilyReport `json:"families,omitempty"`
}

// FamilyReport is one shape of dropped names.
type FamilyReport struct {
	// Template is the name with each run of all-digit labels replaced by "#".
	Template string `json:"template"`
	// Size is how many candidates shared the shape.
	Size int `json:"size"`
	// Dropped is how many of them were dropped.
	Dropped int `json:"dropped"`
	// Sources are the sources that reported them.
	Sources []string `json:"sources,omitempty"`
}

// HasNumericLabel reports whether any label of the name is entirely digits.
//
// A label of "0" counts: the fabricated nokia names carried the label "0"
// ("0.cloud1.xpress.nokia.com") alongside longer numeric labels, and a rule
// that only caught two-or-more digits would have missed them.
func HasNumericLabel(name string) bool {
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			continue
		}
		allDigits := true
		for _, r := range label {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	return false
}

// FamilyKey collapses each run of consecutive all-digit labels into a single
// "#", so a family is a shape rather than a combination. "0.92.127.ops.software"
// and "0.ops.software" are the same family; without the collapse every
// combination of numbers becomes its own family of one.
func FamilyKey(name string) string {
	labels := strings.Split(name, ".")
	out := make([]string, 0, len(labels))
	run := 0
	for _, label := range labels {
		if isDigits(label) {
			run++
			continue
		}
		if run > 0 {
			out = append(out, "#")
			run = 0
		}
		out = append(out, label)
	}
	if run > 0 {
		out = append(out, "#")
	}
	return strings.Join(out, ".")
}

func isDigits(label string) bool {
	if label == "" {
		return false
	}
	for _, r := range label {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// FilterUnresolvable drops candidate names whose DNS lookup failed
// authoritatively, and returns the surviving names with a report.
//
// Only an authoritative "no such name" drops a candidate. A timeout, a
// temporary resolver failure or an empty answer keep it: absence has to be
// proved, not assumed.
func FilterUnresolvable(ctx context.Context, names []Name, r Resolver, opt FilterOptions) ([]Name, FilterReport) {
	report := FilterReport{}
	if r == nil {
		r = dns.NetResolver{}
	}
	timeout := opt.LookupTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	// First pass: which names are candidates, and how large is each family.
	candidates := make([]int, 0, len(names))
	familySize := map[string]int{}
	for i, n := range names {
		if !HasNumericLabel(n.Name) {
			continue
		}
		candidates = append(candidates, i)
		familySize[FamilyKey(n.Name)]++
	}
	report.Candidates = len(candidates)

	dropped := make([]bool, len(names))
	lookups := 0
	for _, i := range candidates {
		if opt.MaxLookups > 0 && lookups >= opt.MaxLookups {
			report.Unverified++
			continue
		}
		lookups++
		lctx, cancel := context.WithTimeout(ctx, timeout)
		addrs, err := r.LookupHost(lctx, names[i].Name)
		cancel()
		if err == nil && len(addrs) > 0 {
			continue
		}
		if !isAuthoritativeAbsent(err) {
			// Not proof of absence: keep the candidate.
			continue
		}
		dropped[i] = true
		report.Dropped++
	}

	kept := make([]Name, 0, len(names))
	for i, n := range names {
		if !dropped[i] {
			kept = append(kept, n)
		}
	}
	report.Kept = len(kept)

	// Families describe the dropped names, largest first.
	type family struct {
		dropped int
		sources map[string]bool
	}
	families := map[string]*family{}
	for _, i := range candidates {
		key := FamilyKey(names[i].Name)
		f := families[key]
		if f == nil {
			f = &family{sources: map[string]bool{}}
			families[key] = f
		}
		if dropped[i] {
			f.dropped++
		}
		for _, s := range names[i].Sources {
			f.sources[s] = true
		}
	}
	keys := make([]string, 0, len(families))
	for k := range families {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if families[keys[i]].dropped != families[keys[j]].dropped {
			return families[keys[i]].dropped > families[keys[j]].dropped
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		f := families[k]
		if f.dropped == 0 {
			continue
		}
		sources := make([]string, 0, len(f.sources))
		for s := range f.sources {
			sources = append(sources, s)
		}
		sort.Strings(sources)
		report.Families = append(report.Families, FamilyReport{
			Template: k,
			Size:     familySize[k],
			Dropped:  f.dropped,
			Sources:  sources,
		})
	}
	return kept, report
}

// markLowConfidence flags surviving names that a flood family produced: a name
// exactly one source reported, inside a family whose drop rate proves the
// source was generating names rather than finding them. Nothing is removed —
// the flag is evidence the store acts on.
func markLowConfidence(names []Name, report FilterReport) {
	rates := make(map[string]float64, len(report.Families))
	for _, f := range report.Families {
		if f.Size > 0 {
			rates[f.Template] = float64(f.Dropped) / float64(f.Size)
		}
	}
	for i := range names {
		if len(names[i].Sources) != 1 {
			continue
		}
		if rate, ok := rates[FamilyKey(names[i].Name)]; ok && rate > 0.9 {
			names[i].LowConfidence = true
		}
	}
}

// isAuthoritativeAbsent reports whether the resolver said the name does not
// exist, as opposed to failing for some other reason.
func isAuthoritativeAbsent(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound
	}
	return false
}

package platform

import (
	"path/filepath"
	"testing"

	"jsscan/internal/testtemp"
)

// The scan's own target must be probed. The enumeration drops the bare domain
// (it is not a subdomain), and the effect was that no scan ever probed the
// host the operator asked for: every upstox.com scan in the estate has zero
// rows for upstox.com.
func TestWithTargetHostAddsTheTarget(t *testing.T) {
	got := withTargetHost("upstox.com", []string{"www.upstox.com", "api.upstox.com"})
	if len(got) != 3 {
		t.Fatalf("host list = %v, want the target added", got)
	}
	if got[0] != "upstox.com" {
		t.Errorf("host list = %v, want the target first", got)
	}
}

// The target is already there more often than not (a subdomain scan, a
// rescan): it must not be added twice.
func TestWithTargetHostDoesNotDuplicate(t *testing.T) {
	got := withTargetHost("upstox.com", []string{"upstox.com", "www.upstox.com"})
	if len(got) != 2 {
		t.Fatalf("host list = %v, want no duplicate", got)
	}
	if got[0] != "upstox.com" {
		t.Errorf("host list = %v, want the order preserved", got)
	}
}

// Case differences must not create a second copy of the same host.
func TestWithTargetHostIsCaseInsensitive(t *testing.T) {
	got := withTargetHost("upstox.com", []string{"Upstox.com"})
	if len(got) != 1 {
		t.Fatalf("host list = %v, want no duplicate", got)
	}
}

// A subdomain target is its own host: the operator named that host, not its
// apex.
func TestWithTargetHostKeepsASubdomainTarget(t *testing.T) {
	got := withTargetHost("api.example.com", []string{"api.example.com"})
	if len(got) != 1 || got[0] != "api.example.com" {
		t.Fatalf("host list = %v, want the subdomain only", got)
	}
}

// The enumeration's numbers must describe the scan's work: 161 of upstox.com's
// 300 names were excluded before any request went out, and the summary still
// read "300 unique, 158 confirmed".
func TestEnumScopeCountsSplitsTheEstate(t *testing.T) {
	names := []NameRow{
		{Name: "www.upstox.com", Sources: []string{"subfinder-json", "certspotter"}},
		{Name: "api.upstox.com", Sources: []string{"subfinder-json"}},
		{Name: "uat.upstox.com", Sources: []string{"findomain"}},
		{Name: "dev.upstox.com", Sources: []string{"findomain", "knockpy"}},
	}
	inScope := []string{"www.upstox.com", "api.upstox.com"}

	counts := enumScopeCounts(names, inScope)
	if counts["in_scope"] != 2 {
		t.Errorf("in_scope = %d, want 2", counts["in_scope"])
	}
	if counts["out_of_scope"] != 2 {
		t.Errorf("out_of_scope = %d, want 2", counts["out_of_scope"])
	}
	if counts["confirmed_in_scope"] != 1 {
		t.Errorf("confirmed_in_scope = %d, want 1", counts["confirmed_in_scope"])
	}
	if counts["sole_in_scope"] != 1 {
		t.Errorf("sole_in_scope = %d, want 1", counts["sole_in_scope"])
	}
}

// The summary the operator reads must carry the scope-aware counters, and
// they must survive a rewrite of the summary alone.
func TestEnumSummaryRoundTripWithScopeCounts(t *testing.T) {
	store, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveEnum("s1", EnumSummary{
		Counts:           map[string]int{"unique": 3, "confirmed": 1, "sole": 2},
		SourceNameCounts: map[string]int{"subfinder-json": 3},
	}, []NameRow{
		{Name: "a.example.com", Sources: []string{"subfinder-json"}},
		{Name: "b.example.com", Sources: []string{"subfinder-json", "certspotter"}},
		{Name: "c.example.com", Sources: []string{"subfinder-json"}},
	}); err != nil {
		t.Fatal(err)
	}

	summary, err := store.EnumSummary("s1")
	if err != nil || summary == nil {
		t.Fatalf("EnumSummary: %v", err)
	}
	counts := enumScopeCounts([]NameRow{
		{Name: "a.example.com", Sources: []string{"subfinder-json"}},
		{Name: "b.example.com", Sources: []string{"subfinder-json", "certspotter"}},
		{Name: "c.example.com", Sources: []string{"subfinder-json"}},
	}, []string{"a.example.com", "b.example.com"})
	for k, v := range counts {
		summary.Counts[k] = v
	}
	if err := store.UpdateEnumSummary("s1", *summary); err != nil {
		t.Fatal(err)
	}

	got, err := store.EnumSummary("s1")
	if err != nil || got == nil {
		t.Fatalf("EnumSummary: %v", err)
	}
	if got.Counts["unique"] != 3 || got.Counts["confirmed"] != 1 {
		t.Errorf("counts = %v, want the original figures preserved", got.Counts)
	}
	if got.Counts["in_scope"] != 2 || got.Counts["out_of_scope"] != 1 {
		t.Errorf("counts = %v, want the scope-aware figures", got.Counts)
	}
	if got.Counts["confirmed_in_scope"] != 1 || got.Counts["sole_in_scope"] != 1 {
		t.Errorf("counts = %v, want the in-scope corroboration split", got.Counts)
	}
}

// A merge covers two runs' worth of hosts, so the scope-aware counters are
// recomputed rather than summed.
func TestMergeEnumCountsSkipsTheScopeCounters(t *testing.T) {
	dst := EnumSummary{Counts: map[string]int{"unique": 2, "confirmed": 1, "collected": 10}}
	prev := EnumSummary{Counts: map[string]int{
		"unique": 3, "confirmed": 2, "sole": 1, "collected": 20,
		"in_scope": 3, "out_of_scope": 1, "confirmed_in_scope": 2, "sole_in_scope": 1,
	}}
	mergeEnumCounts(&dst, &prev)
	if dst.Counts["in_scope"] != 0 || dst.Counts["out_of_scope"] != 0 {
		t.Errorf("counts = %v, want the scope counters left for the recompute", dst.Counts)
	}
	// A work measure is cumulative: two runs did collect that many records.
	if dst.Counts["collected"] != 30 {
		t.Errorf("collected = %d, want the ordinary counters merged (30)", dst.Counts["collected"])
	}
}

// The name-level counters describe one estate, so a merge must not sum them.
//
// A rescan merges two runs' names. Summing the counters described two estates
// at once — a scan of 301 names reported "307 confirmed" and "344 names do
// not resolve", which are not numbers. They are recomputed over the stored
// names instead.
func TestMergeEnumCountsDoesNotSumTheNameCounters(t *testing.T) {
	dst := EnumSummary{Counts: map[string]int{
		"unique": 301, "confirmed": 153, "sole": 148,
		"resolves": 126, "not_resolves": 172,
		"collected": 654,
	}}
	prev := EnumSummary{Counts: map[string]int{
		"unique": 301, "confirmed": 154, "sole": 147,
		"resolves": 128, "not_resolves": 172,
		"collected": 610,
	}}
	mergeEnumCounts(&dst, &prev)
	if dst.Counts["confirmed"] != 153 {
		t.Errorf("confirmed = %d, want the latest run's 153 — the counters are recomputed, not summed", dst.Counts["confirmed"])
	}
	if dst.Counts["sole"] != 148 {
		t.Errorf("sole = %d, want the latest run's 148", dst.Counts["sole"])
	}
	if dst.Counts["resolves"] != 126 || dst.Counts["not_resolves"] != 172 {
		t.Errorf("resolution = %d/%d, want the latest measurement 126/172", dst.Counts["resolves"], dst.Counts["not_resolves"])
	}
	// A work measure is cumulative: two runs did collect that many records.
	if dst.Counts["collected"] != 1264 {
		t.Errorf("collected = %d, want the two runs' records summed (1264)", dst.Counts["collected"])
	}
}

// The name-level counters are recomputed over the names the scan holds, so
// they describe the same estate the scope counters do.
func TestEnumNameCountsDescribesTheStoredNames(t *testing.T) {
	names := []NameRow{
		{Name: "a.example.com", Sources: []string{"subfinder-json"}},
		{Name: "b.example.com", Sources: []string{"subfinder-json", "certspotter"}},
		{Name: "c.example.com", Sources: []string{"certspotter"}},
	}
	tally := tallyEnumNames(names)
	if tally.Counts["unique"] != 3 {
		t.Errorf("unique = %d, want 3", tally.Counts["unique"])
	}
	if tally.Counts["confirmed"] != 1 {
		t.Errorf("confirmed = %d, want 1", tally.Counts["confirmed"])
	}
	if tally.Counts["sole"] != 2 {
		t.Errorf("sole = %d, want 2", tally.Counts["sole"])
	}
	// The per-source attribution has to describe the same names, or the
	// estate says "2 names are uncorroborated" while a source claims it
	// supplied 197.
	if tally.Names["subfinder-json"] != 2 || tally.Names["certspotter"] != 2 {
		t.Errorf("names = %v, want the attribution over the stored names", tally.Names)
	}
	if tally.Sole["subfinder-json"] != 1 || tally.Sole["certspotter"] != 1 {
		t.Errorf("sole = %v, want one uncorroborated name per source", tally.Sole)
	}
}

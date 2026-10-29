package platform

import (
	"context"
	"path/filepath"
	"testing"

	"jsscan/internal/testtemp"
)

// A rescan unions the names' source lists, and each source belongs in a name
// once.
//
// The merge used to start with an empty "seen" set, so every rescan appended
// the sources again: after three runs a name looked like it had been reported
// by fifteen sources, every name counted as corroborated, and the estate's
// "2 names are uncorroborated" became "1".
func TestMergeEnumUnionsTheSourcesWithoutDuplicates(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}

	first := []NameRow{
		{Name: "a.example.com", Sources: []string{"subfinder-json", "certspotter"}},
		{Name: "b.example.com", Sources: []string{"subfinder-json"}},
	}
	if _, err := st.MergeEnum("s1", EnumSummary{Counts: map[string]int{}}, first); err != nil {
		t.Fatal(err)
	}

	// The same names again, from a second run.
	second := []NameRow{
		{Name: "a.example.com", Sources: []string{"subfinder-json", "certspotter"}},
		{Name: "b.example.com", Sources: []string{"subfinder-json", "knockpy"}},
		{Name: "c.example.com", Sources: []string{"knockpy"}},
	}
	merged, err := st.MergeEnum("s1", EnumSummary{Counts: map[string]int{}}, second)
	if err != nil {
		t.Fatal(err)
	}

	byName := map[string]NameRow{}
	for _, n := range merged {
		byName[n.Name] = n
	}
	if got := byName["a.example.com"].Sources; len(got) != 2 {
		t.Errorf("a.example.com sources = %v, want the two sources once each", got)
	}
	if got := byName["b.example.com"].Sources; len(got) != 2 {
		t.Errorf("b.example.com sources = %v, want subfinder-json and knockpy", got)
	}
	if got := byName["c.example.com"].Sources; len(got) != 1 {
		t.Errorf("c.example.com sources = %v, want the one source", got)
	}

	// A third run must not add anything.
	third, err := st.MergeEnum("s1", EnumSummary{Counts: map[string]int{}}, second)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range third {
		seen := map[string]bool{}
		for _, src := range n.Sources {
			if seen[src] {
				t.Errorf("%s lists %s twice: %v", n.Name, src, n.Sources)
			}
			seen[src] = true
		}
	}
}

// A name the new run did not find keeps its stored sources — and those are
// cleaned too, or it stays corroborated by a source that only reported it
// once.
func TestMergeEnumCleansTheNamesTheNewRunDidNotFind(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.MergeEnum("s1", EnumSummary{Counts: map[string]int{}}, []NameRow{
		{Name: "old.example.com", Sources: []string{"subfinder-json", "subfinder-json"}},
	}); err != nil {
		t.Fatal(err)
	}
	merged, err := st.MergeEnum("s1", EnumSummary{Counts: map[string]int{}}, []NameRow{
		{Name: "new.example.com", Sources: []string{"certspotter"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range merged {
		if n.Name == "old.example.com" && len(n.Sources) != 1 {
			t.Errorf("old.example.com sources = %v, want the repeated source removed", n.Sources)
		}
	}
}

// The corroboration counts follow from the sources: a name one source found
// is sole, a name several found is confirmed.
func TestMergeEnumKeepsTheCorroborationHonest(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("s1", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	names := []NameRow{
		{Name: "a.example.com", Sources: []string{"subfinder-json"}},
		{Name: "b.example.com", Sources: []string{"subfinder-json", "certspotter"}},
	}
	for i := 0; i < 3; i++ {
		if _, err := st.MergeEnum("s1", EnumSummary{Counts: map[string]int{}}, names); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := st.loadNames(context.Background(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	tally := tallyEnumNames(stored)
	if tally.Counts["unique"] != 2 {
		t.Errorf("unique = %d, want 2", tally.Counts["unique"])
	}
	if tally.Counts["sole"] != 1 {
		t.Errorf("sole = %d, want 1 — one name is reported by a single source", tally.Counts["sole"])
	}
	if tally.Counts["confirmed"] != 1 {
		t.Errorf("confirmed = %d, want 1", tally.Counts["confirmed"])
	}
}

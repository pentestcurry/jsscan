package enum

import "testing"

// TestRecommendedSetExcludesSourcesThatNeverWork pins the default source set.
//
// The exclusions are not guesses: each one is a measured failure rate or a
// measured yield from the stored scans (2026-10-04 → 2026-10-19). A source
// that never works, or that returns thousands of records for a name nobody
// else found, does not belong in a default run.
func TestRecommendedSetExcludesSourcesThatNeverWork(t *testing.T) {
	dead := []string{
		"anubis",    // failed 36/36 runs (HTTP 403)
		"sublist3r", // failed 23/23 runs (broken install, traceback at import)
		"amass",     // timed out in 16/35 runs; 57 records in total
		"wayback",   // 8 names from 110,915 records
		"subfinder", // the same binary as subfinder-json; 385 names, none unique
		"urlscan",   // the same 7 records every run; zero contributed names
	}
	for _, name := range dead {
		if containsName(RecommendedPassiveSources, name) || containsName(RecommendedTools, name) {
			t.Errorf("%s must not be in the recommended set", name)
		}
	}
	for _, want := range []string{"subfinder-json", "findomain", "knockpy", "fierce"} {
		if !containsName(RecommendedTools, want) {
			t.Errorf("%s must be recommended: it contributed names no other source found", want)
		}
	}
	for _, want := range []string{"certspotter"} {
		if !containsName(RecommendedPassiveSources, want) {
			t.Errorf("%s must be recommended", want)
		}
	}
	if len(RecommendedPassiveSources) == 0 || len(RecommendedTools) == 0 {
		t.Fatal("the recommended set must not be empty")
	}
}

// TestRecommendedSetHasNoDuplicates keeps a source from running twice under
// two names — the plain and JSON modes of one binary are the same tool.
func TestRecommendedSetHasNoDuplicates(t *testing.T) {
	seen := map[string]bool{}
	for _, list := range [][]string{RecommendedPassiveSources, RecommendedTools} {
		for _, name := range list {
			if seen[name] {
				t.Errorf("%s appears twice in the recommended set", name)
			}
			seen[name] = true
		}
	}
}

func containsName(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

// TestWaybackIsNotAdvertisedButStillConstructible pins both halves of retiring
// the enum-level Wayback source: it leaves the selectable set, but a stored
// scan whose options name it must still build its sources.
func TestWaybackIsNotAdvertisedButStillConstructible(t *testing.T) {
	for _, name := range PassiveSources {
		if name == "wayback" {
			t.Error("wayback must not be advertised as a selectable source")
		}
	}
	src, err := NewPassiveSource("wayback")
	if err != nil {
		t.Fatalf("stored options naming wayback must still build: %v", err)
	}
	if src.Name() != "wayback" {
		t.Errorf("Name = %q, want wayback", src.Name())
	}
}

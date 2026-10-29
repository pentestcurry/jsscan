package platform

import "testing"

func TestSourceReliabilityCountsRunsAndFailures(t *testing.T) {
	st := scopeTestStore(t)
	// Two scans: anubis failed in both, subfinder-json worked in both, and
	// certspotter ran once and failed once.
	for i, summary := range []EnumSummary{
		{
			Counts:       map[string]int{"unique": 3},
			SourceCounts: map[string]int{"anubis": 0, "subfinder-json": 3, "certspotter": 1},
			SourceErrors: []any{map[string]string{"source": "anubis", "error": "HTTP 403"}},
		},
		{
			Counts:       map[string]int{"unique": 4},
			SourceCounts: map[string]int{"anubis": 0, "subfinder-json": 4},
			SourceErrors: []any{map[string]string{"source": "anubis", "error": "HTTP 403"}, map[string]string{"source": "certspotter", "error": "HTTP 500"}},
		},
	} {
		id := "scan" + string(rune('a'+i))
		if _, err := st.CreateScan(id, Options{Domain: "example.com"}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveEnum(id, summary, nil); err != nil {
			t.Fatal(err)
		}
	}
	rel, err := st.SourceReliability(20)
	if err != nil {
		t.Fatal(err)
	}
	anubis := rel["anubis"]
	if anubis.Runs != 2 || anubis.Failed != 2 {
		t.Errorf("anubis = %+v, want 2 runs / 2 failed", anubis)
	}
	sub := rel["subfinder-json"]
	if sub.Runs != 2 || sub.Failed != 0 {
		t.Errorf("subfinder-json = %+v, want 2 runs / 0 failed", sub)
	}
	cs := rel["certspotter"]
	if cs.Runs != 2 || cs.Failed != 1 {
		t.Errorf("certspotter = %+v, want 2 runs / 1 failed", cs)
	}
}

func TestSourceReliabilityIgnoresScansWithoutAnEnumResult(t *testing.T) {
	st := scopeTestStore(t)
	if _, err := st.CreateScan("empty", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	rel, err := st.SourceReliability(20)
	if err != nil {
		t.Fatal(err)
	}
	if len(rel) != 0 {
		t.Errorf("reliability = %+v, want empty for a scan with no enum result", rel)
	}
}

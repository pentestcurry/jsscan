package platform

import (
	"path/filepath"
	"strings"
	"testing"

	"jsscan/internal/testtemp"
)

// The estate that produced the finding: upstox.com, where findomain returned
// 147 names in two consecutive runs and 34 in the next, from the identical
// command. Nothing failed, so nothing said so.
func upstoxHistory() []EnumSourceSample {
	return []EnumSourceSample{
		{
			ScanID: "old1", Unique: 301, Confirmed: 161, Sole: 140,
			SourceNames: map[string]int{"findomain": 147, "subfinder-json": 297, "knockpy": 88, "assetfinder": 50, "certspotter": 34},
		},
		{
			ScanID: "old2", Unique: 301, Confirmed: 160, Sole: 141,
			SourceNames: map[string]int{"findomain": 147, "subfinder-json": 298, "knockpy": 95, "assetfinder": 50, "certspotter": 34},
		},
	}
}

func upstoxCurrent() EnumSourceSample {
	return EnumSourceSample{
		ScanID: "new", Unique: 300, Confirmed: 105, Sole: 195,
		SourceNames: map[string]int{"findomain": 34, "subfinder-json": 297, "knockpy": 91, "assetfinder": 50, "certspotter": 34},
	}
}

func TestEnumSourceDropsNamesTheCollapsedSource(t *testing.T) {
	drops := enumSourceDrops(upstoxCurrent(), upstoxHistory())
	if len(drops) != 1 {
		t.Fatalf("drops = %+v, want exactly one (findomain)", drops)
	}
	d := drops[0]
	if d.Source != "findomain" {
		t.Errorf("source = %q, want findomain", d.Source)
	}
	if d.Current != 34 || d.Baseline != 147 || d.Runs != 2 {
		t.Errorf("drop = %+v, want current 34, baseline 147, runs 2", d)
	}
}

func TestEnumSourceDropsQuietWhenEverySourceHolds(t *testing.T) {
	cur := upstoxCurrent()
	cur.SourceNames["findomain"] = 147
	if drops := enumSourceDrops(cur, upstoxHistory()); len(drops) != 0 {
		t.Errorf("drops = %+v, want none when the source came back", drops)
	}
}

func TestEnumSourceDropsNeedsMoreThanOneBaselineRun(t *testing.T) {
	// A single earlier run is not a baseline: one lucky run must not create a
	// permanent expectation.
	drops := enumSourceDrops(upstoxCurrent(), upstoxHistory()[:1])
	if len(drops) != 0 {
		t.Errorf("drops = %+v, want none from a single earlier run", drops)
	}
}

func TestEnumSourceDropsIgnoresSmallSources(t *testing.T) {
	// A source that is stable, plus one under the floor: only the small one
	// may ever be named, and it must not be.
	cur := upstoxCurrent()
	cur.SourceNames["findomain"] = 147
	cur.SourceNames["tiny"] = 1
	hist := upstoxHistory()
	for _, h := range hist {
		h.SourceNames["tiny"] = 8
	}
	if drops := enumSourceDrops(cur, hist); len(drops) != 0 {
		t.Errorf("drops = %+v, want none: a source under the floor is noise", drops)
	}
}

func TestEnumSourceDropsIgnoresANewSource(t *testing.T) {
	cur := upstoxCurrent()
	cur.SourceNames["findomain"] = 147
	cur.SourceNames["brand-new"] = 3
	if drops := enumSourceDrops(cur, upstoxHistory()); len(drops) != 0 {
		t.Errorf("drops = %+v, want none: a source with no history has no baseline", drops)
	}
}

func TestEnumSourceDropsIgnoresAnEstateThatShrank(t *testing.T) {
	// The whole estate collapsed: the target changed, so no source is at fault.
	cur := upstoxCurrent()
	cur.SourceNames["findomain"] = 147
	cur.Unique = 120
	if drops := enumSourceDrops(cur, upstoxHistory()); len(drops) != 0 {
		t.Errorf("drops = %+v, want none when the estate itself shrank", drops)
	}
}

func TestEnumSourceDropsNeedsNoHistory(t *testing.T) {
	if drops := enumSourceDrops(upstoxCurrent(), nil); len(drops) != 0 {
		t.Errorf("drops = %+v, want none without a baseline", drops)
	}
}

func TestEnumSourceDropMessageNamesTheSourceAndTheNumbers(t *testing.T) {
	drops := enumSourceDrops(upstoxCurrent(), upstoxHistory())
	if len(drops) != 1 {
		t.Fatalf("drops = %+v, want exactly one", drops)
	}
	msg := drops[0].Message("upstox.com")
	for _, want := range []string{"findomain", "34", "147", "upstox.com", "195"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q does not mention %q", msg, want)
		}
	}
}

// The history read must leave the scan's own row out, or a scan would measure
// itself against itself.
func TestEnumSourceHistoryExcludesTheCurrentScan(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	for _, id := range []string{"old", "current"} {
		if _, err := st.CreateScan(id, Options{Domain: "upstox.com"}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveEnum(id, EnumSummary{
			Counts:           map[string]int{"unique": 300, "confirmed": 100, "sole": 200},
			SourceNameCounts: map[string]int{"findomain": 147},
		}, []NameRow{{Name: "upstox.com", Sources: []string{"findomain"}}}); err != nil {
			t.Fatal(err)
		}
	}

	history, err := st.EnumSourceHistory("upstox.com", "current", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 {
		t.Fatalf("history = %+v, want only the earlier run", history)
	}
	if history[0].ScanID != "old" {
		t.Errorf("history[0].ScanID = %q, want old", history[0].ScanID)
	}
	if history[0].SourceNames["findomain"] != 147 || history[0].Unique != 300 {
		t.Errorf("history[0] = %+v, want the stored per-source names", history[0])
	}
}

// A scan of a different target says nothing about this one.
func TestEnumSourceHistoryIsPerDomain(t *testing.T) {
	st, err := OpenStore(filepath.Join(testtemp.Dir(t), "scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateScan("other", Options{Domain: "nokia.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEnum("other", EnumSummary{
		Counts:           map[string]int{"unique": 38040},
		SourceNameCounts: map[string]int{"findomain": 27000},
	}, []NameRow{{Name: "nokia.com"}}); err != nil {
		t.Fatal(err)
	}
	history, err := st.EnumSourceHistory("upstox.com", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 0 {
		t.Errorf("history = %+v, want none: another target's runs are not a baseline", history)
	}
}

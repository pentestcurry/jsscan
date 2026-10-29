package enum

import (
	"context"
	"strings"
	"testing"
)

// TestQualityCountersMeasureNamesNotRecords pins the rule that replaced the
// record-share warning: a source is judged by the names it contributed and by
// how many of those no other source confirmed — not by how many records it
// returned. The "flood" source returns 5,000 records for a single name; it
// contributes nothing and must never be named.
func TestQualityCountersMeasureNamesNotRecords(t *testing.T) {
	flood := make([]string, 0, 5000)
	for i := 0; i < 5000; i++ {
		flood = append(flood, "a.example.com")
	}
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{names: flood, label: "flood"},
		stub{names: []string{"a.example.com", "b.example.com", "c.example.com"}, label: "real"},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Counts.Unique; got != 3 {
		t.Errorf("Unique = %d, want 3", got)
	}
	if got := res.Counts.Confirmed; got != 1 {
		t.Errorf("Confirmed = %d, want 1 (a.example.com was found by both)", got)
	}
	if got := res.Counts.Sole; got != 2 {
		t.Errorf("Sole = %d, want 2", got)
	}
	if got := res.SourceNameCounts["real"]; got != 3 {
		t.Errorf("SourceNameCounts[real] = %d, want 3", got)
	}
	if got := res.SourceNameCounts["flood"]; got != 1 {
		t.Errorf("SourceNameCounts[flood] = %d, want 1", got)
	}
	if got := res.SourceSoleCounts["real"]; got != 2 {
		t.Errorf("SourceSoleCounts[real] = %d, want 2", got)
	}
	if got := res.SourceSoleCounts["flood"]; got != 0 {
		t.Errorf("SourceSoleCounts[flood] = %d, want 0", got)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "flood") {
			t.Errorf("warning names the record-flood source: %q", w)
		}
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "real") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning for the source that supplied every uncorroborated name: %v", res.Warnings)
	}
}

// TestSharedNameIsNotCountedAsSole guards the other half of the rule: a name
// two sources agree on is corroborated, and counting it as sole would make
// every source look dominant.
func TestSharedNameIsNotCountedAsSole(t *testing.T) {
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{names: []string{"a.example.com", "b.example.com"}, label: "one"},
		stub{names: []string{"a.example.com"}, label: "two"},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Confirmed != 1 || res.Counts.Sole != 1 {
		t.Fatalf("counts = %+v, want 1 confirmed and 1 sole", res.Counts)
	}
	if res.SourceSoleCounts["one"] != 1 || res.SourceSoleCounts["two"] != 0 {
		t.Fatalf("sole counts = %+v, want one=1 two=0", res.SourceSoleCounts)
	}
	// Neither source owns more than half of the sole names, so nothing is named.
	for _, w := range res.Warnings {
		if strings.Contains(w, "one") || strings.Contains(w, "two") {
			t.Errorf("unexpected dominance warning: %q", w)
		}
	}
}

// TestDominanceWarningNeedsAMostlyUncorroboratedEstate pins the calibration.
// A source finding the names nobody else found is only worth a warning when
// the estate is mostly uncorroborated: upstox (141 of 301 uncorroborated)
// stays quiet, nokia (27,573 of 38,040) is named. A warning that fires on
// every scan teaches the reader to ignore warnings.
func TestDominanceWarningNeedsAMostlyUncorroboratedEstate(t *testing.T) {
	shared := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com",
		"e.example.com", "f.example.com", "g.example.com", "h.example.com"}
	minority := []string{"i.example.com", "j.example.com"}
	majority := []string{"k.example.com", "l.example.com", "m.example.com", "n.example.com",
		"o.example.com", "p.example.com", "q.example.com", "r.example.com", "s.example.com"}

	// A corroborated estate: the uncorroborated names are a minority.
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{names: append(append([]string{}, shared...), minority...), label: "one"},
		stub{names: shared, label: "two"},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Unique != 10 || res.Counts.Confirmed != 8 || res.Counts.Sole != 2 {
		t.Fatalf("counts = %+v, want 10 unique / 8 confirmed / 2 sole", res.Counts)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "one") {
			t.Errorf("a well-corroborated estate must not warn: %q", w)
		}
	}

	// A mostly uncorroborated estate: now it speaks.
	res, err = Discover(context.Background(), "example.com", []Source{
		stub{names: append(append([]string{}, shared...), majority...), label: "one"},
		stub{names: shared, label: "two"},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Sole*2 <= res.Counts.Unique {
		t.Fatalf("fixture is not mostly uncorroborated: %+v", res.Counts)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "one") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning for a mostly uncorroborated estate: %v", res.Warnings)
	}
}

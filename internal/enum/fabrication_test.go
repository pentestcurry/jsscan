package enum

import (
	"context"
	"net"
	"strings"
	"testing"
)

// timeoutDNS fails the way an unreachable or slow resolver does — not with
// "no such host", but with a timeout that proves nothing about the name.
type timeoutDNS struct{}

func (timeoutDNS) LookupHost(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{Err: "i/o timeout", Name: "x", IsTimeout: true}
}

func (timeoutDNS) LookupCNAME(context.Context, string) (string, error) {
	return "", &net.DNSError{Err: "i/o timeout", Name: "x", IsTimeout: true}
}

// TestFilterUnresolvableKeepsLiveNumericHost is the guard on the whole idea:
// a real host with a numeric label must survive. The estate contains five:
// 202.tracking.e360.salesforce.com, 16090032.iot.test.odoo.com,
// 375890188827852934.my.auvik.com,
// 2005.tevaintranet--ntedev.cs51.my.salesforce.com and
// wildcard.iad.001.sf.code-builder-stg.platform.salesforce.com.
func TestFilterUnresolvableKeepsLiveNumericHost(t *testing.T) {
	live := fakeDNS{"202.tracking.e360.salesforce.com": {"203.0.113.10"}}
	names := []Name{{Name: "202.tracking.e360.salesforce.com", Sources: []string{"knockpy"}}}
	kept, report := FilterUnresolvable(context.Background(), names, live, FilterOptions{})
	if len(kept) != 1 {
		t.Fatalf("kept = %d, want 1 (a live numeric host must survive): %+v", len(kept), kept)
	}
	if report.Dropped != 0 || report.Candidates != 1 {
		t.Errorf("report = %+v, want 1 candidate and 0 dropped", report)
	}
}

// TestFilterUnresolvableDropsAuthoritativelyAbsentName covers the other side:
// a name the resolver says does not exist cannot become a live host, so it is
// dropped and counted.
func TestFilterUnresolvableDropsAuthoritativelyAbsentName(t *testing.T) {
	names := []Name{{Name: "0.100.ops.software.nokia.com", Sources: []string{"subfinder-json"}}}
	kept, report := FilterUnresolvable(context.Background(), names, fakeDNS{}, FilterOptions{})
	if len(kept) != 0 {
		t.Fatalf("kept = %d, want 0: %+v", len(kept), kept)
	}
	if report.Dropped != 1 || report.Candidates != 1 {
		t.Errorf("report = %+v, want 1 candidate and 1 dropped", report)
	}
	if len(report.Families) != 1 || report.Families[0].Template != "#.ops.software.nokia.com" {
		t.Errorf("families = %+v, want the masked template", report.Families)
	}
	if report.Families[0].Size != 1 || report.Families[0].Dropped != 1 {
		t.Errorf("family = %+v, want size 1 dropped 1", report.Families[0])
	}
	if got := report.Families[0].Sources; len(got) != 1 || got[0] != "subfinder-json" {
		t.Errorf("family sources = %v, want [subfinder-json]", got)
	}
}

// TestFilterUnresolvableKeepsNameOnTransientFailure is the second guard: a
// timeout is not proof of absence. Dropping on a transient failure would lose
// real hosts whenever the resolver stumbles.
func TestFilterUnresolvableKeepsNameOnTransientFailure(t *testing.T) {
	names := []Name{{Name: "5.cloud1.nokia.com", Sources: []string{"subfinder-json"}}}
	kept, report := FilterUnresolvable(context.Background(), names, timeoutDNS{}, FilterOptions{})
	if len(kept) != 1 {
		t.Fatalf("kept = %d, want 1 (a timeout must not delete a candidate): %+v", len(kept), kept)
	}
	if report.Dropped != 0 {
		t.Errorf("Dropped = %d, want 0", report.Dropped)
	}
}

// TestFilterUnresolvableIgnoresNamesWithoutNumericLabel keeps the pass narrow:
// a name without a numeric label is never a candidate, so it is never resolved.
func TestFilterUnresolvableIgnoresNamesWithoutNumericLabel(t *testing.T) {
	names := []Name{{Name: "api-v2.upstox.com", Sources: []string{"findomain"}}}
	kept, report := FilterUnresolvable(context.Background(), names, fakeDNS{}, FilterOptions{})
	if len(kept) != 1 {
		t.Fatalf("kept = %d, want 1", len(kept))
	}
	if report.Candidates != 0 {
		t.Errorf("Candidates = %d, want 0", report.Candidates)
	}
}

// TestFilterUnresolvableBudgetKeepsUnverifiedNames pins the lookup budget: a
// run that would resolve more names than the budget allows keeps the rest
// rather than dropping names it never checked.
func TestFilterUnresolvableBudgetKeepsUnverifiedNames(t *testing.T) {
	names := []Name{
		{Name: "1.a.example.com", Sources: []string{"s"}},
		{Name: "2.b.example.com", Sources: []string{"s"}},
	}
	kept, report := FilterUnresolvable(context.Background(), names, fakeDNS{}, FilterOptions{MaxLookups: 1})
	if len(kept) != 1 {
		t.Fatalf("kept = %d, want 1 (the unchecked candidate must survive)", len(kept))
	}
	if report.Dropped != 1 || report.Unverified != 1 {
		t.Errorf("report = %+v, want 1 dropped and 1 unverified", report)
	}
}

// TestDiscoverDropsUnresolvableNumericNames checks the wiring: the filter runs
// inside Discover, the count reaches the summary, and a warning names the drop.
func TestDiscoverDropsUnresolvableNumericNames(t *testing.T) {
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{names: []string{"0.100.ops.software.example.com", "api.example.com"}, label: "s"},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Names) != 1 || res.Names[0].Name != "api.example.com" {
		t.Fatalf("names = %+v, want only api.example.com", res.Names)
	}
	if res.Counts.Unique != 1 {
		t.Errorf("Unique = %d, want 1", res.Counts.Unique)
	}
	if res.Counts.DroppedUnresolvable != 1 {
		t.Errorf("DroppedUnresolvable = %d, want 1", res.Counts.DroppedUnresolvable)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "dropped") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning names the drop: %v", res.Warnings)
	}
}

// TestUnlimitedKeepsUnresolvableNames: an unlimited scan asks for coverage
// over ceilings, so it keeps what the filter would drop.
func TestUnlimitedKeepsUnresolvableNames(t *testing.T) {
	res, err := DiscoverWithProgressOpts(context.Background(), "example.com", []Source{
		stub{names: []string{"0.100.ops.software.example.com"}, label: "s"},
	}, fakeDNS{}, nil, DiscoverOptions{Unlimited: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Names) != 1 {
		t.Fatalf("names = %+v, want the candidate kept for an unlimited scan", res.Names)
	}
	if res.Counts.DroppedUnresolvable != 0 {
		t.Errorf("DroppedUnresolvable = %d, want 0", res.Counts.DroppedUnresolvable)
	}
}

func TestFamilyKeyCollapsesNumericRuns(t *testing.T) {
	cases := map[string]string{
		"0.100.ops.software.nokia.com":    "#.ops.software.nokia.com",
		"0.92.127.ops.software.nokia.com": "#.ops.software.nokia.com",
		// A label of "0" is an all-digit label, so it masks like any other.
		"0.cloud1.xpress.nokia.com": "#.cloud1.xpress.nokia.com",
		"api-v2.upstox.com":         "api-v2.upstox.com",
	}
	for in, want := range cases {
		if got := FamilyKey(in); got != want {
			t.Errorf("FamilyKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHasNumericLabel(t *testing.T) {
	yes := []string{"0.100.ops.nokia.com", "202.tracking.e360.salesforce.com", "1.example.com", "a.0.example.com"}
	no := []string{"api-v2.upstox.com", "example.com", "0cloud.example.com", "cloud1.xpress.nokia.com"}
	for _, n := range yes {
		if !HasNumericLabel(n) {
			t.Errorf("HasNumericLabel(%q) = false, want true", n)
		}
	}
	for _, n := range no {
		if HasNumericLabel(n) {
			t.Errorf("HasNumericLabel(%q) = true, want false", n)
		}
	}
}

// TestMarkLowConfidenceFlagsSingleSourceFloodSurvivor covers the corroboration
// half of the flood fix: a name one source reported inside a family whose drop
// rate proves fabrication is flagged, not deleted — corroborated names and
// names outside a flood family are untouched.
func TestMarkLowConfidenceFlagsSingleSourceFloodSurvivor(t *testing.T) {
	names := []Name{
		{Name: "9.9.ops.software.nokia.com", Sources: []string{"anubis"}},
		{Name: "10.10.ops.software.nokia.com", Sources: []string{"anubis"}},
		{Name: "real.ops.software.nokia.com", Sources: []string{"anubis", "crtsh"}},
		{Name: "api-v2.upstox.com", Sources: []string{"findomain"}},
	}
	report := FilterReport{Families: []FamilyReport{
		{Template: "#.ops.software.nokia.com", Size: 20, Dropped: 19},
	}}
	markLowConfidence(names, report)
	if !names[0].LowConfidence || !names[1].LowConfidence {
		t.Errorf("single-source flood survivors not flagged: %+v", names[:2])
	}
	if names[2].LowConfidence {
		t.Error("a corroborated name must not be flagged")
	}
	if names[3].LowConfidence {
		t.Error("a name outside the flood family must not be flagged")
	}
}

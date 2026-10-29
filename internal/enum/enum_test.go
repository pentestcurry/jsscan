package enum

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// fakeDNS answers from a map. A missing name returns NXDOMAIN, which is what makes the
// wildcard probe meaningful without touching the network.
type fakeDNS map[string][]string

func (f fakeDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f fakeDNS) LookupCNAME(_ context.Context, host string) (string, error) {
	return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// wildcardDNS resolves every name under example.com — the domain that must trigger the stop.
type wildcardDNS struct{}

func (wildcardDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	if strings.HasSuffix(host, ".example.com") {
		return []string{"203.0.113.5"}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (wildcardDNS) LookupCNAME(_ context.Context, host string) (string, error) {
	return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// stub is a fixed list of records.
type stub struct {
	names []string
	label string
	dns   bool
	err   error
}

func (s stub) Name() string          { return s.label }
func (s stub) ResolvesLiveDNS() bool { return s.dns }
func (s stub) Collect(context.Context, string) ([]string, error) {
	return s.names, s.err
}

// --- the wildcard stop -------------------------------------------------------------

func TestWildcardStopsDNSSourcesButNotPassiveOnes(t *testing.T) {
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{names: []string{"a.example.com"}, label: "passive"},
		stub{names: []string{"b.example.com", "c.example.com"}, label: "dns", dns: true},
	}, wildcardDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Wildcarded {
		t.Fatal("expected the probe to detect the catch-all")
	}
	// CT survives a wildcard: certificates were really issued, a catch-all cannot
	// retroactively invent them.
	if len(res.Names) != 1 || res.Names[0].Name != "a.example.com" {
		t.Fatalf("a passive source must still run: %+v", res.Names)
	}
	// The DNS source is skipped and recorded, not silently absent.
	if len(res.SkippedSources) != 1 || res.SkippedSources[0].Source != "dns" {
		t.Fatalf("a skipped source must be recorded: %+v", res.SkippedSources)
	}
}

func TestAFailedProbeIsNotANegativeProbe(t *testing.T) {
	// Resolver error rather than NXDOMAIN. Treating this as "no wildcard" would let
	// enumeration run without the guard that makes its output trustworthy.
	boom := errResolver{}
	if _, err := WildcardProbe(context.Background(), "example.com", boom); err == nil {
		t.Fatal("a resolver failure must surface, not read as 'no catch-all'")
	}
	_, err := Discover(context.Background(), "example.com", nil, boom)
	if err == nil {
		t.Fatal("Discover must refuse to run when the wildcard probe cannot complete")
	}
}

type errResolver struct{}

func (errResolver) LookupHost(context.Context, string) ([]string, error) {
	return nil, errors.New("resolver unavailable")
}

func (errResolver) LookupCNAME(context.Context, string) (string, error) {
	return "", errors.New("resolver unavailable")
}

// --- normalization ----------------------------------------------------------------

func TestNormalizationCollapsesFormatsOfOneHost(t *testing.T) {
	// Six tools report the same host six ways. These must collapse to one name, or the
	// output reports a merge that never happened.
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{label: "ct", names: []string{
			"API.Example.com",
			"api.example.com.",
			"https://api.example.com/path?q=1",
			"api.example.com:443",
			"*.api.example.com",
		}},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Names) != 1 || res.Names[0].Name != "api.example.com" {
		t.Fatalf("formats did not collapse: %+v", res.Names)
	}
	// The wildcard record was still counted, and its pattern kept.
	if res.Counts.ExcludedAsWildcard != 1 {
		t.Fatalf("wildcard record not counted: %+v", res.Counts)
	}
	if len(res.WildcardPatterns) != 1 || res.WildcardPatterns[0] != "*.api.example.com" {
		t.Fatalf("wildcard pattern not recorded: %+v", res.WildcardPatterns)
	}
}

func TestOutOfDomainRecordsAreCountedSeparately(t *testing.T) {
	// A source returning another org's hostname is a fact about the source. Folding it
	// into an apex count would hide it.
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{label: "ct", names: []string{"example.com", "www.other.com", "a.example.com"}},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.ExcludedAsApex != 1 {
		t.Fatalf("apex not excluded: %+v", res.Counts)
	}
	if res.Counts.ExcludedOutOfDomain != 1 {
		t.Fatalf("foreign host not counted separately: %+v", res.Counts)
	}
}

func TestJunkRecordsAreRejectedNotCoerced(t *testing.T) {
	for _, raw := range []string{
		"1.2.3.4", "notahostname", "", "   ", "under_score", "..", "a..b.example.com",
	} {
		if _, _, ok := NormalizeSubdomain(raw); ok {
			t.Fatalf("%q should not become a candidate host", raw)
		}
	}
}

// --- provenance -------------------------------------------------------------------

func TestNamesCarryTheirSources(t *testing.T) {
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{label: "ct", names: []string{"api.example.com"}},
		stub{label: "assetfinder", names: []string{"api.example.com", "cdn.example.com"}},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Names) != 2 {
		t.Fatalf("want 2 unique names: %+v", res.Names)
	}
	// The overlapping host lists both sources — that agreement is the signal.
	for _, n := range res.Names {
		if n.Name == "api.example.com" && len(n.Sources) != 2 {
			t.Fatalf("overlapping host lost its second source: %+v", n)
		}
	}
	if res.SourceCounts["ct"] != 1 || res.SourceCounts["assetfinder"] != 2 {
		t.Fatalf("per-source counts wrong: %+v", res.SourceCounts)
	}
}

func TestAFailedSourceIsRecordedAndDoesNotEmptyTheRun(t *testing.T) {
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{label: "ct", names: []string{"a.example.com"}},
		stub{label: "broken", err: errors.New("HTTP 502")},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Names) != 1 {
		t.Fatalf("one failed source must not empty the run: %+v", res.Names)
	}
	if len(res.SourceErrors) != 1 || res.SourceErrors[0].Source != "broken" {
		t.Fatalf("the failure must be visible: %+v", res.SourceErrors)
	}
}

// --- the warning that keeps a bad number from being believed -----------------------

func TestDominantSourceWarns(t *testing.T) {
	// 400 records from one source. This is the shape of the real failure: subfinder's "thc"
	// upstream returned 20750 of 20807, none resolvable, all well-formed.
	var many []string
	for i := 0; i < 400; i++ {
		many = append(many, "h"+string(rune('a'+i%26))+string(rune('a'+i/26))+".example.com")
	}
	res, err := Discover(context.Background(), "example.com",
		[]Source{stub{label: "noisy", names: many}}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("a source producing ~all records must raise a warning")
	}
}

func TestEvenlySplitSourcesDoNotWarn(t *testing.T) {
	// A warning that fires on ordinary results trains the reader to ignore warnings.
	var a, b []string
	for i := 0; i < 100; i++ {
		a = append(a, "a"+itoa(i)+".example.com")
		b = append(b, "b"+itoa(i)+".example.com")
	}
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{label: "src-a", names: a},
		stub{label: "src-b", names: b},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("an even split is not suspicious: %+v", res.Warnings)
	}
}

func TestSmallResultsDoNotWarn(t *testing.T) {
	res, err := Discover(context.Background(), "example.com", []Source{
		stub{label: "one", names: []string{"a.example.com"}},
		stub{label: "two", names: []string{"a.example.com"}},
	}, fakeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("three names is normal, not suspicious: %+v", res.Warnings)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

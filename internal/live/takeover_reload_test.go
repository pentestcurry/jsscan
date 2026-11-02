package live

import (
	"context"
	"net"
	"testing"

	"jsscan/internal/dns"
)

// nxResolver answers NXDOMAIN for every name, which is the precondition for a
// takeover candidate.
type nxResolver struct{}

func (nxResolver) LookupHost(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func (nxResolver) LookupCNAME(context.Context, string) (string, error) {
	return "", &net.DNSError{Err: "no such host", IsNotFound: true}
}

func TestTakeoverQuorumMustConfirmNXDOMAIN(t *testing.T) {
	nx := func(context.Context, string) dns.QuorumVerdict { return dns.QuorumNXDOMAIN }
	exists := func(context.Context, string) dns.QuorumVerdict { return dns.QuorumExists }
	unknown := func(context.Context, string) dns.QuorumVerdict { return dns.QuorumUnknown }

	if p, claimable, vulnerable := CheckTakeover(context.Background(), "d999.github.io", "", 0, nxResolver{}, nx); p != "GitHub Pages" || !claimable || !vulnerable {
		t.Errorf("confirmed NXDOMAIN = %q/%v/%v, want GitHub Pages/true/true", p, claimable, vulnerable)
	}
	for name, q := range map[string]dns.QuorumFunc{"exists": exists, "unknown": unknown} {
		if p, _, vulnerable := CheckTakeover(context.Background(), "d999.github.io", "", 0, nxResolver{}, q); p != "" || vulnerable {
			t.Errorf("%s quorum = %q/%v, want no takeover", name, p, vulnerable)
		}
	}
	// Nil keeps the single-resolver behavior for tests and offline runs.
	if p, _, vulnerable := CheckTakeover(context.Background(), "d999.github.io", "", 0, nxResolver{}, nil); p != "GitHub Pages" || !vulnerable {
		t.Errorf("nil quorum = %q/%v, want the resolver's answer", p, vulnerable)
	}
}

func TestLoadTakeoverFingerprints(t *testing.T) {
	saved, savedRev := TakeoverFingerprints()
	defer func() {
		takeoverMu.Lock()
		takeoverSignatures = saved
		takeoverRevision = savedRev
		takeoverMu.Unlock()
	}()

	rev, err := LoadTakeoverFingerprints([]byte(`{
	  "revision": "test-1",
	  "signatures": [
	    {"provider": "Test Provider", "cname_suffixes": [".test.example"], "body_fingerprints": ["not found"]}
	  ]
	}`))
	if err != nil || rev != "test-1" {
		t.Fatalf("load = %q, %v; want test-1", rev, err)
	}
	sigs, gotRev := TakeoverFingerprints()
	if gotRev != "test-1" || len(sigs) != 1 || sigs[0].Provider != "Test Provider" {
		t.Fatalf("fingerprints = %+v rev=%q", sigs, gotRev)
	}
	if !sigs[0].Claimable {
		t.Errorf("a provider outside the non-claimable list should be claimable")
	}
	if p, _, vulnerable := CheckTakeover(context.Background(), "gone.test.example", "", 0, nxResolver{},
		func(context.Context, string) dns.QuorumVerdict { return dns.QuorumNXDOMAIN }); p != "Test Provider" || !vulnerable {
		t.Errorf("loaded signature did not participate: %q/%v", p, vulnerable)
	}

	// Invalid input leaves the active set untouched.
	if _, err := LoadTakeoverFingerprints([]byte(`{"signatures":[]}`)); err == nil {
		t.Error("an empty signature set was accepted")
	}
	sigs, _ = TakeoverFingerprints()
	if len(sigs) != 1 || sigs[0].Provider != "Test Provider" {
		t.Errorf("a failed load changed the set: %+v", sigs)
	}
}

package live

import (
	"context"
	"errors"
	"net"
	"net/http"
	"syscall"
	"testing"
	"time"

	"jsscan/internal/dns"
)

// cnameFake answers CNAMEs and addresses from maps so the dangling paths can be
// exercised without touching DNS.
type cnameFake struct {
	addrs  map[string][]string
	cnames map[string]string
	// records makes the fake satisfy recordResolver.
	mx  map[string][]string
	txt map[string][]string
	ns  map[string][]string
}

func (f cnameFake) LookupHost(_ context.Context, host string) ([]string, error) {
	if ips, ok := f.addrs[host]; ok {
		return append([]string(nil), ips...), nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f cnameFake) LookupCNAME(_ context.Context, host string) (string, error) {
	if c, ok := f.cnames[host]; ok {
		return c, nil
	}
	return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f cnameFake) LookupMX(_ context.Context, host string) ([]*net.MX, error) {
	var out []*net.MX
	for _, h := range f.mx[host] {
		out = append(out, &net.MX{Host: h})
	}
	return out, nil
}

func (f cnameFake) LookupTXT(_ context.Context, host string) ([]string, error) {
	return f.txt[host], nil
}

func (f cnameFake) LookupNS(_ context.Context, host string) ([]*net.NS, error) {
	var out []*net.NS
	for _, h := range f.ns[host] {
		out = append(out, &net.NS{Host: h})
	}
	return out, nil
}

func probeOpts(r dns.Resolver) Options {
	return Options{
		Resolver:       r,
		ResolveTimeout: 500 * time.Millisecond,
		ProbeTimeout:   500 * time.Millisecond,
	}
}

func TestDanglingCNAMENonClaimableDoesNotWarn(t *testing.T) {
	r := cnameFake{
		cnames: map[string]string{"gone.example": "d123abc.cloudfront.net"},
	}
	got := probeOne(context.Background(), "gone.example", probeOpts(r), &http.Client{})

	if got.Status != StatusDangling {
		t.Fatalf("status = %q, want %q (reason %q)", got.Status, StatusDangling, got.Reason)
	}
	if got.CNAME != "d123abc.cloudfront.net" {
		t.Errorf("cname dropped: %q", got.CNAME)
	}
	if got.TakeoverProvider != "AWS CloudFront" {
		t.Errorf("provider = %q, want AWS CloudFront", got.TakeoverProvider)
	}
	if got.TakeoverClaimable {
		t.Errorf("CloudFront must not be claimable")
	}
	if got.Warning != "" {
		t.Errorf("non-claimable dangling record must not warn, got %q", got.Warning)
	}
	if got.DNSRecords["CNAME"] == nil {
		t.Errorf("cname should be recorded in dns_records, got %v", got.DNSRecords)
	}
}

func TestDanglingClaimableProviderWarns(t *testing.T) {
	r := cnameFake{
		cnames: map[string]string{"gone.example": "assets.s3.amazonaws.com"},
	}
	got := probeOne(context.Background(), "gone.example", probeOpts(r), &http.Client{})

	if got.Status != StatusDangling {
		t.Fatalf("status = %q, want %q", got.Status, StatusDangling)
	}
	if got.TakeoverProvider != "AWS S3" {
		t.Errorf("provider = %q, want AWS S3", got.TakeoverProvider)
	}
	if !got.TakeoverClaimable || !got.TakeoverVulnerable {
		t.Errorf("S3 dangling record should be claimable and flagged: %+v", got)
	}
	if got.Warning == "" {
		t.Errorf("claimable dangling record should warn")
	}
}

// A live provider response is not a takeover. This is the upstox mlcdn case: a
// healthy CloudFront edge answering 403 used to be reported as vulnerable because
// the signature matched on status code alone.
func TestResolvingProviderTargetWith403IsNotTakeover(t *testing.T) {
	r := cnameFake{
		addrs:  map[string][]string{"d999.cloudfront.net": {"127.0.0.1"}},
		cnames: map[string]string{"live.example": "d999.cloudfront.net"},
	}
	provider, claimable, vulnerable := CheckTakeover(context.Background(), "d999.cloudfront.net", "Forbidden", 403, r, nil)
	if vulnerable {
		t.Errorf("live provider target flagged as takeover: provider=%q claimable=%v", provider, claimable)
	}
}

// A live CloudFront distribution answers its generic error page when the origin is broken,
// which matches the signature body fingerprint. It is still not a takeover: the distribution
// exists, and nobody else can claim an AWS-assigned hostname.
func TestResolvingCloudFrontOriginErrorIsNotTakeover(t *testing.T) {
	r := cnameFake{addrs: map[string][]string{"d999.cloudfront.net": {"127.0.0.1"}}}

	provider, claimable, vulnerable := CheckTakeover(context.Background(), "d999.cloudfront.net", "The request could not be satisfied", 502, r, nil)
	if vulnerable {
		t.Errorf("live distribution flagged as a takeover: provider=%q claimable=%v", provider, claimable)
	}
	if claimable {
		t.Errorf("CloudFront must never be claimable")
	}
}

// A transient resolver error must never be read as a dangling record.
func TestTransientResolverErrorIsNotNXDOMAIN(t *testing.T) {
	_, confirmed := cnameTargetState(context.Background(), errResolver{}, "flaky.example", nil)
	if confirmed {
		t.Errorf("timeout must not count as confirmed NXDOMAIN")
	}
}

type errResolver struct{}

func (errResolver) LookupHost(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{Err: "timeout", Name: "flaky.example", IsTimeout: true}
}

func (errResolver) LookupCNAME(context.Context, string) (string, error) {
	return "", errors.New("timeout")
}

func TestRecordsWithoutAddressAreDNSOnly(t *testing.T) {
	r := cnameFake{
		mx: map[string][]string{"mail.example": {"mx1.mailprovider.net."}},
	}
	got := probeOne(context.Background(), "mail.example", probeOpts(r), &http.Client{})

	if got.Status != StatusDNSOnly {
		t.Fatalf("status = %q, want %q (reason %q)", got.Status, StatusDNSOnly, got.Reason)
	}
	if len(got.DNSRecords["MX"]) != 1 {
		t.Errorf("MX records not recorded: %v", got.DNSRecords)
	}
}

func TestNoRecordsIsConfirmedDead(t *testing.T) {
	got := probeOne(context.Background(), "nothing.example", probeOpts(cnameFake{}), &http.Client{})
	if got.Status != StatusDead {
		t.Fatalf("status = %q, want %q", got.Status, StatusDead)
	}
	if got.Reason != "nxdomain" {
		t.Errorf("reason = %q, want nxdomain", got.Reason)
	}
}

// A single transient failure must not mark a live name dead.
type flakyResolver struct {
	calls int
}

func (f *flakyResolver) LookupHost(_ context.Context, _ string) ([]string, error) {
	f.calls++
	if f.calls == 1 {
		return nil, &net.DNSError{Err: "timeout", Name: "flaky.example", IsTimeout: true}
	}
	return []string{"127.0.0.1"}, nil
}

func (f *flakyResolver) LookupCNAME(context.Context, string) (string, error) {
	return "", errors.New("no cname")
}

func TestResolveHostRetriesTransientFailure(t *testing.T) {
	f := &flakyResolver{}
	ips, reason := resolveHost(context.Background(), "flaky.example", probeOpts(f))
	if len(ips) == 0 {
		t.Fatalf("retry did not recover the name: reason=%q calls=%d", reason, f.calls)
	}
	if f.calls != 2 {
		t.Errorf("calls = %d, want 2", f.calls)
	}
}

func TestClassifyProbeErr(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"refused", syscall.ECONNREFUSED, "refused"},
		{"timeout", context.DeadlineExceeded, "timeout"},
		{"tls", errors.New(`tls: first record does not look like a TLS handshake`), "tls-error"},
		{"nil", nil, ""},
	}
	for _, c := range cases {
		if got := classifyProbeErr(c.err); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

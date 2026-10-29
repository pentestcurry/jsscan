package live

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeResolver map[string][]string

func (f fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	ips, ok := f[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return append([]string(nil), ips...), nil
}

func (f fakeResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestCheckClassifiesDNSAndHTTP(t *testing.T) {
	aliveSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/next")
		w.WriteHeader(http.StatusFound)
	}))
	defer aliveSrv.Close()

	noHTTPIP := "127.0.0.1"
	aliveHost := "alive.example"
	deadHost := "dead.example"
	noHTTPHost := "nohttp.example"

	aliveURLHost := aliveSrv.Listener.Addr().String()
	// TLS server is ip:port; map our name to loopback and rewrite transport dials.
	r := fakeResolver{
		aliveHost:  {"127.0.0.1"},
		noHTTPHost: {noHTTPIP},
	}

	tr := aliveSrv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	// Force HTTPS for aliveHost to the test server port.
	_, port, err := net.SplitHostPort(aliveURLHost)
	if err != nil {
		t.Fatal(err)
	}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		switch host {
		case aliveHost, "127.0.0.1":
			d := net.Dialer{Timeout: time.Second}
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		default:
			// Closed port → connection refused → no_http.
			d := net.Dialer{Timeout: 200 * time.Millisecond}
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", "1"))
		}
	}

	res, err := Check(context.Background(), "example", []string{
		aliveHost,
		deadHost,
		noHTTPHost,
		aliveHost, // duplicate
		"*.wild.example",
	}, Options{
		Concurrency:    4,
		ResolveTimeout: time.Second,
		ProbeTimeout:   time.Second,
		Resolver:       r,
		Transport:      tr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.Alive != 1 || res.Counts.Dead != 1 || res.Counts.NoHTTP != 1 {
		t.Fatalf("counts = %+v", res.Counts)
	}
	byHost := map[string]Host{}
	for _, h := range res.Hosts {
		byHost[h.Host] = h
	}
	if byHost[aliveHost].Status != StatusAlive || byHost[aliveHost].Code != http.StatusFound {
		t.Fatalf("alive = %+v", byHost[aliveHost])
	}
	if byHost[deadHost].Status != StatusDead {
		t.Fatalf("dead = %+v", byHost[deadHost])
	}
	if byHost[noHTTPHost].Status != StatusNoHTTP {
		t.Fatalf("no_http = %+v", byHost[noHTTPHost])
	}
	if len(res.Warnings) == 0 {
		t.Fatal("expected duplicate/invalid warnings")
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"API.Example.COM.":        "api.example.com",
		"https://a.example.com/x": "a.example.com",
		"b.example.com:443":       "b.example.com",
		"*.c.example.com":         "",
		"":                        "",
	}
	for in, want := range cases {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTLSLeafValidSelfSigned(t *testing.T) {
	certPEM, keyPEM := mustSelfSigned(t, "bad.example")
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	if tlsLeafValid(state, "bad.example") {
		t.Fatal("self-signed cert should not verify against system roots")
	}
}

func mustSelfSigned(t *testing.T, dnsName string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestCancelledRunMarksNotChecked(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := Check(ctx, "example", []string{"a.example", "b.example"}, Options{
		Resolver: fakeResolver{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Counts.NotChecked != 2 {
		t.Fatalf("counts = %+v", res.Counts)
	}
}

func TestDNSReason(t *testing.T) {
	if dnsReason(&net.DNSError{IsNotFound: true}) != "nxdomain" {
		t.Fatal()
	}
	if dnsReason(context.DeadlineExceeded) != "dns timeout" {
		t.Fatal()
	}
	if dnsReason(errors.New("other")) != "dns error" {
		t.Fatal()
	}
}

func TestWildcardMatcherDNSOnly(t *testing.T) {
	// Test DNS-only wildcard match: host resolves to IPs in wildcard set but no HTTP
	wildcardMatcher := &WildcardMatcher{
		IPs: map[string]struct{}{
			"192.0.2.1": {},
			"192.0.2.2": {},
		},
		StatusCode:    200,
		ResponseHash:  "abc123",
		ContentLength: 1000,
	}

	resolver := fakeResolver{
		"clone.example": {"192.0.2.1"},
		"real.example":  {"203.0.113.1"}, // Different IP
	}

	// Create a transport that always fails (no HTTP)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	}

	res, err := Check(context.Background(), "example", []string{
		"clone.example", // Should match wildcard (DNS-only)
		"real.example",  // Should be no_http (different IP)
	}, Options{
		Concurrency:     2,
		Resolver:        resolver,
		Transport:       tr,
		ProbeTimeout:    time.Second,
		WildcardMatcher: wildcardMatcher,
	})
	if err != nil {
		t.Fatal(err)
	}

	byHost := map[string]Host{}
	for _, h := range res.Hosts {
		byHost[h.Host] = h
	}

	// clone.example should be wildcard_clone (DNS-only match)
	if byHost["clone.example"].Status != StatusWildcardClone {
		t.Errorf("clone.example: got %s, want wildcard_clone", byHost["clone.example"].Status)
	}

	// real.example should be no_http (different IP, no HTTP)
	if byHost["real.example"].Status != StatusNoHTTP {
		t.Errorf("real.example: got %s, want no_http", byHost["real.example"].Status)
	}
}

func TestWildcardMatcherHTTPMatch(t *testing.T) {
	// Test HTTP wildcard match: same status code and content length within 2%
	wildcardMatcher := &WildcardMatcher{
		IPs: map[string]struct{}{
			"192.0.2.1": {},
		},
		StatusCode:    200,
		ResponseHash:  "abc123",
		ContentLength: 1000,
	}

	// Mock HTTP server that returns body of length ~1000 (within 2%)
	serverBody := strings.Repeat("x", 1010) // 1% larger
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(serverBody))
	}))
	defer srv.Close()

	resolver := fakeResolver{
		"clone.example": {"192.0.2.1"},
	}

	// Parse server URL to get port
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			if host == "clone.example" || host == "192.0.2.1" {
				d := net.Dialer{Timeout: time.Second}
				return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
			}
			d := net.Dialer{Timeout: 200 * time.Millisecond}
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", "1"))
		},
	}

	res, err := Check(context.Background(), "example", []string{"clone.example"}, Options{
		Concurrency:     1,
		Resolver:        resolver,
		Transport:       tr,
		ProbeTimeout:    time.Second,
		WildcardMatcher: wildcardMatcher,
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(res.Hosts) != 1 {
		t.Fatalf("expected 1 host, got %d", len(res.Hosts))
	}

	// Should be wildcard_clone due to HTTP match (same status, content length within 2%)
	if res.Hosts[0].Status != StatusWildcardClone {
		t.Errorf("got %s, want wildcard_clone", res.Hosts[0].Status)
	}
}

func TestWildcardMatcherNoMatchDifferentStatus(t *testing.T) {
	// Test that different HTTP status code prevents wildcard match
	wildcardMatcher := &WildcardMatcher{
		IPs: map[string]struct{}{
			"192.0.2.1": {},
		},
		StatusCode:    200,
		ResponseHash:  "abc123",
		ContentLength: 1000,
	}

	// Mock HTTP server that returns 404
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("Not Found"))
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	resolver := fakeResolver{
		"different.example": {"192.0.2.1"},
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			if host == "different.example" || host == "192.0.2.1" {
				d := net.Dialer{Timeout: time.Second}
				return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
			}
			d := net.Dialer{Timeout: 200 * time.Millisecond}
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", "1"))
		},
	}

	res, err := Check(context.Background(), "example", []string{"different.example"}, Options{
		Concurrency:     1,
		Resolver:        resolver,
		Transport:       tr,
		ProbeTimeout:    time.Second,
		WildcardMatcher: wildcardMatcher,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Should be alive (not wildcard_clone) because status code differs
	if res.Hosts[0].Status != StatusAlive {
		t.Errorf("got %s, want alive (status code differs from wildcard)", res.Hosts[0].Status)
	}
}

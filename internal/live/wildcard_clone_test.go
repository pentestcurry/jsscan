package live

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestWildcardCloneMatchesOnTheSameFingerprintBytes pins the live half of the
// clone fix: a host that answers with the catch-all body must be recorded as
// a clone, not as an alive host, even when the body is larger than the
// fingerprint window.
//
// The matcher here is built the way the wildcard profile builds it — the hash
// of the first 4096 bytes — so a live stage that read a different number of
// bytes would stop matching and every catch-all host would come back alive.
func TestWildcardCloneMatchesOnTheSameFingerprintBytes(t *testing.T) {
	body := make([]byte, 10000)
	for i := range body {
		body[i] = byte('a' + i%26)
	}
	prefix := body[:4096]
	sum := sha256.Sum256(prefix)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: time.Second}
		return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	host := "clone.example"
	r := fakeResolver{host: {"127.0.0.1"}}
	opts := probeOpts(r)
	opts.WildcardMatcher = &WildcardMatcher{
		// The resolved IP is not the wildcard's, so the DNS rule does not fire
		// and the response-fingerprint rule has to do the work.
		IPs:           map[string]struct{}{"203.0.113.5": {}},
		StatusCode:    http.StatusOK,
		ResponseHash:  hex.EncodeToString(sum[:]),
		ContentLength: int64(len(prefix)),
	}

	got := probeOne(context.Background(), host, opts, client)
	if got.Status != StatusWildcardClone {
		t.Fatalf("status = %q, want %q (reason %q)", got.Status, StatusWildcardClone, got.Reason)
	}
	if got.ResponseHash == "" {
		t.Error("the clone row must still record the response hash it matched")
	}
}

// TestWildcardCloneLeavesADifferentBodyAlive is the other half: the rule
// compares fingerprints, so a host that answers with its own content is not a
// clone and must stay alive.
func TestWildcardCloneLeavesADifferentBodyAlive(t *testing.T) {
	catchAll := make([]byte, 10000)
	for i := range catchAll {
		catchAll[i] = byte('a' + i%26)
	}
	sum := sha256.Sum256(catchAll[:4096])

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("this host has its own content and its own length"))
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: time.Second}
		return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	host := "real.example"
	r := fakeResolver{host: {"127.0.0.1"}}
	opts := probeOpts(r)
	opts.WildcardMatcher = &WildcardMatcher{
		IPs:           map[string]struct{}{"203.0.113.5": {}},
		StatusCode:    http.StatusOK,
		ResponseHash:  hex.EncodeToString(sum[:]),
		ContentLength: 4096,
	}

	got := probeOne(context.Background(), host, opts, client)
	if got.Status != StatusAlive {
		t.Fatalf("status = %q, want %q (reason %q)", got.Status, StatusAlive, got.Reason)
	}
}

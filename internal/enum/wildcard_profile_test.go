package enum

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

// TestWildcardProfileHashesTheSameBytesTheLiveStageReads is the fix for a
// clone filter that silently stopped working.
//
// The profile hashed the first 64 KiB of the catch-all body while the live
// probe hashed the first 4 KiB. For any page over 4 KiB the two hashes could
// never be equal, so the clone filter matched nothing and every catch-all host
// was reported alive — 88 of crowdin.com's 104 "alive" hosts were one
// landing page.
//
// The number 4096 is written out here on purpose: if either side changes its
// fingerprint length, this test fails.
func TestWildcardProfileHashesTheSameBytesTheLiveStageReads(t *testing.T) {
	body := make([]byte, 10000)
	for i := range body {
		body[i] = byte('a' + i%26)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	old := wildcardProbeClient
	wildcardProbeClient = func() *http.Client {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: time.Second}
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		}
		return &http.Client{
			Timeout:       5 * time.Second,
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	defer func() { wildcardProbeClient = old }()

	profile, err := WildcardProbeProfile(context.Background(), "example.com", wildcardDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if profile == nil {
		t.Fatal("expected a wildcard profile")
	}
	sum := sha256.Sum256(body[:4096])
	want := hex.EncodeToString(sum[:])
	if profile.ResponseHash != want {
		t.Errorf("ResponseHash = %s, want the hash of the first 4096 bytes (%s)", profile.ResponseHash, want)
	}
	if profile.ContentLength != 4096 {
		t.Errorf("ContentLength = %d, want 4096", profile.ContentLength)
	}
}

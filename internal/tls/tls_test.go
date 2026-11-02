package tls

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestClientConfigHashStableAndFormatted(t *testing.T) {
	cfg := &tls.Config{MaxVersion: tls.VersionTLS13}
	a := clientConfigHash(cfg)
	b := clientConfigHash(cfg)
	if a != b {
		t.Errorf("clientConfigHash not deterministic: %s != %s", a, b)
	}
	if len(a) != 64 {
		t.Errorf("clientConfigHash length = %d, want 64 (sha256 hex)", len(a))
	}
}

func TestServerHelloHashStable(t *testing.T) {
	state := tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256}
	a := serverHelloHash(state)
	b := serverHelloHash(state)
	if a != b || len(a) != 64 {
		t.Errorf("serverHelloHash = %s (len %d), want stable 64-char hex", a, len(a))
	}
}

func TestJoinUint16(t *testing.T) {
	if got := joinUint16([]uint16{1, 2, 3}); got != "1-2-3" {
		t.Errorf("joinUint16 = %q, want 1-2-3", got)
	}
	if got := joinUint16(nil); got != "" {
		t.Errorf("joinUint16(nil) = %q, want empty", got)
	}
}

func TestTLSVersionString(t *testing.T) {
	cases := map[uint16]string{
		tls.VersionTLS10: "TLS 1.0",
		tls.VersionTLS11: "TLS 1.1",
		tls.VersionTLS12: "TLS 1.2",
		tls.VersionTLS13: "TLS 1.3",
	}
	for v, want := range cases {
		if got := tlsVersionString(v); got != want {
			t.Errorf("tlsVersionString(%#x) = %q, want %q", v, got, want)
		}
	}
	if got := tlsVersionString(0x0300); !strings.HasPrefix(got, "Unknown") {
		t.Errorf("tlsVersionString(unknown) = %q, want Unknown prefix", got)
	}
}

func TestAnalyzeTLSHandshake(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	host, port, err := hostPortFromURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	info, err := AnalyzeTLS(context.Background(), host, port)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Valid {
		t.Fatalf("AnalyzeTLS valid=false, error=%q", info.Error)
	}
	if info.Version == "" {
		t.Error("Version is empty")
	}
	if info.CipherSuite == "" {
		t.Error("CipherSuite is empty")
	}
	if len(info.Certificates) == 0 {
		t.Fatal("no certificates parsed")
	}
	cert := info.Certificates[0]
	if cert.Subject == "" || cert.SHA256Fingerprint == "" {
		t.Errorf("cert parse incomplete: %+v", cert)
	}
	if len(cert.SHA256Fingerprint) != 64 {
		t.Errorf("fingerprint length = %d, want 64", len(cert.SHA256Fingerprint))
	}
	if info.ClientConfigHash == "" || info.ServerHelloHash == "" {
		t.Error("client-config / ServerHello hash empty")
	}
	if info.JA4S == "" {
		t.Error("JA4S empty on a loopback handshake (the ServerHello was not parsed)")
	}
	if info.HandshakeTime < 0 {
		t.Error("negative handshake time")
	}
	if info.CheckedAt.IsZero() {
		t.Error("CheckedAt is zero")
	}
}

func TestAnalyzeTLSRefusedConnection(t *testing.T) {
	// Nothing listens on port 1 of loopback; the function must return
	// an error-free TLSInfo carrying the dial failure.
	info, err := AnalyzeTLS(context.Background(), "127.0.0.1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if info.Valid {
		t.Error("expected invalid TLS info for a refused connection")
	}
	if info.Error == "" {
		t.Error("expected an error message for a refused connection")
	}
}

func hostPortFromURL(raw string) (string, int, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0, err
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, err
	}
	return host, port, nil
}

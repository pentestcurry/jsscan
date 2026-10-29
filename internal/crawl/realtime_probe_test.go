package crawl

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// swapToLoopbackWSDial swaps the netguard-pinned dialer for a plain one so the probe can
// reach a loopback httptest server (netguard refuses loopback by design).
func swapToLoopbackWSDial(t *testing.T) {
	t.Helper()
	orig := wsDial
	wsDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { wsDial = orig })
}

// A server that completes the upgrade (101) verifies as "connected".
func TestWebSocketProbeConnected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") || r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "not an upgrade", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		buf.Flush()
	}))
	defer srv.Close()
	swapToLoopbackWSDial(t)

	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://")
	if got := ProbeWebSocket(context.Background(), wsURL, 3*time.Second); got != WSConnected {
		t.Fatalf("ProbeWebSocket = %q, want %q", got, WSConnected)
	}
}

// A 401/403 at the handshake verifies as "auth_required".
func TestWebSocketProbeAuthRequired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()
	swapToLoopbackWSDial(t)

	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://")
	if got := ProbeWebSocket(context.Background(), wsURL, 3*time.Second); got != WSAuthRequired {
		t.Fatalf("ProbeWebSocket = %q, want %q", got, WSAuthRequired)
	}
}

package crawl

import (
	"bufio"
	"context"
	cryptorand "crypto/rand"
	cryptotls "crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"jsscan/internal/netguard"
)

// WebSocket handshake verdicts recorded against ws-discovery URL rows. A probe only
// opens the handshake and closes; it never sends a frame, so "connected" means the
// endpoint accepted the upgrade, not that anything was exchanged over it.
const (
	WSConnected    = "connected"
	WSAuthRequired = "auth_required"
	WSRefused      = "refused"
	WSTLSError     = "tls_error"
)

// wsProbeTimeout bounds one handshake.
const wsProbeTimeout = 5 * time.Second

// wsDial is netguard's pinned dialer in production; a test swaps it to reach a loopback
// listener, since netguard refuses loopback and private addresses by design.
var wsDial = netguard.DialContext

// ProbeWebSocket performs the opening handshake of a websocket endpoint and returns a
// verdict. Only the handshake is attempted — no frame is ever sent — and the socket is
// closed immediately after the status line. The dial is netguard-pinned, so a
// private-address endpoint is refused before any packet leaves.
func ProbeWebSocket(ctx context.Context, rawURL string, timeout time.Duration) string {
	if timeout <= 0 {
		timeout = wsProbeTimeout
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return WSRefused
	}
	secure := strings.EqualFold(u.Scheme, "wss")
	if !secure && !strings.EqualFold(u.Scheme, "ws") {
		return WSRefused
	}
	port := u.Port()
	if port == "" {
		if secure {
			port = "443"
		} else {
			port = "80"
		}
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := wsDial(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return WSRefused
	}
	defer conn.Close()

	if secure {
		tconn := cryptotls.Client(conn, &cryptotls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true}) //nolint:gosec
		if err := tconn.HandshakeContext(ctx); err != nil {
			return WSTLSError
		}
		conn = tconn
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	key := make([]byte, 16)
	if _, err := cryptorand.Read(key); err != nil {
		return WSRefused
	}
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + base64.StdEncoding.EncodeToString(key) + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return WSRefused
	}

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && line == "" {
		return WSRefused
	}
	if fields := strings.Fields(line); len(fields) >= 2 {
		switch fields[1] {
		case "101":
			return WSConnected
		case "401", "403":
			return WSAuthRequired
		}
	}
	return WSRefused
}

var (
	// wsLiteralRe matches any inline ws:// or wss:// literal, the most reliable
	// signal that real-time traffic exists at that address.
	wsLiteralRe = regexp.MustCompile(`\b(ws|wss)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{1,200}`)
	// wsApiCallsRe matches the constructor calls that open realtime channels:
	// new WebSocket("…"), socket.io's io("…"), and new EventSource("…").
	// The argument capture is bounded so a minified bundle cannot inflate it.
	wsApiCallsRe = regexp.MustCompile(`(?i)(?:new\s+WebSocket|new\s+EventSource|\bio)\s*\(\s*["'` + "`" + `]([^"'` + "`" + `\n]{1,200})["'` + "`" + `]`)
)

// extractRealtimeEndpoints records the ws/wss endpoints a script opens. The
// http(s) scheme arguments of EventSource and Socket.io are normalized to
// wss/ws — that is what the browser actually sends on those channels — and a
// relative or host-relative argument resolves against the script's own origin.
// Records carry source `ws-discovery` and stay Unverified: a websocket channel
// is not something an HTTP GET probe can meaningfully verify.
func extractRealtimeEndpoints(js string, sourceURL string) []URLRecord {
	hits := make(map[string]bool, 4)
	var out []URLRecord

	add := func(raw, host, kind string) {
		raw = strings.TrimSpace(raw)
		raw = strings.TrimSuffix(raw, "/")
		if raw == "" || len(raw) > 250 {
			return
		}
		lower := strings.ToLower(raw)
		if !strings.HasPrefix(lower, "ws://") && !strings.HasPrefix(lower, "wss://") {
			return
		}
		if !wsHostDialable(raw) {
			return
		}
		if hits[lower] {
			return
		}
		hits[lower] = true
		out = append(out, URLRecord{
			Kind:          "route",
			Source:        "ws-discovery",
			URL:           raw,
			CandidateType: kind,
			Host:          wsHost(raw, host),
			Unverified:    true,
		})
	}

	for _, m := range wsLiteralRe.FindAllString(js, 20) {
		add(m, "", "ws-literal")
	}
	host := hostOf(sourceURL)
	for _, m := range wsApiCallsRe.FindAllStringSubmatch(js, 20) {
		arg := m[1]
		lower := strings.ToLower(arg)
		switch {
		case strings.HasPrefix(lower, "ws://"), strings.HasPrefix(lower, "wss://"):
			add(arg, host, "ws")
		case strings.HasPrefix(lower, "https://"):
			add("wss://"+arg[len("https://"):], host, "ws")
		case strings.HasPrefix(lower, "http://"):
			add("ws://"+arg[len("http://"):], host, "ws")
		case strings.HasPrefix(arg, "//") && host != "":
			add("wss:"+arg, host, "ws")
		case strings.HasPrefix(arg, "/") && host != "":
			scheme := "wss"
			if sourceSchemeOf(sourceURL) == "http" {
				scheme = "ws"
			}
			add(scheme+"://"+host+arg, host, "ws")
		}
	}
	return out
}

// wsHost reads the host out of a realtime URL, falling back to the source
// file's host when the endpoint is relative and was already resolved.
func wsHost(raw, fallback string) string {
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return fallback
}

// wsHostDialable rejects "endpoints" whose authority is not a dial-able host.
// Minified code builds websocket URLs by concatenation — `wss://api."+e+".example.com`
// — and the quoted fragment before the concatenation is a legal match for the
// literal pattern, so the crawler used to store a `wss://api.` row. Every
// dot-separated host label must be non-empty: truncations (`api.`) and
// double-dot artifacts (`a..b`) fail, real hosts pass.
func wsHostDialable(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(u.Hostname()), ".") {
		if label == "" {
			return false
		}
	}
	return true
}

// sourceSchemeOf reads the scheme of the file these literals came from, which
// is the same-origin scheme a relative realtime URL resolves against.
func sourceSchemeOf(raw string) string {
	i := strings.Index(raw, "://")
	if i <= 0 {
		return "https"
	}
	return strings.ToLower(raw[:i])
}

// Package netguard provides an outbound dialer that only connects to public IPs.
package netguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var blockedPrefixes = mustPrefixes([]string{
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
	"198.51.100.0/24", "192.88.99.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32",
})

// DialContext resolves hostnames itself, rejects any non-public answer, then dials
// the selected address directly so a second DNS lookup cannot rebind the connection.
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := resolvePublic(ctx, host)
	if err != nil {
		return nil, err
	}

	dialer := net.Dialer{Timeout: 3 * time.Second, KeepAlive: 0}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// Resolve returns the public addresses for host, applying the same policy DialContext
// applies.
//
// It exists for the out-of-process renderer: a browser child cannot be given this
// package's dialer, so the caller resolves here and hands the address to the browser
// (--host-resolver-rules), which means the browser cannot be rebound to a private
// address by a second lookup.
func Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return resolvePublic(ctx, host)
}

func resolvePublic(ctx context.Context, host string) ([]netip.Addr, error) {
	ips := make([]netip.Addr, 0, 4)
	if ip, err := netip.ParseAddr(strings.TrimSuffix(host, ".")); err == nil {
		ips = append(ips, ip.Unmap())
	} else {
		resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, "."))
		if err != nil {
			return nil, err
		}
		ips = resolved
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses for %s", host)
	}
	for _, ip := range ips {
		if !publicIP(ip) {
			return nil, fmt.Errorf("blocked non-public address for %s", host)
		}
	}
	return ips, nil
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func mustPrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

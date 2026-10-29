package main

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// withLocalAccess restricts access to loopback addresses only.
func withLocalAccess(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(r.Host) {
			http.Error(w, "local access only", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			if err != nil || u.User != nil || u.Host == "" ||
				!strings.EqualFold(u.Scheme, scheme) || !strings.EqualFold(u.Host, r.Host) || !isLoopbackHost(u.Host) {
				http.Error(w, "same-origin requests only", http.StatusForbidden)
				return
			}
		}
		if r.Method == http.MethodOptions {
			http.Error(w, "cross-origin requests are disabled", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return isLoopbackName(host)
}

func isLoopbackHost(hostPort string) bool {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = strings.Trim(hostPort, "[]")
	}
	return isLoopbackName(host)
}

func isLoopbackName(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	// Strip IPv6 zone ID (e.g., fe80::1%eth0)
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i]
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

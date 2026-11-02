package netvapt

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

// OSHint mirrors the helper's TTL classification. It is duplicated here on
// purpose: the stored inventory outlives the probe's stdout, and the UI must be
// able to explain a device without re-running anything.
func OSHint(ttl int) string {
	switch {
	case ttl <= 0:
		return ""
	case ttl <= 32:
		return "embedded/network device"
	case ttl <= 64:
		return "Linux/Unix"
	case ttl <= 128:
		return "Windows"
	default:
		return "network device"
	}
}

// enrichHostnames fills Host.Hostnames from reverse DNS. It is best-effort: a
// device with no PTR simply has no hostname, which is not an error.
func enrichHostnames(ctx context.Context, hosts []Host, concurrency int) {
	if concurrency <= 0 {
		concurrency = 8
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	resolver := net.DefaultResolver
	for i := range hosts {
		if hosts[i].IP == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(h *Host) {
			defer wg.Done()
			defer func() { <-sem }()
			nctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			names, err := resolver.LookupAddr(nctx, h.IP)
			if err != nil {
				return
			}
			for _, name := range names {
				name = strings.TrimSuffix(name, ".")
				if name != "" && !containsString(h.Hostnames, name) {
					h.Hostnames = append(h.Hostnames, name)
				}
			}
		}(&hosts[i])
	}
	wg.Wait()
}

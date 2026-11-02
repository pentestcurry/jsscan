package live

import (
	"context"
	"sync"

	"jsscan/internal/dns"
)

// maxECHLookupsPerRun bounds the HTTPS-RR queries a scan makes. Each is one
// DoH request to a public resolver, so a 5,000-host estate cannot turn the ECH
// inventory into a resolver sweep.
const maxECHLookupsPerRun = 100

// applyECH asks the HTTPS RR of every alive host for an ECH config, at most cap
// hosts (default maxECHLookupsPerRun), eight at a time. A failed lookup leaves
// the field false: "not advertised" is only claimed when the answer was read.
func applyECH(ctx context.Context, hosts []Host, lookup dns.ECHFunc, cap int) {
	if lookup == nil {
		return
	}
	if cap <= 0 {
		cap = maxECHLookupsPerRun
	}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	attempts := 0
	for i := range hosts {
		if hosts[i].Status != StatusAlive && hosts[i].Status != StatusAliveRestricted {
			continue
		}
		if attempts >= cap {
			break
		}
		attempts++
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ok, err := lookup(ctx, hosts[i].Host); err == nil {
				hosts[i].ECHAdvertised = ok
			}
		}(i)
	}
	wg.Wait()
}

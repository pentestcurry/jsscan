package brute

import (
	"context"
	"math/rand"
	"sync"
	"time"

	"jsscan/internal/dns"
)

type DNSBruteforceSource struct {
	Resolver     dns.Resolver
	Wordlist     []string
	Permutations bool
	MaxNames     int
	Concurrency  int
	RateLimit    time.Duration
}

func (d DNSBruteforceSource) Name() string {
	if d.Permutations {
		return "dns-bruteforce-perm"
	}
	return "dns-bruteforce"
}

func (d DNSBruteforceSource) ResolvesLiveDNS() bool {
	return true
}

func (d DNSBruteforceSource) Collect(ctx context.Context, domain string) ([]string, error) {
	if d.Resolver == nil {
		d.Resolver = dns.NetResolver{}
	}
	if d.Concurrency <= 0 {
		d.Concurrency = 200
	}
	if d.RateLimit <= 0 {
		d.RateLimit = 5 * time.Millisecond
	}
	if d.MaxNames <= 0 {
		d.MaxNames = 50000
	}

	var candidates []string
	if d.Permutations {
		perm := NewPermutator()
		for _, base := range d.Wordlist {
			candidates = append(candidates, perm.Generate(base+"."+domain)...)
		}
	} else {
		wp := NewWordlistPermutator(d.Wordlist)
		candidates = wp.Combine(domain, d.MaxNames)
	}

	if len(candidates) > d.MaxNames {
		rand.Shuffle(len(candidates), func(i, j int) {
			candidates[i], candidates[j] = candidates[j], candidates[i]
		})
		candidates = candidates[:d.MaxNames]
	}

	type result struct {
		name string
		ips  []string
		err  error
	}

	results := make(chan result, d.Concurrency)
	sem := make(chan struct{}, d.Concurrency)
	var wg sync.WaitGroup
	limiter := time.NewTicker(d.RateLimit)
	defer limiter.Stop()

	go func() {
		for _, name := range candidates {
			select {
			case <-ctx.Done():
				return
			case <-limiter.C:
				sem <- struct{}{}
				wg.Add(1)
				go func(n string) {
					defer wg.Done()
					defer func() { <-sem }()
					ips, err := d.Resolver.LookupHost(ctx, n)
					results <- result{name: n, ips: ips, err: err}
				}(name)
			}
		}
		wg.Wait()
		close(results)
	}()

	var alive []string
	for r := range results {
		if r.err == nil && len(r.ips) > 0 {
			alive = append(alive, r.name)
		}
	}
	return alive, nil
}

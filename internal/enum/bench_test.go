package enum

import (
	"context"
	"fmt"
	"testing"
)

// The merge is the only hot path in this package: everything else is a network call. It
// runs once per raw record from every source, and subfinder has been observed returning
// 20,000+ records for a single domain, so its cost is worth measuring rather than assuming.

func benchRecords(n int) []string {
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = fmt.Sprintf("host-%d.sub%d.example.com", i, i%50)
	}
	return out
}

func BenchmarkMerge(b *testing.B) {
	raw := benchRecords(20000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := &Result{Domain: "example.com"}
		merge(res, make(map[string]int, len(raw)), "subfinder", raw, "example.com")
	}
}

func BenchmarkMergeWithOverlaps(b *testing.B) {
	// The realistic case: several sources reporting largely the same names.
	raw := benchRecords(20000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := &Result{Domain: "example.com"}
		idx := make(map[string]int, len(raw))
		merge(res, idx, "ct", raw, "example.com")
		merge(res, idx, "subfinder", raw, "example.com")
		merge(res, idx, "assetfinder", raw, "example.com")
	}
}

func BenchmarkNormalizeSubdomain(b *testing.B) {
	raw := benchRecords(20000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, r := range raw {
			NormalizeSubdomain(r)
		}
	}
}

func BenchmarkWildcardProbe(b *testing.B) {
	dns := fakeDNS{}
	for i := 0; i < b.N; i++ {
		WildcardProbe(context.Background(), "example.com", dns)
	}
}

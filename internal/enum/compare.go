package enum

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"
)

// SourceScore is one hypothesis result in a compare run.
type SourceScore struct {
	Name       string   `json:"name"`
	Unique     int      `json:"unique"`
	OnlyThis   int      `json:"only_this"` // in this source, in no other compared source
	Error      string   `json:"error,omitempty"`
	DurationMS int64    `json:"duration_ms"`
	Sample     []string `json:"sample,omitempty"` // up to 8 only-this names
	Names      []string `json:"-"`                // full set for optional live attribution
}

// CompareResult measures free-source hypotheses against each other.
type CompareResult struct {
	Domain    string         `json:"domain"`
	Union     int            `json:"union"`
	Sources   []SourceScore  `json:"sources"`
	Overlap   map[string]int `json:"overlap"` // "a|b" -> intersection size
	Warnings  []string       `json:"warnings,omitempty"`
	ElapsedMS int64          `json:"elapsed_ms"`
	// Names is the merged union with per-name source attribution, sorted by name.
	// The attribution list is the O(1) merge map: alive-only scoring is a single
	// pass over it (len(Sources)==1 ⇒ only_this), never a source×source double loop.
	Names []Name `json:"-"`
	// UnionNames is the merged name list (same order as Names; for callers that
	// want the plain list, e.g. for a live pass by the caller).
	UnionNames []string `json:"-"`
}

// Compare runs every source concurrently, merges the results, then scores
// uniqueness in one O(N) pass over the attribution map.
//
// This is how we test hypotheses: exclusive names (only_this) matter more than raw
// unique counts. Callers may live-check UnionNames and attribute alive hits via Names.
func Compare(ctx context.Context, domain string, sources []Source) (*CompareResult, error) {
	d := NormalizeDomain(domain)
	if d == "" {
		return nil, fmt.Errorf("enum: %q is not a valid domain", domain)
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("enum: no sources to compare")
	}

	start := time.Now()
	type bucket struct {
		src    Source
		names  map[string]struct{}
		err    string
		took   time.Duration
		sorted []string
	}
	buckets := make([]bucket, len(sources))

	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(i int, src Source) {
			defer wg.Done()
			b := bucket{src: src, names: map[string]struct{}{}}
			t0 := time.Now()
			res, err := Discover(ctx, d, []Source{src}, nil)
			b.took = time.Since(t0)
			if err != nil {
				b.err = err.Error()
			} else if res != nil {
				for _, se := range res.SourceErrors {
					if se.Source == src.Name() {
						b.err = se.Err
					}
				}
				for _, n := range res.Names {
					b.names[n.Name] = struct{}{}
				}
				b.sorted = sortedSetKeys(b.names)
			}
			buckets[i] = b
		}(i, src)
	}
	wg.Wait()

	unionNames := make([]string, 0, 128)
	for _, b := range buckets {
		unionNames = append(unionNames, b.sorted...)
	}
	sort.Strings(unionNames)
	unionNames = compactSorted(unionNames)

	// One map records which sources found each member of the union.
	attribution := make(map[string][]string, len(unionNames))
	for _, b := range buckets {
		for _, n := range b.sorted {
			attribution[n] = append(attribution[n], b.src.Name())
		}
	}
	for _, srcs := range attribution {
		sort.Strings(srcs)
	}

	out := &CompareResult{
		Domain:     d,
		Union:      len(unionNames),
		Overlap:    map[string]int{},
		ElapsedMS:  time.Since(start).Milliseconds(),
		UnionNames: unionNames,
	}
	for _, n := range unionNames {
		out.Names = append(out.Names, Name{Name: n, Sources: attribution[n]})
	}

	// Single O(N) pass over the merged entities scores every source at once.
	onlyThis := make([][]string, len(buckets))
	bucketIdx := make(map[string]int, len(buckets))
	for i, b := range buckets {
		bucketIdx[b.src.Name()] = i
	}
	for _, n := range unionNames {
		srcs := attribution[n]
		if len(srcs) != 1 {
			continue
		}
		i := bucketIdx[srcs[0]]
		onlyThis[i] = append(onlyThis[i], n)
	}
	for _, b := range buckets {
		only := onlyThis[bucketIdx[b.src.Name()]]
		sort.Strings(only)
		sample := only
		if len(sample) > 8 {
			sample = sample[:8]
		}
		out.Sources = append(out.Sources, SourceScore{
			Name:       b.src.Name(),
			Unique:     len(b.names),
			OnlyThis:   len(only),
			Error:      b.err,
			DurationMS: b.took.Milliseconds(),
			Sample:     sample,
			Names:      b.sorted,
		})
	}

	for i := 0; i < len(buckets); i++ {
		for j := i + 1; j < len(buckets); j++ {
			a, b := buckets[i], buckets[j]
			inter := 0
			for n := range a.names {
				if _, ok := b.names[n]; ok {
					inter++
				}
			}
			out.Overlap[a.src.Name()+"|"+b.src.Name()] = inter
		}
	}

	sort.Slice(out.Sources, func(i, j int) bool {
		if out.Sources[i].OnlyThis != out.Sources[j].OnlyThis {
			return out.Sources[i].OnlyThis > out.Sources[j].OnlyThis
		}
		return out.Sources[i].Name < out.Sources[j].Name
	})

	for _, sc := range out.Sources {
		if sc.Unique > 20 && sc.OnlyThis*10 < sc.Unique {
			out.Warnings = append(out.Warnings, fmt.Sprintf(
				"%s adds almost no exclusive names (%d/%d only-this); likely redundant with other sources",
				sc.Name, sc.OnlyThis, sc.Unique))
		}
	}
	return out, nil
}

func sortedSetKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// compactSorted drops duplicates from an already-sorted slice.
func compactSorted(in []string) []string {
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

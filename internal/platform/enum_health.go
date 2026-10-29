package platform

import (
	"fmt"
	"sort"
)

// A source that quietly stops contributing is harder to notice than one that
// fails outright, and it costs the same: the estate looks complete while the
// names that source used to corroborate are now single-sourced.
//
// Measured on upstox.com: findomain returned 147 names in two consecutive
// runs and 34 in the next, from the identical command minutes apart. No
// source error was recorded and no run looked wrong. The only visible trace
// was 56 names moving from "confirmed" to "sole" — and a warning that named
// the source that survived, not the one that collapsed.

const (
	// enumSourceBaselineRuns is how many earlier runs of the same target make
	// a baseline. One lucky run is not a baseline.
	enumSourceBaselineRuns = 2
	// enumSourceBaselineFloor is the smallest baseline worth comparing: under
	// this many names a source is noise, and a change in noise is not news.
	enumSourceBaselineFloor = 10
	// enumSourceDropRatio is the fall that counts as a collapse. The current
	// run must be below this share of the baseline.
	enumSourceDropRatio = 0.5
	// enumSourceHistoryLimit bounds how many earlier runs are read.
	enumSourceHistoryLimit = 5
)

// EnumSourceSample is one run's per-source name counts.
type EnumSourceSample struct {
	ScanID      string
	Unique      int
	Confirmed   int
	Sole        int
	SourceNames map[string]int
}

// EnumSourceDrop records a source whose contribution collapsed against the
// same target's recent runs.
type EnumSourceDrop struct {
	Source   string `json:"source"`
	Current  int    `json:"current"`
	Baseline int    `json:"baseline"`
	Runs     int    `json:"runs"`
	// Sole is the number of uncorroborated names in the run that dropped.
	Sole int `json:"sole"`
}

// Message states the drop in one sentence: what the source gave now, what it
// used to give, and how much of the estate is now uncorroborated.
func (d EnumSourceDrop) Message(domain string) string {
	msg := fmt.Sprintf("source %q contributed %d names, against %d in the best of %d earlier %s runs — its upstream looks degraded",
		d.Source, d.Current, d.Baseline, d.Runs, domain)
	if d.Sole > 0 {
		msg += fmt.Sprintf("; %d names in this run are uncorroborated", d.Sole)
	}
	return msg
}

// enumSourceDrops names the sources that contributed far fewer names than
// they used to for the same target.
//
// The baseline is the best contribution any earlier run recorded, not the
// average. A source that can return 147 names and sometimes returns 35 has
// not changed, but one that has only ever returned 35 was never useful — so
// comparing against the best run is what turns "findomain flapped" into a
// sentence the operator can act on.
//
// Two guards keep the signal honest. A source is judged only against earlier
// runs where it actually appeared, so a source that is new, or that has
// always been small, is never named. And the estate itself must not have
// shrunk: when the whole estate shrank, the target changed and no source is
// at fault.
func enumSourceDrops(current EnumSourceSample, history []EnumSourceSample) []EnumSourceDrop {
	if current.Unique <= 0 || len(history) == 0 {
		return nil
	}
	smallest := current.Unique
	for _, h := range history {
		if h.Unique > 0 && h.Unique < smallest {
			smallest = h.Unique
		}
	}
	// The estate itself collapsed: the target changed, not the sources.
	if current.Unique*10 < smallest*7 {
		return nil
	}

	baseline := map[string]int{}
	runs := map[string]int{}
	for _, h := range history {
		for src, n := range h.SourceNames {
			if n < enumSourceBaselineFloor {
				continue
			}
			runs[src]++
			if n > baseline[src] {
				baseline[src] = n
			}
		}
	}

	var drops []EnumSourceDrop
	for src, base := range baseline {
		if runs[src] < enumSourceBaselineRuns {
			continue
		}
		cur := current.SourceNames[src]
		if float64(cur) >= enumSourceDropRatio*float64(base) {
			continue
		}
		drops = append(drops, EnumSourceDrop{
			Source:   src,
			Current:  cur,
			Baseline: base,
			Runs:     runs[src],
			Sole:     current.Sole,
		})
	}
	sort.Slice(drops, func(i, j int) bool { return drops[i].Source < drops[j].Source })
	return drops
}

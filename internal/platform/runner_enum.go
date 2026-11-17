package platform

import (
	"fmt"
	"jsscan/internal/enum"
	"jsscan/internal/secrets"
	"strings"
	"time"
)

// mergeEnumCounts folds the previous enumeration totals into a fresh
// summary so cumulative counts keep growing across scan-again runs.
func mergeEnumCounts(dst *EnumSummary, prev *EnumSummary) {
	if dst.Counts == nil {
		dst.Counts = map[string]int{}
	}
	if dst.SourceCounts == nil {
		dst.SourceCounts = map[string]int{}
	}
	if dst.UpstreamCounts == nil {
		dst.UpstreamCounts = map[string]int{}
	}
	for k, v := range prev.Counts {
		if k == "unique" {
			continue
		}

		if k == "in_scope" || k == "out_of_scope" || k == "confirmed_in_scope" || k == "sole_in_scope" {
			continue
		}

		if k == "confirmed" || k == "sole" {
			continue
		}

		if k == "resolves" || k == "not_resolves" {
			continue
		}
		dst.Counts[k] = dst.Counts[k] + v
	}
	for k, v := range prev.SourceCounts {
		dst.SourceCounts[k] += v
	}
	for k, v := range prev.UpstreamCounts {
		dst.UpstreamCounts[k] += v
	}
}

func toSecretRows(ss []secrets.Secret) []SecretRow {
	rows := make([]SecretRow, len(ss))
	for i, s := range ss {
		rows[i] = SecretRow{
			Type:        s.Type,
			Value:       s.Value,
			Context:     s.Context,
			SourceURL:   s.SourceURL,
			LineNumber:  s.LineNumber,
			Severity:    s.Severity,
			Description: s.Description,
			Entropy:     s.Entropy,
			Confidence:  s.Confidence,
			Note:        secrets.NoteFor(s.Type, s.Value),

			SymbolPath: s.Label,
		}
	}
	EnrichSecretRows(rows)
	return rows
}

// isSubdomainInput reports whether the scan target is a subdomain
// rather than a root domain. Subdomain targets skip enumeration:
// there is nothing to discover beneath a host the user already named.
func isSubdomainInput(domain string) bool {
	labels := strings.Split(domain, ".")
	if len(labels) <= 2 {
		return false
	}
	suffix := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if multiLabelPublicSuffixes[suffix] {
		return len(labels) > 3
	}
	return true
}

// persistEnum stores an enumeration result. scanDomain is the target the run
// was for — the names themselves are sorted, so the first one is not the
// apex and cannot stand in for it.
func (r *Runner) persistEnum(id, scanDomain string, enumRes *enum.Result) error {
	// Names a flood family produced are evidence of the source's noise, not
	// hosts: they stay out of the store, and the count is the warning.
	var skipped int
	storedNames := make([]enum.Name, 0, len(enumRes.Names))
	for _, n := range enumRes.Names {
		if n.LowConfidence {
			skipped++
			continue
		}
		storedNames = append(storedNames, n)
	}
	names := toNameRows(storedNames)
	domain := ""
	if len(enumRes.Names) > 0 {
		domain = strings.TrimSpace(strings.ToLower(enumRes.Names[0].Name))
	}
	for _, n := range names {
		r.publishJSONL(id, StreamEvent{
			Type:      "enum_name",
			Timestamp: time.Now(),
			ScanID:    id,
			Domain:    domain,
			Data: StreamEnumNameData{
				Name:    n.Name,
				Sources: n.Sources,
			},
		})
	}
	summary := enumSummaryFrom(enumRes)

	drops := r.detectEnumSourceDrops(scanDomain, id, enumRes)
	summary.SourceDrops = drops
	warnings := append([]string{}, enumRes.Warnings...)
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("enum: skipped %d low-confidence names (single-source, high drop-rate family)", skipped))
	}
	_ = r.Store.SetWarnings(id, warnings)
	if err := r.Store.SaveEnum(id, summary, names); err != nil {
		return err
	}

	for _, d := range drops {
		r.persistWarnings(id, d.Message(scanDomain))
	}
	return nil
}

// detectEnumSourceDrops compares this run's per-source name counts with the
// same target's recent runs.
//
// A source that quietly returns less is the failure a scan cannot otherwise
// see: nothing errors, the run looks complete, and the estate's
// corroboration thins out without a word about why.
func (r *Runner) detectEnumSourceDrops(domain, id string, res *enum.Result) []EnumSourceDrop {
	if domain == "" {
		return nil
	}
	history, err := r.Store.EnumSourceHistory(domain, id, enumSourceHistoryLimit)
	if err != nil || len(history) == 0 {
		return nil
	}
	return enumSourceDrops(EnumSourceSample{
		ScanID:      id,
		Unique:      res.Counts.Unique,
		Confirmed:   res.Counts.Confirmed,
		Sole:        res.Counts.Sole,
		SourceNames: res.SourceNameCounts,
	}, history)
}

func enumSummaryFrom(enumRes *enum.Result) EnumSummary {
	summary := EnumSummary{
		Wildcarded: enumRes.Wildcarded,
		Counts: map[string]int{
			"collected":              enumRes.Counts.Collected,
			"unique":                 enumRes.Counts.Unique,
			"excluded_as_wildcard":   enumRes.Counts.ExcludedAsWildcard,
			"excluded_as_apex":       enumRes.Counts.ExcludedAsApex,
			"excluded_out_of_domain": enumRes.Counts.ExcludedOutOfDomain,
			"confirmed":              enumRes.Counts.Confirmed,
			"sole":                   enumRes.Counts.Sole,
			"dropped_unresolvable":   enumRes.Counts.DroppedUnresolvable,
		},
		SourceCounts:     enumRes.SourceCounts,
		UpstreamCounts:   enumRes.UpstreamCounts,
		SourceNameCounts: enumRes.SourceNameCounts,
		SourceSoleCounts: enumRes.SourceSoleCounts,
		SourceDurations:  enumRes.SourceDurations,
	}

	if enumRes.Resolution != nil {
		summary.Counts["resolves"] = enumRes.Resolution.Resolved
		summary.Counts["not_resolves"] = enumRes.Resolution.Unresolved
		summary.SourceResolves = enumRes.Resolution.SourceResolves
		summary.SourceTotals = enumRes.Resolution.SourceTotals
	}
	if enumRes.Dropped.Dropped > 0 {
		dropped := enumRes.Dropped
		summary.Dropped = &dropped
	}
	for _, se := range enumRes.SourceErrors {
		summary.SourceErrors = append(summary.SourceErrors, se)
	}
	for _, sk := range enumRes.SkippedSources {
		summary.SkippedSources = append(summary.SkippedSources, sk)
	}
	return summary
}

func toNameRows(names []enum.Name) []NameRow {
	rows := make([]NameRow, 0, len(names))
	for _, n := range names {
		rows = append(rows, NameRow{Name: n.Name, Sources: n.Sources})
	}
	return rows
}

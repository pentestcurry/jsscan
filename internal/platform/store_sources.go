package platform

import "encoding/json"

// SourceReliabilityEntry is one enumeration source's observed outcome across
// the scans that ran it.
type SourceReliabilityEntry struct {
	Source string `json:"source"`
	Runs   int    `json:"runs"`
	Failed int    `json:"failed"`
}

// EnumSourceHistory returns the per-source name counts recorded by the most
// recent enumerations of one domain, newest first.
//
// The scan named by excludeScanID is left out, so a scan never measures
// itself against its own row. Rows written before the per-source breakdown
// existed have no counts and are skipped: they say nothing about their
// sources.
func (s *Store) EnumSourceHistory(domain, excludeScanID string, limit int) ([]EnumSourceSample, error) {
	if limit <= 0 {
		limit = enumSourceHistoryLimit
	}
	rows, err := s.db.Query(
		`SELECT id, enum_json FROM scans WHERE domain = ? AND enum_json != '' AND enum_json != '{}' ORDER BY created_at DESC LIMIT ?`,
		domain, limit+1,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []EnumSourceSample
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		if id == excludeScanID {
			continue
		}
		var doc struct {
			Counts           map[string]int `json:"counts"`
			SourceNameCounts map[string]int `json:"source_name_counts"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			// A row written before the field existed says nothing.
			continue
		}
		if len(doc.SourceNameCounts) == 0 {
			continue
		}
		out = append(out, EnumSourceSample{
			ScanID:      id,
			Unique:      doc.Counts["unique"],
			Confirmed:   doc.Counts["confirmed"],
			Sole:        doc.Counts["sole"],
			SourceNames: doc.SourceNameCounts,
		})
	}
	return out, rows.Err()
}

// SourceReliability reports how often each enumeration source failed in the
// most recent scans that ran it.
//
// It reads what the scans already recorded rather than probing the tools. A
// probe has to guess each tool's version flag, and a tool that does not
// support that flag fails for the wrong reason — a false "broken" verdict.
// Observed failures are also self-correcting: a reinstalled tool starts passing
// on the next scan, with no list to maintain.
func (s *Store) SourceReliability(limit int) (map[string]SourceReliabilityEntry, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(
		`SELECT enum_json FROM scans WHERE enum_json != '' AND enum_json != '{}' ORDER BY created_at DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]SourceReliabilityEntry{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var doc struct {
			SourceCounts map[string]int `json:"source_counts"`
			SourceErrors []struct {
				Source string `json:"source"`
			} `json:"source_errors"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			// A scan whose enum_json is unreadable (a row written before the
			// field existed) says nothing about its sources.
			continue
		}
		failed := map[string]bool{}
		for _, e := range doc.SourceErrors {
			failed[e.Source] = true
		}
		ran := map[string]bool{}
		for src := range doc.SourceCounts {
			ran[src] = true
		}
		for src := range failed {
			ran[src] = true
		}
		for src := range ran {
			entry := out[src]
			entry.Source = src
			entry.Runs++
			if failed[src] {
				entry.Failed++
			}
			out[src] = entry
		}
	}
	return out, rows.Err()
}

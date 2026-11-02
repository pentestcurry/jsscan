package platform

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
)

func (s *Store) SaveEnum(id string, summary EnumSummary, names []NameRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`UPDATE scans SET enum_json=? WHERE id=?`, mustJSON(summary), id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM scan_names WHERE scan_id=?`, id); err != nil {
		return err
	}
	for _, n := range names {
		if _, err := tx.Exec(
			`INSERT INTO scan_names (scan_id, name, sources_json) VALUES (?, ?, ?)`,
			id, n.Name, mustJSON(n.Sources),
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MergeEnum upserts enumeration names into an existing scan,
// unioning the sources of names that were already known, and
// stores the given summary. It returns the merged name rows
// sorted by name. Used by "scan again" so a rescan accumulates
// names instead of replacing them.
func (s *Store) MergeEnum(id string, summary EnumSummary, names []NameRow) ([]NameRow, error) {
	existing, err := s.loadNames(context.Background(), id)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]NameRow, len(existing)+len(names))
	for _, n := range existing {
		// A name the new run did not find keeps its stored sources, so they
		// are cleaned here too: a repeated source would make the name look
		// corroborated by a source that only reported it once.
		n.Sources = dedupeSources(n.Sources)
		merged[n.Name] = n
	}
	for _, n := range names {
		if prev, ok := merged[n.Name]; ok {
			// The union of the two source lists, each source once.
			//
			// The old code started with an empty "seen" set, so every rescan
			// appended the sources again: after three runs a name looked like
			// it had been reported by fifteen sources, every name counted as
			// corroborated, and "2 names are uncorroborated" became "1".
			n.Sources = dedupeSources(append(append([]string{}, prev.Sources...), n.Sources...))
		}
		merged[n.Name] = n
	}
	all := make([]NameRow, 0, len(merged))
	for _, n := range merged {
		all = append(all, n)
	}
	slices.SortFunc(all, func(a, b NameRow) int { return strings.Compare(a.Name, b.Name) })
	summary.Counts["unique"] = len(all)
	if err := s.SaveEnum(id, summary, all); err != nil {
		return nil, err
	}
	return all, nil
}

// dedupeSources returns the sources with each one once, sorted.
func dedupeSources(srcs []string) []string {
	if len(srcs) == 0 {
		return srcs
	}
	seen := make(map[string]bool, len(srcs))
	out := make([]string, 0, len(srcs))
	for _, src := range srcs {
		if seen[src] {
			continue
		}
		seen[src] = true
		out = append(out, src)
	}
	slices.Sort(out)
	return out
}

// EnumSummary reads one scan's stored enumeration summary alone.
//
// The full summary read (GetScanSummary) runs the URL backfill, which is far
// more work than reading four counters warrants.
func (s *Store) EnumSummary(id string) (*EnumSummary, error) {
	var raw string
	if err := s.readDB().QueryRow(`SELECT enum_json FROM scans WHERE id=?`, id).Scan(&raw); err != nil {
		return nil, err
	}
	if raw == "" || raw == "{}" {
		return nil, nil
	}
	var summary EnumSummary
	if err := json.Unmarshal([]byte(raw), &summary); err != nil {
		return nil, err
	}
	return &summary, nil
}

// UpdateEnumSummary rewrites a scan's stored enumeration summary without
// touching its names.
func (s *Store) UpdateEnumSummary(id string, summary EnumSummary) error {
	_, err := s.db.Exec(`UPDATE scans SET enum_json=? WHERE id=?`, mustJSON(summary), id)
	return err
}

func (s *Store) loadNames(ctx context.Context, id string) ([]NameRow, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT name, sources_json FROM scan_names WHERE scan_id=? ORDER BY name`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NameRow
	for rows.Next() {
		var n NameRow
		var sj string
		if err := rows.Scan(&n.Name, &sj); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(sj), &n.Sources)
		out = append(out, n)
	}
	return out, rows.Err()
}

package platform

import "strings"

// InsertSourceNames persists a source map's original identifiers. The table is
// keyed by (scan, map URL, name), so a re-crawl re-inserts the same rows and the
// IGNORE keeps the statement cheap. Values are identifiers, never credentials;
// there is nothing here to mask.
func (s *Store) InsertSourceNames(id, host, sourceURL string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO scan_source_names (scan_id, host, source_url, name) VALUES (?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, err := stmt.Exec(id, host, sourceURL, n); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SourceNames is the read side: the original identifiers a map named, sorted so
// a response is stable. An unknown map yields an empty slice.
func (s *Store) SourceNames(id, sourceURL string) ([]string, error) {
	rows, err := s.db.Query(`SELECT name FROM scan_source_names WHERE scan_id=? AND source_url=? ORDER BY name`, id, sourceURL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// SourceNameRow is one persisted identifier with the map it came from.
type SourceNameRow struct {
	Host      string `json:"host"`
	SourceURL string `json:"source_url"`
	Name      string `json:"name"`
}

// SourceNamesAll is the scan-wide read the dashboard's source-maps section
// needs: every name, with its map, ordered by map then name so a response is
// stable and the handler can group without a second query. The table is capped
// at insert time (5,000 rows per scan), so this cannot grow unbounded.
func (s *Store) SourceNamesAll(id string) ([]SourceNameRow, error) {
	rows, err := s.db.Query(`SELECT host, source_url, name FROM scan_source_names
WHERE scan_id=? ORDER BY source_url, name`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SourceNameRow
	for rows.Next() {
		var r SourceNameRow
		if err := rows.Scan(&r.Host, &r.SourceURL, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

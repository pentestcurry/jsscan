package platform

// InsertModuleExports persists one-hop export→import bindings. The key includes
// ref_url, so a symbol two modules import is two rows; a re-crawl re-inserts
// the same rows and IGNORE keeps the statement cheap.
func (s *Store) InsertModuleExports(id string, rows []ModuleExportRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO scan_module_exports
  (scan_id, host, source_url, module_id, exported_symbol, ref_url)
  VALUES (?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, r := range rows {
		if _, err := stmt.Exec(id, r.Host, r.SourceURL, r.ModuleID, r.ExportedSymbol, r.RefURL); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ModuleExports is the read side: every binding for a scan, ordered so a
// response is stable.
func (s *Store) ModuleExports(id string) ([]ModuleExportRow, error) {
	rows, err := s.db.Query(`SELECT host, source_url, module_id, exported_symbol, ref_url
FROM scan_module_exports WHERE scan_id=? ORDER BY source_url, exported_symbol, ref_url`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ModuleExportRow
	for rows.Next() {
		var r ModuleExportRow
		if err := rows.Scan(&r.Host, &r.SourceURL, &r.ModuleID, &r.ExportedSymbol, &r.RefURL); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

package platform

import "fmt"

// AuthDiffRow is one differential-replay finding: the same request sent under
// the scan's auth context and unauthenticated, with the classification rule's
// verdict. Only rows reached by the replay exist in the table, and the replay
// runs solely on explicit request.
type AuthDiffRow struct {
	ScanID       string `json:"scan_id"`
	Host         string `json:"host"`
	URL          string `json:"url"`
	Method       string `json:"method"`
	AuthStatus   int    `json:"auth_status"`
	UnauthStatus int    `json:"unauth_status"`
	Verdict      string `json:"verdict"`
	Note         string `json:"note,omitempty"`
	// SecondID names the identity the primary was compared against:
	// "secondary_auth" when the scan carries a second real role, and
	// "unauthenticated" otherwise. Without it a reader cannot tell an IDOR
	// test from a broken-access-control test.
	SecondID string `json:"second_id,omitempty"`
}

// SaveAuthDiff replaces the scan's differential rows in one transaction. A
// re-run of the crawl with the flag on, or without it, rewrites the set.
func (s *Store) SaveAuthDiff(id string, rows []AuthDiffRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM scan_authdiff WHERE scan_id=?`, id); err != nil {
		return fmt.Errorf("clear old authdiff rows: %w", err)
	}
	stmt, err := tx.Prepare(`INSERT INTO scan_authdiff
  (scan_id, host, url, method, auth_status, unauth_status, verdict, note, second_id)
  VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id, host, method, url) DO NOTHING`)
	if err != nil {
		return fmt.Errorf("prepare authdiff insert: %w", err)
	}
	defer func() { _ = stmt.Close() }()
	for _, r := range rows {
		if _, err := stmt.Exec(id, r.Host, r.URL, r.Method, r.AuthStatus, r.UnauthStatus, r.Verdict, r.Note, r.SecondID); err != nil {
			return fmt.Errorf("exec authdiff insert: %w", err)
		}
	}
	return tx.Commit()
}

// GetAuthDiff returns the scan's differential-replay rows.
func (s *Store) GetAuthDiff(id string) ([]AuthDiffRow, error) {
	rows, err := s.db.Query(`
SELECT host, url, method, auth_status, unauth_status, verdict, note, second_id
FROM scan_authdiff WHERE scan_id=? ORDER BY host, url`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AuthDiffRow, 0, 16)
	for rows.Next() {
		var r AuthDiffRow
		r.ScanID = id
		if err := rows.Scan(&r.Host, &r.URL, &r.Method, &r.AuthStatus, &r.UnauthStatus, &r.Verdict, &r.Note, &r.SecondID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

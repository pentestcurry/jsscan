package platform

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// SaveEvidence upserts one collection pass. Re-collecting refreshes the source
// document/status but deliberately preserves verified/verify_status/note: an
// operator's explicit verification is not undone by a later passive run.
func (s *Store) SaveEvidence(scanID string, rows []EvidenceRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`
INSERT INTO scan_evidence
  (scan_id, source, host, kind, url, path, method, status_code, title, detail, fetched_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(scan_id, source, host, kind, path, method, url) DO UPDATE SET
  status_code=excluded.status_code,
  title=excluded.title,
  detail=excluded.detail,
  fetched_at=excluded.fetched_at`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	now := time.Now().UTC()
	for _, row := range rows {
		fetched := row.FetchedAt
		if fetched.IsZero() {
			fetched = now
		}
		if _, err := stmt.Exec(
			scanID, row.Source, row.Host, row.Kind, row.URL, row.Path, row.Method,
			row.StatusCode, row.Title, row.Detail, fetched.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return fmt.Errorf("save evidence %s/%s %s: %w", row.Source, row.Host, row.Path, err)
		}
	}
	return tx.Commit()
}

// GetEvidence returns one page plus the total matching the same filters.
func (s *Store) GetEvidence(scanID string, f EvidenceFilter) ([]EvidenceRow, int, error) {
	where := []string{"scan_id = ?"}
	args := []any{scanID}
	if source := strings.TrimSpace(f.Source); source != "" {
		where = append(where, "source = ?")
		args = append(args, source)
	}
	if host := strings.TrimSpace(f.Host); host != "" {
		where = append(where, "host = ?")
		args = append(args, host)
	}
	if kind := strings.TrimSpace(f.Kind); kind != "" {
		where = append(where, "kind = ?")
		args = append(args, kind)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		where = append(where, "(url LIKE ? OR path LIKE ? OR title LIKE ? OR host LIKE ?)")
		args = append(args, like, like, like, like)
	}
	if f.OnlyUnverified {
		where = append(where, "verified IS NULL")
	}
	clause := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM scan_evidence WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	detailExpr := "''"
	if f.IncludeDetail {
		detailExpr = "detail"
	}
	query := `SELECT id, scan_id, source, host, kind, url, path, method, status_code, title, ` + detailExpr + `,
  verified, verify_status, note, fetched_at
FROM scan_evidence WHERE ` + clause + `
ORDER BY source, host, kind, path, method, url, id
LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]EvidenceRow, 0)
	for rows.Next() {
		var row EvidenceRow
		var detail, fetchedAt string
		var verified sql.NullInt64
		if err := rows.Scan(
			&row.ID, &row.ScanID, &row.Source, &row.Host, &row.Kind, &row.URL, &row.Path,
			&row.Method, &row.StatusCode, &row.Title, &detail, &verified, &row.VerifyStatus,
			&row.Note, &fetchedAt,
		); err != nil {
			return nil, 0, err
		}
		row.Detail = detail
		if verified.Valid {
			v := verified.Int64 != 0
			row.Verified = &v
		}
		row.FetchedAt, _ = time.Parse(time.RFC3339Nano, fetchedAt)
		if row.FetchedAt.IsZero() {
			row.FetchedAt, _ = time.Parse(time.RFC3339, fetchedAt)
		}
		out = append(out, row)
	}
	return out, total, rows.Err()
}

// RecordEvidenceRun notes that a collection ran, even when it found nothing.
// Without it "not collected yet" and "collected, found nothing" are the same
// empty tab.
func (s *Store) RecordEvidenceRun(scanID string, sources []string, rowsFound, hosts int) error {
	_, err := s.db.Exec(
		`INSERT INTO scan_evidence_runs (scan_id, collected_at, sources_json, rows_found, hosts) VALUES (?,?,?,?,?)`,
		scanID, time.Now().UTC().Format(time.RFC3339Nano), mustJSON(sources), rowsFound, hosts)
	return err
}

// EvidenceRuns returns the collection runs for a scan, newest first.
func (s *Store) EvidenceRuns(scanID string) ([]EvidenceRun, error) {
	rows, err := s.db.Query(
		`SELECT collected_at, sources_json, rows_found, hosts FROM scan_evidence_runs WHERE scan_id=? ORDER BY id DESC`,
		scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EvidenceRun
	for rows.Next() {
		var r EvidenceRun
		var sources string
		if err := rows.Scan(&r.CollectedAt, &sources, &r.RowsFound, &r.Hosts); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(sources), &r.Sources)
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetEvidenceSummary is the cheap roll-up. It never loads detail.
func (s *Store) GetEvidenceSummary(scanID string) (EvidenceSummary, error) {
	summary := EvidenceSummary{
		BySource: map[string]int{},
		ByKind:   map[string]int{},
	}
	rows, err := s.db.Query(`
SELECT source, kind, COUNT(*),
  COALESCE(SUM(CASE WHEN verified = 1 THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN verified = 0 THEN 1 ELSE 0 END), 0),
  COALESCE(SUM(CASE WHEN verified IS NULL THEN 1 ELSE 0 END), 0)
FROM scan_evidence WHERE scan_id = ?
GROUP BY source, kind`, scanID)
	if err != nil {
		return summary, err
	}
	defer rows.Close()
	for rows.Next() {
		var source, kind string
		var n, verified, unverified, pending int
		if err := rows.Scan(&source, &kind, &n, &verified, &unverified, &pending); err != nil {
			return summary, err
		}
		summary.Total += n
		summary.BySource[source] += n
		summary.ByKind[kind] += n
		summary.Verified += verified
		summary.Unverified += unverified
		summary.Pending += pending
	}
	summary.Specs = summary.ByKind["spec"]
	summary.Paths = summary.ByKind["path"]
	summary.Historical = summary.BySource["wayback"]
	if err := rows.Err(); err != nil {
		return summary, err
	}
	// The pool has one connection; close the grouped cursor before the two
	// distinct-count queries or they would wait forever for it.
	_ = rows.Close()
	if err := s.db.QueryRow(
		`SELECT COUNT(DISTINCT path), COUNT(DISTINCT method || ' ' || path)
		 FROM scan_evidence WHERE scan_id = ? AND kind = 'path'`, scanID,
	).Scan(&summary.UniquePaths, &summary.UniqueOperations); err != nil {
		return summary, err
	}
	if err := s.db.QueryRow(
		`SELECT COUNT(DISTINCT detail) FROM scan_evidence WHERE scan_id = ? AND kind = 'spec'`, scanID,
	).Scan(&summary.UniqueSpecs); err != nil {
		return summary, err
	}
	if summary.Paths >= summary.UniqueOperations {
		summary.DuplicateOperations = summary.Paths - summary.UniqueOperations
	}
	// The collection history is what separates "never collected" from
	// "collected and found nothing".
	if runs, rerr := s.EvidenceRuns(scanID); rerr == nil && len(runs) > 0 {
		summary.CollectionRuns = len(runs)
		summary.CollectedAt = runs[0].CollectedAt
		summary.LastRunRows = runs[0].RowsFound
		summary.LastRunHosts = runs[0].Hosts
	}
	return summary, nil
}

// MarkEvidenceVerified records the gated verifier's verdict for one row.
func (s *Store) MarkEvidenceVerified(scanID string, id int64, verified bool, status int, note string) error {
	flag := 0
	if verified {
		flag = 1
	}
	_, err := s.db.Exec(
		`UPDATE scan_evidence SET verified=?, verify_status=?, note=? WHERE id=? AND scan_id=?`,
		flag, status, note, id, scanID,
	)
	return err
}

// ClearEvidence removes all evidence rows for one scan.
func (s *Store) ClearEvidence(scanID string) error {
	_, err := s.db.Exec(`DELETE FROM scan_evidence WHERE scan_id=?`, scanID)
	return err
}

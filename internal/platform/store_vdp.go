package platform

import (
	"database/sql"
	"time"
)

// VDPRecordSummary is the list-level view of one stored discovery record.
type VDPRecordSummary struct {
	Domain    string    `json:"domain"`
	FetchedAt time.Time `json:"fetched_at"`
	Verdict   string    `json:"verdict"`
	Bytes     int64     `json:"bytes"`
}

// SaveVDPRecord stores one discovery record verbatim under domain — the
// record is the evidence of the authorisation a scan was aimed by, so the
// JSON is kept byte-for-byte, never summarised.
func (s *Store) SaveVDPRecord(domain, verdict string, fetchedAt time.Time, recordJSON []byte) error {
	_, err := s.db.Exec(
		`INSERT INTO vdp_records (domain, fetched_at, verdict, record_json) VALUES (?, ?, ?, ?)
		 ON CONFLICT(domain) DO UPDATE SET fetched_at=excluded.fetched_at, verdict=excluded.verdict, record_json=excluded.record_json`,
		domain, fetchedAt.UTC().Format(time.RFC3339), verdict, string(recordJSON))
	return err
}

// GetVDPRecord returns the stored record JSON for domain. found is false when
// the domain was never looked up.
func (s *Store) GetVDPRecord(domain string) (recordJSON []byte, verdict string, fetchedAt time.Time, found bool, err error) {
	var fetchedAtStr, body string
	err = s.db.QueryRow(
		`SELECT fetched_at, verdict, record_json FROM vdp_records WHERE domain = ?`, domain).Scan(&fetchedAtStr, &verdict, &body)
	if err == sql.ErrNoRows {
		return nil, "", time.Time{}, false, nil
	}
	if err != nil {
		return nil, "", time.Time{}, false, err
	}
	fetchedAt, _ = time.Parse(time.RFC3339, fetchedAtStr)
	return []byte(body), verdict, fetchedAt, true, nil
}

// ListVDPRecords lists stored records newest first, without their bodies.
func (s *Store) ListVDPRecords() ([]VDPRecordSummary, error) {
	rows, err := s.db.Query(
		`SELECT domain, fetched_at, verdict, length(record_json) FROM vdp_records ORDER BY fetched_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VDPRecordSummary
	for rows.Next() {
		var r VDPRecordSummary
		var fetchedAtStr string
		if err := rows.Scan(&r.Domain, &fetchedAtStr, &r.Verdict, &r.Bytes); err != nil {
			return nil, err
		}
		r.FetchedAt, _ = time.Parse(time.RFC3339, fetchedAtStr)
		out = append(out, r)
	}
	return out, rows.Err()
}

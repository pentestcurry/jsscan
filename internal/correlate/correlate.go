// Package correlate is the layer-1B join engine: pure SQLite aggregation that
// turns surviving secret rows into bound capability tuples — same-bundle
// endpoint joins, cross-bundle blast radius, and the needs-bind / escalated
// lists the dossier and verify stages consume. It deliberately takes a plain
// *sql.DB so it can run read-only against any store copy without touching the
// runner's summary paths (gap 19: keep heavy reads off GetScanSummary).
package correlate

import (
	"database/sql"
)

// Stats is the layer funnel snapshot.
type Stats struct {
	Total        int
	Demoted      int
	NeedsBind    int
	Escalated    int
	Invalid      int
	Unclassified int
}

// Funnel reads the policy_status distribution. Rows with an empty status (
// written by pre-normalization tooling) count as unclassified so the four
// explicit buckets always sum to Total.
func Funnel(db *sql.DB) (Stats, error) {
	var st Stats
	err := db.QueryRow(`SELECT COUNT(*),
  COALESCE(SUM(policy_status='DEMOTED_PUBLIC'),0),
  COALESCE(SUM(policy_status='NEEDS_SCOPE_BIND'),0),
  COALESCE(SUM(policy_status='ESCALATED_CRITICAL'),0),
  COALESCE(SUM(policy_status='INVALID_CHECKSUM'),0),
  COALESCE(SUM(policy_status='UNCLASSIFIED' OR policy_status=''),0)
FROM scan_secrets`).Scan(&st.Total, &st.Demoted, &st.NeedsBind, &st.Escalated, &st.Invalid, &st.Unclassified)
	return st, err
}

// Bound is one capability tuple: a surviving secret bound to the endpoint
// skeleton the same bundle declares.
type Bound struct {
	ScanID, Type, Value, SourceURL, Endpoint, Method, Param string
}

const liveStatuses = `('UNCLASSIFIED','NEEDS_SCOPE_BIND','ESCALATED_CRITICAL')`

// BoundEndpoints pairs each surviving secret with request skeletons extracted
// from the same bundle (scan_params rows captured from the same source_url).
func BoundEndpoints(db *sql.DB, limit int) ([]Bound, error) {
	rows, err := db.Query(`SELECT s.scan_id, s.type, s.value, s.source_url, p.endpoint, p.http_method, p.param_name
FROM scan_secrets s
JOIN scan_params p ON p.scan_id = s.scan_id AND p.source_url = s.source_url
WHERE s.policy_status IN `+liveStatuses+` AND p.endpoint <> ''
ORDER BY s.entropy DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Bound
	for rows.Next() {
		var b Bound
		if err := rows.Scan(&b.ScanID, &b.Type, &b.Value, &b.SourceURL, &b.Endpoint, &b.Method, &b.Param); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// Share is a value present in several bundles — the blast-radius backbone.
type Share struct {
	Type, Value string
	Bundles     int
	Scans       int
}

// BlastTop ranks shared non-demoted values across bundles. A value in 1 bundle
// is an internal/admin asset; 2–8 bundles is a first-party micro-frontend pool
// (maximum blast radius); >25 bundles is usually a third-party SDK default.
func BlastTop(db *sql.DB, minBundles, limit int) ([]Share, error) {
	rows, err := db.Query(`SELECT s.type, s.value,
  COUNT(DISTINCT s.source_url) bundles, COUNT(DISTINCT s.scan_id) scans
FROM scan_secrets s
WHERE s.policy_status IN `+liveStatuses+`
GROUP BY s.type, s.value
HAVING bundles >= ?
ORDER BY bundles DESC LIMIT ?`, minBundles, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Share
	for rows.Next() {
		var sh Share
		if err := rows.Scan(&sh.Type, &sh.Value, &sh.Bundles, &sh.Scans); err != nil {
			return nil, err
		}
		out = append(out, sh)
	}
	return out, rows.Err()
}

// UnboundTop returns high-entropy survivors that failed to bind to any
// endpoint skeleton in the same bundle — the orphan audit list.
func UnboundTop(db *sql.DB, limit int) ([]Share, error) {
	rows, err := db.Query(`SELECT s.type, s.value, COUNT(DISTINCT s.source_url) bundles, 1 scans
FROM scan_secrets s
LEFT JOIN scan_params p ON p.scan_id = s.scan_id AND p.source_url = s.source_url AND p.endpoint <> ''
WHERE s.policy_status IN `+liveStatuses+` AND s.entropy >= 4.0 AND p.source_url IS NULL
GROUP BY s.type, s.value
ORDER BY bundles DESC, s.entropy DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Share
	for rows.Next() {
		var sh Share
		if err := rows.Scan(&sh.Type, &sh.Value, &sh.Bundles, &sh.Scans); err != nil {
			return nil, err
		}
		out = append(out, sh)
	}
	return out, rows.Err()
}

// SinkTop aggregates the AST call-site roles among survivors (diagnostic).
func SinkTop(db *sql.DB) ([]Share, error) {
	rows, err := db.Query(`SELECT ast_sink_type, COUNT(*) bundles
FROM scan_secrets WHERE policy_status IN ` + liveStatuses + `
GROUP BY ast_sink_type ORDER BY bundles DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Share
	for rows.Next() {
		var sh Share
		if err := rows.Scan(&sh.Type, &sh.Bundles); err != nil {
			return nil, err
		}
		out = append(out, sh)
	}
	return out, rows.Err()
}

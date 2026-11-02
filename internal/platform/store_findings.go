package platform

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
)

// PreviousDoneScanID returns the most recent completed scan of the same domain, other
// than this one. It is what the delta findings compare against; an empty string means
// there is nothing to compare with, which is not an error.
func (s *Store) PreviousDoneScanID(id, domain string) (string, error) {
	var prev string
	err := s.readDB().QueryRow(
		`SELECT id FROM scans WHERE domain=? AND id<>? AND status=? ORDER BY created_at DESC LIMIT 1`,
		domain, id, string(StatusDone)).Scan(&prev)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return prev, err
}

// SaveFindings persists the scan's signals findings. A row already present is left
// alone, so a resumed, re-run or merged scan does not duplicate what it already has;
// the natural key is what identifies a finding — its kind, the URL and parameter it
// was observed at, and the verbatim evidence itself.
func (s *Store) SaveFindings(id string, findings []FindingRow) error {
	if len(findings) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT INTO scan_findings
  (scan_id, kind, severity, score, host, url, param, evidence, detail)
  VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id, kind, host, url, param, evidence) DO NOTHING`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, f := range findings {
		if _, err := stmt.Exec(id, f.Kind, f.Severity, f.Score, f.Host, f.URL, f.Param, f.Evidence, f.Detail); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// insertFindingsLocked is the batched-writer entry point for the fallback path
// (§3.109): the caller already holds the writer's lock, and the rows commit in
// their own transaction exactly as the other kinds do.
func (s *Store) insertFindingsLocked(id string, findings []FindingRow) error {
	return s.SaveFindings(id, findings)
}

// insertFindingsTx is the transaction-sharing body the single-transaction
// flush uses (§3.109).
func (s *Store) insertFindingsTx(tx *sql.Tx, id string, findings []FindingRow) error {
	stmt, err := tx.Prepare(`INSERT INTO scan_findings
  (scan_id, kind, severity, score, host, url, param, evidence, detail)
  VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id, kind, host, url, param, evidence) DO NOTHING`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, f := range findings {
		if _, err := stmt.Exec(id, f.Kind, f.Severity, f.Score, f.Host, f.URL, f.Param, f.Evidence, f.Detail); err != nil {
			return err
		}
	}
	return nil
}

// loadFindings reads a scan's findings, strongest first so the order the API serves is
// the order the report should be read in. It returns the per-host collapsed rows and
// the estate rollup computed from the raw ones.
func (s *Store) loadFindings(ctx context.Context, id string) ([]FindingRow, []FindingRollup, error) {
	rows, err := s.readDB().QueryContext(ctx, `
SELECT kind, severity, score, host, url, param, evidence, detail
FROM scan_findings WHERE scan_id=? ORDER BY score DESC, kind, url`, id)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out := []FindingRow{}
	for rows.Next() {
		var f FindingRow
		if err := rows.Scan(&f.Kind, &f.Severity, &f.Score, &f.Host, &f.URL, &f.Param, &f.Evidence, &f.Detail); err != nil {
			return nil, nil, err
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return collapseFindings(out), rollupFindings(out), nil
}

// GetFindings returns the scan's findings, strongest first.
func (s *Store) GetFindings(id string) ([]FindingRow, error) {
	rows, _, err := s.loadFindings(context.Background(), id)
	return rows, err
}

// GetFindingsWithRollup returns the findings and the estate rollup together. The API
// serves both; the report renders the rollup as its overview section.
func (s *Store) GetFindingsWithRollup(id string) ([]FindingRow, []FindingRollup, error) {
	return s.loadFindings(context.Background(), id)
}

// collapseFindings reduces per-URL duplication for finding kinds that express a
// host-level fact. A missing security header, for example, is recorded once per
// crawled URL by the passive scorer, but the finding is identical for every page on
// that host — keeping one row per (kind, host, param, evidence) group, annotated
// with "(seen across N URLs)" when N > 1, cuts the noise without losing any signal.
//
// Kinds not in the collapse set (dom_sink, postmessage, proto, reflect, redirect,
// cors, cache, leak, delta, blast, graphql, openapi) are passed through unchanged
// because they are genuinely per-URL findings whose URL is part of the evidence.
func collapseFindings(in []FindingRow) []FindingRow {
	collapse := map[string]bool{
		"header": true,
		"cookie": true,
		"jwt":    true,
		"waf":    true,
	}
	type key struct{ kind, host, param, evidence string }
	seen := map[key]int{}   // key → index in out
	counts := map[key]int{} // key → total occurrences (across all URLs)
	out := make([]FindingRow, 0, len(in))
	for _, f := range in {
		if !collapse[f.Kind] {
			out = append(out, f)
			continue
		}
		k := key{f.Kind, f.Host, f.Param, f.Evidence}
		counts[k]++
		if _, ok := seen[k]; !ok {
			seen[k] = len(out)
			out = append(out, f)
		}
	}
	// Annotate kept rows whose group spanned more than one URL.
	for k, idx := range seen {
		if n := counts[k]; n > 1 {
			out[idx].Detail += fmt.Sprintf(" (seen across %d URLs)", n)
		}
	}
	return out
}

// rollupMinHosts is the blast-radius floor for the estate rollup: the same finding on
// two hosts is a coincidence, on three it is a pattern.
const rollupMinHosts = 3

// FindingRollup is one host-level pattern aggregated across hosts — the estate view of
// the findings. It is what turns hundreds of per-host rows into a handful of systemic
// issues: one entry per (kind, evidence) seen on at least rollupMinHosts hosts, with
// the blast radius (the hosts themselves and the distinct-URL count) attached.
type FindingRollup struct {
	Kind     string   `json:"kind"`
	Severity string   `json:"severity"`
	Score    int      `json:"score"`
	Evidence string   `json:"evidence"`
	Detail   string   `json:"detail"`
	Hosts    []string `json:"hosts"`
	URLs     int      `json:"urls"`
}

// rollupFindings aggregates raw rows into estate-wide patterns, ordered by blast
// radius: host count first, then score. Delta rows are the change feed, not an estate
// pattern, so they are skipped even when the same value recurs.
func rollupFindings(in []FindingRow) []FindingRollup {
	type agg struct {
		row   FindingRow
		hosts map[string]struct{}
		urls  map[string]struct{}
	}
	m := make(map[string]*agg)
	var order []string
	for _, r := range in {
		if r.Kind == "delta" {
			continue
		}
		k := r.Kind + "\x00" + r.Evidence
		a := m[k]
		if a == nil {
			a = &agg{row: r, hosts: map[string]struct{}{}, urls: map[string]struct{}{}}
			m[k] = a
			order = append(order, k)
		}
		if r.Host != "" {
			a.hosts[r.Host] = struct{}{}
		}
		if r.URL != "" {
			a.urls[r.URL] = struct{}{}
		}
	}
	out := []FindingRollup{}
	for _, k := range order {
		a := m[k]
		if len(a.hosts) < rollupMinHosts {
			continue
		}
		hosts := make([]string, 0, len(a.hosts))
		for h := range a.hosts {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		out = append(out, FindingRollup{
			Kind: a.row.Kind, Severity: a.row.Severity, Score: a.row.Score,
			Evidence: a.row.Evidence, Detail: a.row.Detail,
			Hosts: hosts, URLs: len(a.urls),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if len(out[i].Hosts) != len(out[j].Hosts) {
			return len(out[i].Hosts) > len(out[j].Hosts)
		}
		return out[i].Score > out[j].Score
	})
	return out
}

package platform

import (
	"context"
	"encoding/json"
	"time"
)

func (s *Store) SaveNuclei(id string, summary NucleiSummary, results []NucleiResultRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`UPDATE scans SET nuclei_json=? WHERE id=?`, mustJSON(summary), id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM scan_nuclei WHERE scan_id=?`, id); err != nil {
		return err
	}
	for _, r := range results {
		extractorJSON, _ := json.Marshal(r.ExtractorResults)
		tagsJSON, _ := json.Marshal(r.Tags)
		referenceJSON, _ := json.Marshal(r.Reference)
		if _, err := tx.Exec(
			`INSERT INTO scan_nuclei (scan_id, template_id, template, type, host, matched_at, matcher_name, extractor_results_json, ip, timestamp, curl_command, severity, tags_json, reference_json, description)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, r.TemplateID, r.Template, r.Type, r.Host, r.MatchedAt, r.MatcherName,
			string(extractorJSON), r.IP, r.Timestamp.Format(time.RFC3339), r.CurlCommand,
			r.Severity, string(tagsJSON), string(referenceJSON), r.Description,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) loadNuclei(ctx context.Context, id string) ([]NucleiResultRow, error) {
	rows, err := s.readDB().QueryContext(ctx, `
SELECT template_id, template, type, host, matched_at, matcher_name, extractor_results_json, ip, timestamp, curl_command, severity, tags_json, reference_json, description
FROM scan_nuclei WHERE scan_id=? ORDER BY severity DESC, template_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NucleiResultRow
	for rows.Next() {
		var r NucleiResultRow
		var extractorJSON, tagsJSON, referenceJSON, timestampStr string
		if err := rows.Scan(&r.TemplateID, &r.Template, &r.Type, &r.Host, &r.MatchedAt, &r.MatcherName,
			&extractorJSON, &r.IP, &timestampStr, &r.CurlCommand, &r.Severity, &tagsJSON, &referenceJSON, &r.Description); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(extractorJSON), &r.ExtractorResults)
		json.Unmarshal([]byte(tagsJSON), &r.Tags)
		json.Unmarshal([]byte(referenceJSON), &r.Reference)
		if timestampStr != "" {
			r.Timestamp, _ = time.Parse(time.RFC3339, timestampStr)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

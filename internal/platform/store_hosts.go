package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

func (s *Store) SaveLive(id string, summary LiveSummary, hosts []HostRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`UPDATE scans SET live_json=? WHERE id=?`, mustJSON(summary), id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM scan_hosts WHERE scan_id=?`, id); err != nil {
		return err
	}
	for _, h := range hosts {
		var tls any
		if h.TLSValid != nil {
			if *h.TLSValid {
				tls = 1
			} else {
				tls = 0
			}
		}
		var takeoverVuln int
		if h.TakeoverVulnerable {
			takeoverVuln = 1
		}
		var claimable int
		if h.TakeoverClaimable {
			claimable = 1
		}
		tlsInfoJSON := ""
		if h.TLSInfo != nil {
			if b, err2 := json.Marshal(h.TLSInfo); err2 == nil {
				tlsInfoJSON = string(b)
			}
		}
		if _, err := tx.Exec(
			`INSERT INTO scan_hosts (scan_id, host, status, ips_json, code, location, tls_valid, tls_info_json, reason, elapsed_ms, cname, response_hash, content_length, tech_hints_json, takeover_provider, takeover_vulnerable, takeover_claimable, dns_records_json, open_ports_json, ech_adserved)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, h.Host, h.Status, mustJSON(h.IPs), h.Code, h.Location, tls, tlsInfoJSON, h.Reason, h.ElapsedMS, h.CNAME, h.ResponseHash, h.ContentLength, mustJSON(h.TechHints), h.TakeoverProvider, takeoverVuln, claimable, mustJSON(h.DNSRecords), mustJSON(h.OpenPorts), boolInt(h.ECHAdvertised),
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) loadHosts(ctx context.Context, id string) ([]HostRow, error) {
	rows, err := s.readDB().QueryContext(ctx, `
SELECT host, status, ips_json, code, location, tls_valid, COALESCE(tls_info_json,''), reason, elapsed_ms, cname, response_hash, content_length, tech_hints_json, takeover_provider, takeover_vulnerable, takeover_claimable, dns_records_json, open_ports_json, ech_adserved
FROM scan_hosts WHERE scan_id=? ORDER BY host`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostRow
	for rows.Next() {
		var h HostRow
		var ips, techHints, dnsRecords, openPorts, tlsInfoJSON string
		var tls sql.NullInt64
		var takeoverVuln, claimable sql.NullInt64
		var echAdserved int
		if err := rows.Scan(&h.Host, &h.Status, &ips, &h.Code, &h.Location, &tls, &tlsInfoJSON, &h.Reason, &h.ElapsedMS, &h.CNAME, &h.ResponseHash, &h.ContentLength, &techHints, &h.TakeoverProvider, &takeoverVuln, &claimable, &dnsRecords, &openPorts, &echAdserved); err != nil {
			return nil, err
		}
		h.ECHAdvertised = echAdserved == 1
		_ = json.Unmarshal([]byte(ips), &h.IPs)
		_ = json.Unmarshal([]byte(techHints), &h.TechHints)
		_ = json.Unmarshal([]byte(dnsRecords), &h.DNSRecords)
		_ = json.Unmarshal([]byte(openPorts), &h.OpenPorts)
		if tls.Valid {
			v := tls.Int64 == 1
			h.TLSValid = &v
		}
		if tlsInfoJSON != "" {
			if err := json.Unmarshal([]byte(tlsInfoJSON), &h.TLSInfo); err == nil {
				// A row written before the normalisation existed carries null arrays, and a
				// reader that joins one crashes. Normalise on the way out as well as in.
				h.TLSInfo.Normalise()
			}
		}
		if takeoverVuln.Valid {
			h.TakeoverVulnerable = takeoverVuln.Int64 == 1
		}
		if claimable.Valid {
			h.TakeoverClaimable = claimable.Int64 == 1
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// loadHostStatuses reads only the two fields the URL listing needs from
// scan_hosts: the host name and whether it is alive.
//
// The full loadHosts parses each row's TLS info and tech hints, and it is the
// largest row set a scan holds — the URI page used to load and parse all of it
// on every page, filter and search just to mark which URL rows sit on a host
// that never answered. The predicate itself tests scope in SQL (EXISTS against
// scan_hosts/scan_exclusions), so name + status is all it can use.
func (s *Store) loadHostStatuses(ctx context.Context, id string) ([]HostRow, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT host, status FROM scan_hosts WHERE scan_id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostRow
	for rows.Next() {
		var h HostRow
		if err := rows.Scan(&h.Host, &h.Status); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) loadExclusions(ctx context.Context, id string) ([]string, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT host FROM scan_exclusions WHERE scan_id=? ORDER BY host`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// GetExclusions returns the scan's current out-of-scope host list. The scope-import
// handler merges an imported file into this list instead of replacing it, so a one-line
// import cannot erase exclusions an operator added by hand in the dashboard.
func (s *Store) GetExclusions(id string) ([]string, error) {
	return s.loadExclusions(context.Background(), id)
}

// SetExclusions replaces the out-of-scope host list for a scan.
func (s *Store) SetExclusions(id string, hosts []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM scan_exclusions WHERE scan_id=?`, id); err != nil {
		return err
	}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO scan_exclusions (scan_id, host) VALUES (?, ?)`, id, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetURLExclusions replaces URI out-of-scope patterns (hosts or full URLs).
func (s *Store) SetURLExclusions(id string, patterns []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM scan_url_exclusions WHERE scan_id=?`, id); err != nil {
		return err
	}
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO scan_url_exclusions (scan_id, pattern) VALUES (?, ?)`, id, p); err != nil {
			return err
		}
	}
	return tx.Commit()
}

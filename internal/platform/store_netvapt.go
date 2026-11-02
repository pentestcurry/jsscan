package platform

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// NetRun is one LAN discovery run. It is deliberately not a Scan: it has no
// stage pipeline, no crawl, and no scan_id, so nothing in the jsscan tables can
// ever mistake it for a scan.
type NetRun struct {
	ID    string
	CIDR  string
	Iface string
	// Routed records that the targets sat behind the gateway rather than on the
	// interface's own segment: discovered by SYN, with no MAC available.
	Routed      bool
	Status      string
	Err         string
	HostCount   int
	PacketsSent int
	// DurationMS is what the helper itself reported for the probe, excluding
	// queue time and the Go-side reverse-DNS pass.
	DurationMS int
	CreatedAt  time.Time
	FinishedAt time.Time
}

// NetHost is one discovered device, with the evidence that found it.
type NetHost struct {
	RunID     string
	IP        string
	MAC       string
	Vendor    string
	Hostnames string
	OSHint    string
	TTL       int
	Sources   string
}

// NetPort is one TCP answer for a device.
type NetPort struct {
	RunID        string
	IP           string
	Port         int
	State        string
	TLSSubject   string
	TLSIssuer    string
	TLSNoteAfter string
}

// netRunStatusTerminal reports whether status ends a run. Mirrors
// isTerminalStatus for scans, kept local so the two lifecycles stay separate.
func netRunStatusTerminal(status string) bool {
	switch status {
	case "done", "error", "cancelled":
		return true
	}
	return false
}

// CreateNetRun inserts a queued run.
func (s *Store) CreateNetRun(r NetRun) error {
	routed := 0
	if r.Routed {
		routed = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO net_runs (id, cidr, iface, routed, status, error, host_count, packets_sent, created_at, finished_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.CIDR, r.Iface, routed, r.Status, "", r.HostCount, r.PacketsSent,
		r.CreatedAt.UTC().Format(time.RFC3339Nano), "")
	return err
}

// SetNetRunStatus moves a run to status. Terminal statuses stamp finished_at;
// reopening clears it.
func (s *Store) SetNetRunStatus(id, status, errMsg string) error {
	finished := ""
	if netRunStatusTerminal(status) {
		finished = time.Now().UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.Exec(
		`UPDATE net_runs SET status=?, error=?, finished_at=? WHERE id=?`,
		status, errMsg, finished, id)
	return err
}

// SetNetRunCounts records the outcome counters at the end of a run.
func (s *Store) SetNetRunCounts(id string, hosts, packets, durationMS int) error {
	_, err := s.db.Exec(
		`UPDATE net_runs SET host_count=?, packets_sent=?, duration_ms=? WHERE id=?`,
		hosts, packets, durationMS, id)
	return err
}

// GetNetRun reads one run.
func (s *Store) GetNetRun(id string) (*NetRun, error) {
	row := s.readDB().QueryRow(
		`SELECT id, cidr, iface, routed, status, error, host_count, packets_sent, duration_ms, created_at, finished_at
		 FROM net_runs WHERE id=?`, id)
	r, err := scanNetRun(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("net run not found")
		}
		return nil, err
	}
	return r, nil
}

// ListNetRuns returns runs newest first.
func (s *Store) ListNetRuns(limit int) ([]NetRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.readDB().Query(
		`SELECT id, cidr, iface, routed, status, error, host_count, packets_sent, duration_ms, created_at, finished_at
		 FROM net_runs ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NetRun
	for rows.Next() {
		r, err := scanNetRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanNetRun(row rowScanner) (*NetRun, error) {
	var (
		r                    NetRun
		routed               int
		created, finishedRaw string
	)
	if err := row.Scan(&r.ID, &r.CIDR, &r.Iface, &routed, &r.Status, &r.Err, &r.HostCount, &r.PacketsSent, &r.DurationMS, &created, &finishedRaw); err != nil {
		return nil, err
	}
	r.Routed = routed != 0
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if finishedRaw != "" {
		r.FinishedAt, _ = time.Parse(time.RFC3339Nano, finishedRaw)
	}
	return &r, nil
}

// AddNetHost upserts one device row.
func (s *Store) AddNetHost(h NetHost) error {
	_, err := s.db.Exec(
		`INSERT INTO net_hosts (run_id, ip, mac, vendor, hostnames, os_hint, ttl, sources)
		 VALUES (?,?,?,?,?,?,?,?)
		 ON CONFLICT(run_id, ip) DO UPDATE SET
		   mac=excluded.mac, vendor=excluded.vendor, hostnames=excluded.hostnames,
		   os_hint=excluded.os_hint, ttl=excluded.ttl, sources=excluded.sources`,
		h.RunID, h.IP, h.MAC, h.Vendor, h.Hostnames, h.OSHint, h.TTL, h.Sources)
	return err
}

// AddNetPort upserts one port row.
func (s *Store) AddNetPort(p NetPort) error {
	_, err := s.db.Exec(
		`INSERT INTO net_ports (run_id, ip, port, state, tls_subject, tls_issuer, tls_not_after)
		 VALUES (?,?,?,?,?,?,?)
		 ON CONFLICT(run_id, ip, port) DO UPDATE SET
		   state=excluded.state, tls_subject=excluded.tls_subject,
		   tls_issuer=excluded.tls_issuer, tls_not_after=excluded.tls_not_after`,
		p.RunID, p.IP, p.Port, p.State, p.TLSSubject, p.TLSIssuer, p.TLSNoteAfter)
	return err
}

// NetHosts returns the devices of a run, ordered numerically by address.
func (s *Store) NetHosts(runID string) ([]NetHost, error) {
	rows, err := s.readDB().Query(
		`SELECT run_id, ip, mac, vendor, hostnames, os_hint, ttl, sources
		 FROM net_hosts WHERE run_id=? ORDER BY ip`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NetHost
	for rows.Next() {
		var h NetHost
		if err := rows.Scan(&h.RunID, &h.IP, &h.MAC, &h.Vendor, &h.Hostnames, &h.OSHint, &h.TTL, &h.Sources); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// NetPorts returns every port row of a run.
func (s *Store) NetPorts(runID string) ([]NetPort, error) {
	rows, err := s.readDB().Query(
		`SELECT run_id, ip, port, state, tls_subject, tls_issuer, tls_not_after
		 FROM net_ports WHERE run_id=? ORDER BY ip, port`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NetPort
	for rows.Next() {
		var p NetPort
		if err := rows.Scan(&p.RunID, &p.IP, &p.Port, &p.State, &p.TLSSubject, &p.TLSIssuer, &p.TLSNoteAfter); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteNetRun removes a run and its devices in one transaction. It is pinned
// by TestNetRunRoundTripAndCascade the same way DeleteScan is: the second run
// must survive, which fails if a DELETE loses its WHERE clause.
func (s *Store) DeleteNetRun(id string) error {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM net_runs WHERE id=?`, id).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		return fmt.Errorf("net run not found")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, table := range []string{"net_ports", "net_hosts"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE run_id=?`, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM net_runs WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

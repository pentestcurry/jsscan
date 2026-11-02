package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"jsscan/internal/crawl"
	"jsscan/internal/secrets"
)

func (s *Store) CreateScan(id string, opts Options) (*Scan, error) {
	if opts.KnowledgeVersion == "" {
		opts.KnowledgeVersion = secrets.KnowledgeVersion()
	}
	now := time.Now().UTC()
	_, err := s.db.Exec(
		`INSERT INTO scans (id, domain, status, created_at, options_json) VALUES (?, ?, ?, ?, ?)`,
		id, opts.Domain, string(StatusQueued), now.Format(time.RFC3339Nano), mustJSON(opts),
	)
	if err != nil {
		return nil, err
	}
	return &Scan{
		ID:        id,
		Domain:    opts.Domain,
		Status:    StatusQueued,
		CreatedAt: now,
		Options:   opts,
	}, nil
}

func (s *Store) SetStatus(id string, st Status, errMsg string) error {
	if st == StatusDone || st == StatusError || st == StatusCancelled || st == StatusStopped {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		_, err := s.db.Exec(
			`UPDATE scans SET status=?, error=?, finished_at=? WHERE id=?`,
			string(st), errMsg, now, id,
		)
		return err
	}
	_, err := s.db.Exec(`UPDATE scans SET status=?, error=?, finished_at=NULL WHERE id=?`, string(st), errMsg, id)
	return err
}

func (s *Store) SetStoppedStage(id, stage string) error {
	_, err := s.db.Exec(`UPDATE scans SET stopped_stage=? WHERE id=?`, stage, id)
	return err
}

func (s *Store) ClearStoppedStage(id string) error {
	_, err := s.db.Exec(`UPDATE scans SET stopped_stage='' WHERE id=?`, id)
	return err
}

// SetScheduledAt paces a monitor scan: the scheduler stamps it each time it starts
// a child, so triggers recur on the interval and are not multiplied by restarts.
func (s *Store) SetScheduledAt(id string, t time.Time) error {
	_, err := s.db.Exec(`UPDATE scans SET scheduled_at=? WHERE id=?`, t.Format(time.RFC3339Nano), id)
	return err
}

func (s *Store) SetWarnings(id string, warnings []string) error {
	if warnings == nil {
		warnings = []string{}
	}
	_, err := s.db.Exec(`UPDATE scans SET warnings_json=? WHERE id=?`, mustJSON(warnings), id)
	return err
}

func (s *Store) SetProgress(id string, progress Event) error {
	// progress_at records when the snapshot was written. A running scan whose
	// snapshot stops moving is stalled — the UI uses it to say "no progress
	// for Nm" instead of painting a live bar for a wedged crawl.
	_, err := s.db.Exec(`UPDATE scans SET progress_json=?, progress_at=? WHERE id=?`,
		mustJSON(progress), time.Now().UTC().Format(time.RFC3339Nano), id)
	return err
}

func (s *Store) ListScans() ([]ScanListItem, error) { return s.listScans("") }

// ListScansByDomain returns the recent runs of one domain. The scan page's
// compare picker only ever wants same-domain runs, and filtering the whole
// estate client-side made every scan open pay the history query.
func (s *Store) ListScansByDomain(domain string) ([]ScanListItem, error) {
	return s.listScans(domain)
}

func (s *Store) listScans(domain string) ([]ScanListItem, error) {
	where := ""
	var args []any
	if domain != "" {
		where = " WHERE domain = ?"
		args = append(args, domain)
	}
	// The two counts are grouped once over the scans on the page rather than
	// run as a correlated subquery per row (200 scans = 400 index walks). The
	// CTE limits the page first, and the IN (...) lets each grouped scan seek
	// only those scan ids.
	rows, err := s.readDB().Query(`
WITH recent AS (
  SELECT id, domain, status, created_at, finished_at, error, options_json, progress_json, progress_at
  FROM scans`+where+`
  ORDER BY created_at DESC
  LIMIT 200
)
SELECT r.id, r.domain, r.status, r.created_at, r.finished_at, r.error,
  COALESCE(n.c, 0), COALESCE(h.c, 0), COALESCE(r.options_json,''), COALESCE(r.progress_json,''),
  COALESCE(r.progress_at,'')
FROM recent r
LEFT JOIN (SELECT scan_id, COUNT(*) c FROM scan_names
           WHERE scan_id IN (SELECT id FROM recent) GROUP BY scan_id) n ON n.scan_id = r.id
LEFT JOIN (SELECT scan_id, COUNT(*) c FROM scan_hosts
           WHERE status='alive' AND scan_id IN (SELECT id FROM recent) GROUP BY scan_id) h ON h.scan_id = r.id
ORDER BY r.created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ScanListItem
	for rows.Next() {
		var it ScanListItem
		var created string
		var optsJSON string
		var progressJSON string
		var finished sql.NullString
		if err := rows.Scan(&it.ID, &it.Domain, &it.Status, &created, &finished, &it.Error, &it.NameCount, &it.AliveCount, &optsJSON, &progressJSON, &it.ProgressAt); err != nil {
			return nil, err
		}
		if optsJSON != "" {
			var opts Options
			if json.Unmarshal([]byte(optsJSON), &opts) == nil {
				it.ScheduleIntervalMin = opts.ScheduleIntervalMin
				it.SchedulePaused = opts.SchedulePaused
			}
		}
		if progressJSON != "" {
			var ev Event
			if json.Unmarshal([]byte(progressJSON), &ev) == nil {
				it.Progress = &ev
			}
		}
		t, err := time.Parse(time.RFC3339Nano, created)
		if err != nil {
			t, _ = time.Parse(time.RFC3339, created)
		}
		it.CreatedAt = t
		if finished.Valid && finished.String != "" {
			ft, err := time.Parse(time.RFC3339Nano, finished.String)
			if err != nil {
				ft, _ = time.Parse(time.RFC3339, finished.String)
			}
			it.FinishedAt = &ft
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// scanScopedTables is every table whose rows belong to exactly one scan.
// DeleteScan clears all of them before removing the scan row itself.
// TestDeleteScanCoversEveryScanScopedTable reads the live schema and fails when
// a table grows a scan_id column that is missing here, so this list cannot
// silently fall behind the schema the way it did for six tables.
var scanScopedTables = []string{
	"scan_names", "scan_hosts", "scan_exclusions",
	"scan_url_exclusions", "scan_urls", "scan_params", "scan_secrets",
	"scan_nuclei", "scan_authdiff", "scan_findings", "scan_evidence",
	"scan_module_exports", "scan_source_names", "scan_evidence_runs",
}

// DeleteScan removes a scan and every row keyed to it in scanScopedTables.
func (s *Store) DeleteScan(id string) error {
	var cnt int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM scans WHERE id=?`, id).Scan(&cnt); err != nil {
		return err
	}
	if cnt == 0 {
		return fmt.Errorf("scan not found")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Table names are compile-time constants, not user input.
	for _, table := range scanScopedTables {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE scan_id=?`, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM scans WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetScan(id string) (*Scan, error) {
	return s.getScan(context.Background(), id, true, true)
}

func (s *Store) GetScanSummary(id string) (*Scan, error) {
	return s.getScan(context.Background(), id, false, true)
}

// GetScanContext is GetScan with a context. Cancelling it is the only way to
// preempt a running query: the store holds a single connection, so a wedged read
// blocks every other read and the write a stop needs.
func (s *Store) GetScanContext(ctx context.Context, id string) (*Scan, error) {
	return s.getScan(ctx, id, true, true)
}

// GetScanSummaryContext is GetScanSummary with a context; see GetScanContext.
func (s *Store) GetScanSummaryContext(ctx context.Context, id string) (*Scan, error) {
	return s.getScan(ctx, id, false, true)
}

// GetScanShellContext is the scan-open read: page-level data (summary, scope,
// names, hosts, evidence count, secret rollup) without the two big row tables
// (secrets, params) or the nuclei rows. The dashboard endpoint serves this, and
// the rows reach the UI through /secrets and /params when a tab opens. The
// plain GetScan/GetScanSummary stay the full reads for code that iterates the
// rows; do not add a heavy read under a summary path (gap 19).
func (s *Store) GetScanShellContext(ctx context.Context, id string) (*Scan, error) {
	return s.getScan(ctx, id, false, false)
}

// GetScanShell is GetScanShellContext with background context — the public
// context-free signature stays for callers that run outside a request.
func (s *Store) GetScanShell(id string) (*Scan, error) {
	return s.getScan(context.Background(), id, false, false)
}

// ScanExists reports whether the store knows this scan.
//
// It is the cheap existence check the read path needs: GetScanSummary runs
// the URL summarisation, which is too heavy to call on every request just to
// learn whether the id is real.
func (s *Store) ScanExists(id string) (bool, error) {
	var one int
	err := s.readDB().QueryRow(`SELECT 1 FROM scans WHERE id=? LIMIT 1`, id).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// maxCrawlFrontierItems bounds what a stopped run persists. The pending queue is
// the work a resume continues with; 50k URLs is far beyond a real frontier and
// keeps the column from becoming a second copy of the URL table.
const maxCrawlFrontierItems = 50000

// SetCrawlFrontier stores the pending crawl queue a stopped run captured, so
// Resume continues with the discovered-but-unfetched work instead of restarting
// from the host seeds. Passing nil clears it — a finished run has no pending
// work, and a stale frontier would replay URLs the target has moved on from.
func (s *Store) SetCrawlFrontier(id string, items []crawl.FrontierItem) error {
	if len(items) > maxCrawlFrontierItems {
		items = items[:maxCrawlFrontierItems]
	}
	payload := "[]"
	if len(items) > 0 {
		payload = mustJSON(items)
	}
	_, err := s.db.Exec(`UPDATE scans SET crawl_frontier_json=? WHERE id=?`, payload, id)
	return err
}

// GetCrawlFrontier returns the pending queue saved by a stopped run.
func (s *Store) GetCrawlFrontier(id string) ([]crawl.FrontierItem, error) {
	var raw string
	err := s.readDB().QueryRow(`SELECT COALESCE(crawl_frontier_json,'') FROM scans WHERE id=?`, id).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("scan not found")
	}
	if err != nil {
		return nil, err
	}
	if raw == "" || raw == "[]" {
		return nil, nil
	}
	var items []crawl.FrontierItem
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil, err
	}
	return items, nil
}

// ScanProgress is the two-field read an event stream needs on connect: the last
// persisted progress frame and the scan's status.
//
// The shell is far too heavy for that — it loads names, hosts, the secret
// rollup and the URL aggregates — and an SSE connect happens on every scan-page
// and URI-page open, so the dashboard paid a full scan read just to decide
// whether to replay a terminal frame.
func (s *Store) ScanProgress(id string) (*Event, Status, string, error) {
	var progressJSON, status, errMsg string
	err := s.readDB().QueryRow(
		`SELECT COALESCE(progress_json,''), status, COALESCE(error,'') FROM scans WHERE id=?`, id,
	).Scan(&progressJSON, &status, &errMsg)
	if err == sql.ErrNoRows {
		return nil, "", "", fmt.Errorf("scan not found")
	}
	if err != nil {
		return nil, "", "", err
	}
	var ev *Event
	if progressJSON != "" {
		var e Event
		if json.Unmarshal([]byte(progressJSON), &e) == nil {
			ev = &e
		}
	}
	return ev, Status(status), errMsg, nil
}

// ScanFingerprint is the row counts of a scan's data tables.
//
// It exists because a scan is not immutable: a crawl or a verify-secrets pass
// added to a *finished* scan leaves its status alone, so a reader that caches
// a payload cannot tell that the payload went stale. The counts change when
// the data changes, so a reader can validate a cached payload against this
// without reading the payload itself.
type ScanFingerprint struct {
	ScanID   string `json:"scan_id"`
	Domain   string `json:"domain"`
	Status   string `json:"status"`
	URLs     int    `json:"urls"`
	Secrets  int    `json:"secrets"`
	Params   int    `json:"params"`
	Findings int    `json:"findings"`
	Hosts    int    `json:"hosts"`
	Names    int    `json:"names"`
	// Exclusions counts the scan's out-of-scope entries. The exclude
	// endpoint rewrites them without touching the other tables.
	Exclusions int `json:"exclusions"`
	// VerdictWeight is a checksum of the secret rows' verification verdicts:
	// 0 for a row with no verdict, 1 for "not confirmed", 2 for "confirmed".
	// A verify-secrets pass rewrites those verdicts without changing how many
	// secret rows there are, so the row count alone cannot see it.
	VerdictWeight int    `json:"verdict_weight"`
	Finished      string `json:"finished_at,omitempty"`
}

// ScanFingerprint returns the row counts of a scan's data tables.
//
// One query: it is the cheap read a cache can validate against, and it has
// to see the mutations that leave the row counts alone — a verify-secrets
// pass rewrites verdicts, and an exclude rewrites the exclusion list.
func (s *Store) ScanFingerprint(id string) (*ScanFingerprint, error) {
	fp := &ScanFingerprint{ScanID: id}
	err := s.readDB().QueryRow(`
SELECT sc.domain, sc.status, COALESCE(sc.finished_at, ''),
  (SELECT COUNT(*) FROM scan_urls WHERE scan_id = sc.id),
  (SELECT COUNT(*) FROM scan_secrets WHERE scan_id = sc.id),
  (SELECT COUNT(*) FROM scan_params WHERE scan_id = sc.id),
  (SELECT COUNT(*) FROM scan_findings WHERE scan_id = sc.id),
  (SELECT COUNT(*) FROM scan_hosts WHERE scan_id = sc.id),
  (SELECT COUNT(*) FROM scan_names WHERE scan_id = sc.id),
  (SELECT COUNT(*) FROM scan_exclusions WHERE scan_id = sc.id),
  (SELECT COALESCE(SUM(CASE WHEN verified IS NULL THEN 0 WHEN verified != 0 THEN 2 ELSE 1 END), 0)
     FROM scan_secrets WHERE scan_id = sc.id)
FROM scans sc WHERE sc.id = ?`, id).
		Scan(&fp.Domain, &fp.Status, &fp.Finished, &fp.URLs, &fp.Secrets, &fp.Params,
			&fp.Findings, &fp.Hosts, &fp.Names, &fp.Exclusions, &fp.VerdictWeight)
	if err != nil {
		return nil, err
	}
	return fp, nil
}

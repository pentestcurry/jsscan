package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// boolInt stores a Go bool in SQLite's integer form without relying on the
// driver's bool binding.
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// occurrenceCount keeps the stored counter at least 1: a parameter is a fact
// the moment it is extracted.
func occurrenceCount(n int) int {
	if n < 1 {
		return 1
	}
	return n
}

// SetUnlimited toggles the scan's unlimited flag on its stored options, so a crawl started
// from the dashboard can lift its ceilings without recreating the scan.
func (s *Store) SetUnlimited(id string, on bool) error {
	return s.setBoolOption(id, func(o *Options) { o.Unlimited = on })
}

// SetIgnoreRobots toggles whether the crawl ignores robots.txt Disallow rules, on the same
// stored options a dashboard-started crawl reads.
func (s *Store) SetIgnoreRobots(id string, on bool) error {
	return s.setBoolOption(id, func(o *Options) { o.IgnoreRobots = on })
}

// SetFetchExternalScripts toggles whether the crawl fetches cross-host scripts it discovered.
func (s *Store) SetFetchExternalScripts(id string, on bool) error {
	return s.setBoolOption(id, func(o *Options) { o.FetchExternalScripts = on })
}

// SetAuthDiff toggles the crawl's differential replay flag on the same stored options a
// dashboard-started crawl reads.
func (s *Store) SetAuthDiff(id string, on bool) error {
	return s.setBoolOption(id, func(o *Options) { o.AuthDiff = on })
}

// SetProbeWebsockets toggles the opt-in realtime handshake probe on the same stored
// options a dashboard-started crawl reads.
func (s *Store) SetProbeWebsockets(id string, on bool) error {
	return s.setBoolOption(id, func(o *Options) { o.ProbeWebsockets = on })
}

// SetConfirmSignals turns the opt-in active confirmation pass on or off for a scan.
func (s *Store) SetConfirmSignals(id string, on bool) error {
	return s.setBoolOption(id, func(o *Options) { o.ConfirmSignals = on })
}

// SetVerifySecrets turns the opt-in live credential check on or off for a scan.
func (s *Store) SetVerifySecrets(id string, on bool) error {
	return s.setBoolOption(id, func(o *Options) { o.VerifySecrets = on })
}

// SetArchivedBundles toggles the Wayback JS/JSON archive pass on the same stored
// options a dashboard-started crawl reads.
func (s *Store) SetArchivedBundles(id string, on bool) error {
	return s.setBoolOption(id, func(o *Options) { o.ArchivedBundles = on })
}

// setBoolOption rewrites a single flag on a scan's stored options, leaving every other field
// as it was. options_json is the source of truth for a run, so a crawl started from the
// dashboard is configured by writing here rather than by recreating the scan.
func (s *Store) setBoolOption(id string, apply func(*Options)) error {
	var raw string
	if err := s.readDB().QueryRow(`SELECT options_json FROM scans WHERE id=?`, id).Scan(&raw); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("scan not found")
		}
		return err
	}
	var opts Options
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &opts)
	}
	apply(&opts)
	_, err := s.db.Exec(`UPDATE scans SET options_json=? WHERE id=?`, mustJSON(opts), id)
	return err
}

// SetScanSchedule rewrites a scan's monitoring settings in place. A terminal scan has no
// other way to be re-scheduled: options_json is the source of truth, so the monitor is
// edited there instead of recreating the scan and losing its findings.
func (s *Store) SetScanSchedule(id string, intervalMin int, paused bool, webhookURL string) error {
	return s.setBoolOption(id, func(opts *Options) {
		opts.ScheduleIntervalMin = intervalMin
		opts.SchedulePaused = paused
		opts.WebhookURL = strings.TrimSpace(webhookURL)
	})
}

// getScan loads a scan. includeURLs is the §3.24 wall: URL rows page from
// their own endpoint and never travel in the scan payload. includeRows is the
// same wall for the other two big row tables — a scan-open read must not
// pull 44,363 parameter rows (13 MB of JSON) and the secret rows through the
// payload (measured 2026-10-23: 28.2 MB payload, 3.6-4.7 s warm); the shell
// (includeRows=false) keeps names, hosts, scope, the secret rollup and the
// evidence count, and the rows come from /secrets and /params when a tab
// opens. GetScan stays the full read for the paths that iterate rows
// (export, report, diff, verify counts).
func (s *Store) getScan(ctx context.Context, id string, includeURLs, includeRows bool) (*Scan, error) {
	var (
		domain, status, created, optsJSON, warnJSON, errMsg, enumJSON, liveJSON, crawlJSON, progressJSON, stoppedStage, nucleiJSON, scheduledAt, progressAt string
		finished                                                                                                                                            sql.NullString
	)
	err := s.readDB().QueryRowContext(ctx, `
SELECT domain, status, created_at, finished_at, options_json, warnings_json, error, enum_json, live_json,
       COALESCE(progress_json,''), COALESCE(crawl_json,''), COALESCE(stopped_stage,''), COALESCE(nuclei_json,''),
       COALESCE(scheduled_at,''), COALESCE(progress_at,'')
FROM scans WHERE id=?`, id).Scan(
		&domain, &status, &created, &finished, &optsJSON, &warnJSON, &errMsg, &enumJSON, &liveJSON, &progressJSON, &crawlJSON, &stoppedStage, &nucleiJSON, &scheduledAt, &progressAt,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("scan not found")
	}
	if err != nil {
		return nil, err
	}

	sc := &Scan{
		ID:           id,
		Domain:       domain,
		Status:       Status(status),
		Error:        errMsg,
		StoppedStage: stoppedStage,
		ProgressAt:   progressAt,
	}
	t, err := time.Parse(time.RFC3339Nano, created)
	if err != nil {
		t, _ = time.Parse(time.RFC3339, created)
	}
	sc.CreatedAt = t
	if finished.Valid && finished.String != "" {
		ft, err := time.Parse(time.RFC3339Nano, finished.String)
		if err != nil {
			ft, _ = time.Parse(time.RFC3339, finished.String)
		}
		sc.FinishedAt = &ft
	}
	if scheduledAt != "" {
		st, err := time.Parse(time.RFC3339Nano, scheduledAt)
		if err != nil {
			st, _ = time.Parse(time.RFC3339, scheduledAt)
		}
		sc.ScheduledAt = &st
	}
	_ = json.Unmarshal([]byte(optsJSON), &sc.Options)
	_ = json.Unmarshal([]byte(warnJSON), &sc.Warnings)
	if enumJSON != "" {
		var es EnumSummary
		if json.Unmarshal([]byte(enumJSON), &es) == nil {
			sc.Enum = &es
		}
	}
	if liveJSON != "" {
		var ls LiveSummary
		if json.Unmarshal([]byte(liveJSON), &ls) == nil {
			sc.Live = &ls
		}
	}
	if crawlJSON != "" {
		var cs CrawlSummary
		if json.Unmarshal([]byte(crawlJSON), &cs) == nil {
			sc.Crawl = &cs
		}
	}
	// The crawl summary's route count is the number of endpoints, and a
	// summary written before the endpoint count existed counted the rows
	// instead. The rows are the truth, so the count is recomputed from them
	// on the way out: a stored summary must never quote a number the data
	// contradicts.
	if sc.Crawl != nil && sc.Crawl.Counts != nil {
		if endpoints, rows, err := s.countRouteEndpoints(ctx, id); err == nil && endpoints > 0 {
			sc.Crawl.Counts["route"] = endpoints
			sc.Crawl.Counts["route_rows"] = rows
		}
	}
	if nucleiJSON != "" {
		var ns NucleiSummary
		if json.Unmarshal([]byte(nucleiJSON), &ns) == nil {
			sc.Nuclei = &ns
		}
	}
	if progressJSON != "" {
		var ev Event
		if json.Unmarshal([]byte(progressJSON), &ev) == nil {
			sc.Progress = &ev
		}
	}

	ex, err := s.loadExclusions(ctx, id)
	if err != nil {
		return nil, err
	}
	sc.Excluded = ex
	if includeRows {
		// The row-iterating reads (export, report, diff) keep the full arrays.
		names, err := s.loadNames(ctx, id)
		if err != nil {
			return nil, err
		}
		sc.Names = names
		hosts, err := s.loadHosts(ctx, id)
		if err != nil {
			return nil, err
		}
		hosts, _, _ = ApplyHostExclusions(hosts, ex)
		sc.Hosts = hosts
		sc.Scope = scopeStats(hosts, len(ex))
	} else {
		// The shell (§3.106): the full host array parsed every host's TLS info
		// and the names array carried the whole enumeration on every scan-open
		// and every SSE refresh (7.5 MB together on the reference estate). The
		// shell carries counts with the same semantics — light status rows
		// through the same exclusion pass — and the tabs fetch the rows through
		// /hosts and /names when they open.
		light, err := s.loadHostStatuses(ctx, id)
		if err != nil {
			return nil, err
		}
		marked, _, _ := ApplyHostExclusions(light, ex)
		sc.Scope = scopeStats(marked, len(ex))
		sc.HostSummary = hostSummary(marked)
		sc.NameCount = s.nameCount(ctx, id)
	}
	urlEx, err := s.loadURLExclusions(ctx, id)
	if err != nil {
		return nil, err
	}
	sc.URLExcluded = urlEx
	// The Evidence tab's badge needs the count before the tab is opened, so
	// it comes with the scan rather than with the tab.
	var evidenceRows int
	if cerr := s.readDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_evidence WHERE scan_id=?`, id).Scan(&evidenceRows); cerr == nil {
		sc.EvidenceCount = evidenceRows
	}
	// The value-level roll-up: a scan with 22,000 secret rows must report the
	// handful of distinct values worth reading, not the row count alone.
	if rollup, rerr := s.SecretRollup(ctx, id); rerr == nil {
		sc.SecretRollup = rollup
	}
	// The nuclei rows stay in every read: the Nuclei tab renders from the
	// payload (research 12: 71 rows estate-wide — a tiny table), and dropping
	// them would need a second endpoint for no measured gain.
	nucleiResults, err := s.loadNuclei(ctx, id)
	if err != nil {
		return nil, err
	}
	sc.NucleiResults = nucleiResults
	if includeRows {
		secrets, err := s.loadSecrets(ctx, id)
		if err != nil {
			return nil, err
		}
		sc.Secrets = secrets
		params, err := s.loadParams(ctx, id)
		if err != nil {
			return nil, err
		}
		sc.Params = params
	}
	if includeURLs {
		urls, err := s.loadURLs(ctx, id)
		if err != nil {
			return nil, err
		}
		urls, _ = ApplyURLExclusions(urls, urlEx, ex)
		hostRows := sc.Hosts
		if hostRows == nil {
			// Marking a URL row needs only whether its host answered, so light
			// status rows are enough when the full array was not loaded.
			if hostRows, err = s.loadHostStatuses(ctx, id); err != nil {
				return nil, err
			}
		}
		sc.URLs = markUnscannedURLs(urls, hostRows)
		sc.URLScope = urlScopeStats(sc.URLs)
	} else {
		stats, err := s.summarizeURLs(ctx, sc)
		if err != nil {
			return nil, err
		}
		sc.URLScope = stats
	}
	return sc, nil
}

func scopeStats(hosts []HostRow, excludedPatterns int) *ScopeStats {
	st := &ScopeStats{ExcludedCount: excludedPatterns}
	for _, h := range hosts {
		if h.OutOfScope {
			st.ExcludedHosts++
		}
		if h.Status != "alive" {
			continue
		}
		st.AliveTotal++
		if h.OutOfScope {
			st.AliveOutOfScope++
		} else {
			st.AliveInScope++
		}
	}
	return st
}

// GetURLExclusions returns the scan's current URI out-of-scope patterns. Like
// GetExclusions, it exists for the scope import's additive merge.
func (s *Store) GetURLExclusions(id string) ([]string, error) {
	return s.loadURLExclusions(context.Background(), id)
}

func (s *Store) loadURLExclusions(ctx context.Context, id string) ([]string, error) {
	rows, err := s.readDB().QueryContext(ctx, `SELECT pattern FROM scan_url_exclusions WHERE scan_id=? ORDER BY pattern`, id)
	if err != nil {
		// Table may not exist on very old DBs before migrate creates it.
		if strings.Contains(err.Error(), "no such table") {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// countRouteEndpoints counts the scan's route endpoints and the rows behind
// them.
//
// An endpoint is a distinct path: a route row's url column holds the path and
// its host column the host, and the same path seen on three hosts is one
// endpoint in the application's own vocabulary. The row count is the number of
// sightings, which is the evidence.
func (s *Store) countRouteEndpoints(ctx context.Context, id string) (endpoints, rows int, err error) {
	err = s.readDB().QueryRowContext(ctx, `SELECT COUNT(DISTINCT url), COUNT(*) FROM scan_urls
WHERE scan_id=? AND lower(kind)='route'`, id).Scan(&endpoints, &rows)
	return endpoints, rows, err
}

// summarizeURLs summarises a scan's URLs after out-of-scope removal.
func (s *Store) summarizeURLs(ctx context.Context, sc *Scan) (*URLScopeStats, error) {
	// Scope counts use a compact aggregate over the stored URL rows.
	outExpr, outArgs := urlOutOfScopeExpression(sc)
	var stats URLScopeStats
	queryArgs := append([]any{}, outArgs...)
	queryArgs = append(queryArgs, outArgs...)
	queryArgs = append(queryArgs, outArgs...)
	queryArgs = append(queryArgs, sc.ID)
	// The route count is the number of *endpoints*, not the number of route
	// rows: the same path read out of three bundles is three rows and one
	// endpoint, and the number a reader quotes has to be the endpoint. The
	// row count is counted beside it, because the rows are the evidence.
	err := s.readDB().QueryRowContext(ctx, `SELECT COUNT(*),
COALESCE(SUM(CASE WHEN `+outExpr+` THEN 1 ELSE 0 END),0),
COALESCE(SUM(CASE WHEN NOT (`+outExpr+`) AND lower(u.kind)='js' THEN 1 ELSE 0 END),0),
COALESCE(SUM(CASE WHEN NOT (`+outExpr+`) AND lower(u.kind)='route' THEN 1 ELSE 0 END),0)
FROM scan_urls u WHERE u.scan_id=?`, queryArgs...).Scan(
		&stats.Total, &stats.ExcludedCount, &stats.JSInScope, &stats.RouteCandidateRows,
	)
	if err != nil {
		return nil, err
	}
	// The distinct endpoints: a route's url column holds the *path*, and the
	// host column the host it was found on. An endpoint is a distinct path —
	// the plan's own measurement, cleric.ai's 2,888 route rows are 291
	// endpoints. The same path on eighteen hosts is one endpoint: it is one
	// route in the application's own vocabulary, repeated across the estate.
	if err := s.readDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM (
  SELECT DISTINCT u.url FROM scan_urls u
  WHERE u.scan_id=? AND NOT (`+outExpr+`) AND lower(u.kind)='route')`,
		append([]any{sc.ID}, outArgs...)...).Scan(&stats.RouteCandidates); err != nil {
		return nil, err
	}
	stats.InScope = stats.Total - stats.ExcludedCount
	return &stats, nil
}

func urlPagePredicate(sc *Scan, filter, search string) (string, []any) {
	where := `u.scan_id=?`
	args := []any{sc.ID}
	switch filter {
	case "in_scope":
		where += ` AND NOT (` + urlOutOfScopeExpressionOnly(sc) + `)`
	case "out_of_scope":
		where += ` AND (` + urlOutOfScopeExpressionOnly(sc) + `)`
	case "page", "js", "other", "route":
		where += ` AND lower(u.kind)=?`
		args = append(args, filter)
		where += ` AND NOT (` + urlOutOfScopeExpressionOnly(sc) + `)`
		args = append(args, urlOutOfScopeArgs(sc)...)
	case "verified", "unverified":
		// Route rows the soft-404 check settled (or failed to settle). Kind and the
		// unverified flag were both applied client-side before; doing it in SQL keeps the
		// page totals and paging honest.
		where += ` AND lower(u.kind)='route' AND u.unverified=?`
		args = append(args, filter == "unverified")
		where += ` AND NOT (` + urlOutOfScopeExpressionOnly(sc) + `)`
		args = append(args, urlOutOfScopeArgs(sc)...)
	case "config-probe", "ws-discovery":
		// These are discovery labels, not kinds: rows the crawl itself generated by
		// probing config paths or by finding WebSocket/EventSource endpoints. They
		// live in discovered_from, which holds one vocabulary. Filtering happens in
		// SQL so the host paging and totals cover every match, not just the loaded
		// page.
		where += ` AND lower(u.discovered_from)=?`
		args = append(args, filter)
	}
	if filter == "in_scope" || filter == "out_of_scope" {
		args = append(args, urlOutOfScopeArgs(sc)...)
	}
	if search = strings.TrimSpace(search); search != "" {
		search = strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(search)
		where += ` AND (u.url LIKE ? ESCAPE '\' OR u.host LIKE ? ESCAPE '\' OR u.title LIKE ? ESCAPE '\')`
		pattern := "%" + search + "%"
		args = append(args, pattern, pattern, pattern)
	}
	return where, args
}

func urlOutOfScopeExpressionOnly(sc *Scan) string {
	hosts, exact := urlExclusionParts(sc.URLExcluded)
	parts := []string{`NOT EXISTS (SELECT 1 FROM scan_hosts h WHERE h.scan_id=u.scan_id AND lower(h.host)=lower(u.host) AND h.status='alive' AND NOT EXISTS (SELECT 1 FROM scan_exclusions e WHERE e.scan_id=h.scan_id AND lower(e.host)=lower(h.host)))`}
	if len(hosts) > 0 {
		parts = append(parts, `lower(u.host) IN (`+sqlPlaceholders(len(hosts))+`)`)
	}
	if len(exact) > 0 {
		parts = append(parts, `lower(CASE WHEN substr(u.url,-1)='/' THEN substr(u.url,1,length(u.url)-1) ELSE u.url END) IN (`+sqlPlaceholders(len(exact))+`)`)
	}
	return strings.Join(parts, " OR ")
}

func urlOutOfScopeArgs(sc *Scan) []any {
	hosts, exact := urlExclusionParts(sc.URLExcluded)
	args := make([]any, 0, len(hosts)+len(exact))
	for _, host := range hosts {
		args = append(args, host)
	}
	for _, raw := range exact {
		args = append(args, raw)
	}
	return args
}

func urlOutOfScopeExpression(sc *Scan) (string, []any) {
	return urlOutOfScopeExpressionOnly(sc), urlOutOfScopeArgs(sc)
}

func urlExclusionParts(patterns []string) (hosts, exact []string) {
	hostSet, exactSet := map[string]struct{}{}, map[string]struct{}{}
	for _, raw := range patterns {
		raw = strings.ToLower(strings.TrimSpace(raw))
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "://") || strings.Contains(raw, "/") {
			exactSet[strings.TrimSuffix(raw, "/")] = struct{}{}
			rest := raw
			if i := strings.Index(rest, "://"); i >= 0 {
				rest = rest[i+3:]
			}
			if i := strings.IndexAny(rest, "/?#"); i >= 0 {
				rest = rest[:i]
			}
			if rest != "" {
				hostSet[rest] = struct{}{}
			}
		} else {
			hostSet[raw] = struct{}{}
		}
	}
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	for u := range exactSet {
		exact = append(exact, u)
	}
	slices.Sort(hosts)
	slices.Sort(exact)
	return hosts, exact
}

func sqlPlaceholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

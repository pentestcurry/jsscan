package platform

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
)

func (s *Store) SaveCrawl(id string, summary CrawlSummary, urls []URLRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`UPDATE scans SET crawl_json=? WHERE id=?`, mustJSON(summary), id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM scan_urls WHERE scan_id=?`, id); err != nil {
		return err
	}
	for _, u := range urls {
		discoveredFrom, foundIn := splitSourceOf(u)
		if _, err := tx.Exec(
			`INSERT INTO scan_urls (scan_id, host, url, status_code, content_type, title, kind, source, discovered_from, found_in, method, candidate_type, unverified, body_hash, parent_url, ws_status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, u.Host, u.URL, u.StatusCode, u.ContentType, u.Title, u.Kind, u.Source, discoveredFrom, foundIn, u.Method, u.CandidateType, u.Unverified, u.BodyHash, u.ParentURL, u.WSStatus,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MergeCrawl upserts URLs and refreshes crawl summary counts from the full table.
func (s *Store) MergeCrawl(id string, mode string, urls []URLRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, u := range urls {
		discoveredFrom, foundIn := splitSourceOf(u)
		if _, err := tx.Exec(
			`INSERT INTO scan_urls (scan_id, host, url, status_code, content_type, title, kind, source, discovered_from, found_in, method, candidate_type, unverified, body_hash, parent_url, ws_status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(scan_id, host, url, kind) DO UPDATE SET
                host=excluded.host,
                status_code=excluded.status_code,
                content_type=excluded.content_type,
                title=excluded.title,
                kind=excluded.kind,
                source=excluded.source,
                discovered_from=excluded.discovered_from,
                found_in=excluded.found_in,
                method=excluded.method,
                candidate_type=excluded.candidate_type,
                unverified=excluded.unverified,
                body_hash=excluded.body_hash,
                parent_url=excluded.parent_url`,
			id, u.Host, u.URL, u.StatusCode, u.ContentType, u.Title, u.Kind, u.Source, discoveredFrom, foundIn, u.Method, u.CandidateType, u.Unverified, u.BodyHash, u.ParentURL, u.WSStatus,
		); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	all, err := s.loadURLs(context.Background(), id)
	if err != nil {
		return err
	}
	summary := CrawlSummary{Mode: mode, Counts: countURLs(all)}
	_, err = s.db.Exec(`UPDATE scans SET crawl_json=? WHERE id=?`, mustJSON(summary), id)
	return err
}

// countURLs counts what a scan found.
//
// A route is counted as an *endpoint*, not as a row. A route row's url column
// holds the path and its host column the host, and the same path read out of
// three bundles — or found on three hosts — is one endpoint: cleric.ai's
// 2,888 route rows are 291 endpoints. The row count is kept as route_rows
// beside it, because the rows are the evidence — a route read out of four
// bundles is four sightings of one endpoint, and that is worth seeing.
func countURLs(all []URLRow) map[string]int {
	counts := map[string]int{"urls": 0}
	endpoints := map[string]struct{}{}
	routeRows := 0
	for _, u := range all {
		if u.Kind == "route" {
			routeRows++
			endpoints[u.URL] = struct{}{}
			continue
		}
		counts["urls"]++
		if u.Kind != "" {
			counts[u.Kind]++
		}
	}
	counts["route"] = len(endpoints)
	counts["route_rows"] = routeRows
	return counts
}

func (s *Store) loadURLs(ctx context.Context, id string) ([]URLRow, error) {
	rows, err := s.readDB().QueryContext(ctx, `
SELECT host, url, status_code, content_type, title, kind, source, discovered_from, found_in, method, candidate_type, unverified, body_hash, parent_url, ws_status
FROM scan_urls WHERE scan_id=? ORDER BY host, url`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []URLRow
	for rows.Next() {
		var u URLRow
		if err := rows.Scan(&u.Host, &u.URL, &u.StatusCode, &u.ContentType, &u.Title, &u.Kind, &u.Source, &u.DiscoveredFrom, &u.FoundIn, &u.Method, &u.CandidateType, &u.Unverified, &u.BodyHash, &u.ParentURL, &u.WSStatus); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// InsertCrawlURLs makes newly discovered JS candidates visible during a crawl.
func (s *Store) InsertCrawlURLs(id string, urls []URLRow) error {
	if len(urls) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT INTO scan_urls
  (scan_id,host,url,status_code,content_type,title,kind,source,method,candidate_type,unverified,body_hash,parent_url,ws_status)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id,host,url,kind) DO NOTHING`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, u := range urls {
		discoveredFrom, foundIn := splitSourceOf(u)
		if _, err := stmt.Exec(id, u.Host, u.URL, u.StatusCode, u.ContentType, u.Title, u.Kind, u.Source, discoveredFrom, foundIn, u.Method, u.CandidateType, u.Unverified, u.BodyHash, u.ParentURL, u.WSStatus); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetURLWSStatus records the realtime probe's verdict for one URL row. It is written
// after the crawl's own save, so it does not travel through the batch URL writes.
func (s *Store) SetURLWSStatus(id, rawURL, status string) error {
	_, err := s.db.Exec(`UPDATE scan_urls SET ws_status=? WHERE scan_id=? AND url=?`, status, id, rawURL)
	return err
}

// GetURLsBySource returns the stored URL rows recorded under one source label
// (for example "ws-discovery"). The realtime probe pass needs the scan's whole
// stored ws-discovery set: a re-crawl only re-analyses bodies that changed, so
// previously discovered endpoints are not re-emitted into a run's own rows.
//
// The label is a discovery label, so it is matched against discovered_from —
// the column that holds that vocabulary.
func (s *Store) GetURLsBySource(id, source string) ([]URLRow, error) {
	rows, err := s.readDB().Query(`
SELECT host, url, status_code, content_type, title, kind, source, discovered_from, found_in, method, candidate_type, unverified, body_hash, parent_url, ws_status
FROM scan_urls WHERE scan_id=? AND discovered_from=? ORDER BY host, url`, id, source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []URLRow
	for rows.Next() {
		var u URLRow
		if err := rows.Scan(&u.Host, &u.URL, &u.StatusCode, &u.ContentType, &u.Title, &u.Kind, &u.Source, &u.DiscoveredFrom, &u.FoundIn, &u.Method, &u.CandidateType, &u.Unverified, &u.BodyHash, &u.ParentURL, &u.WSStatus); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ClearCrawl removes all crawled URLs, crawl summary, and URI-page exclusions.
func (s *Store) ClearCrawl(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM scan_urls WHERE scan_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM scan_url_exclusions WHERE scan_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM scan_secrets WHERE scan_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE scans SET crawl_json='' WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// GetURLPage returns a bounded URL slice and applies scope/kind filters in SQLite.
func (s *Store) GetURLPage(sc *Scan, offset, limit int, filter, search, sort string) (*URLPage, error) {
	if limit < 1 {
		limit = 100
	}
	if limit > 2000 {
		limit = 2000
	}
	if offset < 0 {
		offset = 0
	}
	where, args := urlPagePredicate(sc, filter, search)
	var total int
	if err := s.readDB().QueryRow(`SELECT COUNT(*) FROM scan_urls u WHERE `+where, args...).Scan(&total); err != nil {
		return nil, err
	}
	rows, err := s.readDB().Query(`SELECT u.host, u.url, u.status_code, u.content_type, u.title, u.kind, u.source, u.discovered_from, u.found_in, u.method, u.candidate_type, u.unverified, u.body_hash, u.parent_url, u.ws_status
FROM scan_urls u WHERE `+where+` ORDER BY u.host ASC, u.url ASC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]URLRow, 0, min(limit, total))
	for rows.Next() {
		var u URLRow
		if err := rows.Scan(&u.Host, &u.URL, &u.StatusCode, &u.ContentType, &u.Title, &u.Kind, &u.Source, &u.DiscoveredFrom, &u.FoundIn, &u.Method, &u.CandidateType, &u.Unverified, &u.BodyHash, &u.ParentURL, &u.WSStatus); err != nil {
			return nil, err
		}
		items = append(items, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	items, _ = ApplyURLExclusions(items, sc.URLExcluded, sc.Excluded)
	items = markUnscannedURLs(items, sc.Hosts)
	return &URLPage{Items: items, Offset: offset, Limit: limit, Total: total, GroupBy: "url"}, nil
}

func (s *Store) GetURLPageByID(id string, offset, limit int, filter, search, sort string) (*URLPage, error) {
	var exists string
	if err := s.readDB().QueryRow(`SELECT id FROM scans WHERE id=?`, id).Scan(&exists); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("scan not found")
		}
		return nil, err
	}
	// The predicate and the exclusion pass need the exclusion lists, not the
	// host rows: urlPagePredicate tests scope with an EXISTS join against
	// scan_hosts/scan_exclusions, so loading and parsing every host (TLS info
	// included) per page was pure waste — it is the biggest row set on a large
	// estate, re-read on every page, filter and search.
	ex, err := s.loadExclusions(context.Background(), id)
	if err != nil {
		return nil, err
	}
	urlEx, err := s.loadURLExclusions(context.Background(), id)
	if err != nil {
		return nil, err
	}
	return s.GetURLPage(&Scan{ID: id, Excluded: ex, URLExcluded: urlEx}, offset, limit, filter, search, sort)
}

// hostPageRowCap bounds how many rows one host page may return, since a page of hosts
// would otherwise pull every URL a busy host ever served.
const hostPageRowCap = 20000

// GetURLPageByHostByID pages the URI listing in host units: offset and limit count
// subdomains, and every URL belonging to the selected hosts comes back with them. This is
// what lets a "50 per page" control mean 50 subdomains rather than 50 URL rows.
// GetURLPageByHostByID pages the URI listing in host units; see getURLPageByHost.
func (s *Store) GetURLPageByHostByID(id string, offset, limit int, filter, search, sort string) (*URLPage, error) {
	return s.getURLPageByHost(context.Background(), id, offset, limit, filter, search, sort)
}

// GetURLPageByHostContext is GetURLPageByHostByID with a context. Cancelling it
// releases the store's single connection, which is what a stop needs when a page
// over a large `scan_urls` table is still running.
func (s *Store) GetURLPageByHostContext(ctx context.Context, id string, offset, limit int, filter, search, sort string) (*URLPage, error) {
	return s.getURLPageByHost(ctx, id, offset, limit, filter, search, sort)
}

func (s *Store) getURLPageByHost(ctx context.Context, id string, offset, limit int, filter, search, sort string) (*URLPage, error) {
	if limit < 1 {
		limit = 100
	}
	if limit > 2000 {
		limit = 2000
	}
	if offset < 0 {
		offset = 0
	}

	var exists string
	if err := s.readDB().QueryRowContext(ctx, `SELECT id FROM scans WHERE id=?`, id).Scan(&exists); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("scan not found")
		}
		return nil, err
	}
	hosts, err := s.loadHostStatuses(ctx, id)
	if err != nil {
		return nil, err
	}
	ex, err := s.loadExclusions(ctx, id)
	if err != nil {
		return nil, err
	}
	urlEx, err := s.loadURLExclusions(ctx, id)
	if err != nil {
		return nil, err
	}
	sc := &Scan{ID: id, Hosts: hosts, Excluded: ex, URLExcluded: urlEx}

	where, args := urlPagePredicate(sc, filter, search)

	var totalHosts, totalURLs int
	if err := s.readDB().QueryRowContext(ctx, `SELECT COUNT(DISTINCT u.host), COUNT(*) FROM scan_urls u WHERE `+where, args...).Scan(&totalHosts, &totalURLs); err != nil {
		return nil, err
	}

	// A count sort ranks subdomains by how many URLs each one has, which needs grouping
	// rather than DISTINCT. Without one the hosts come back in name order.
	var hostRows *sql.Rows
	var hostErr error
	switch sort {
	case "count_desc", "count_asc":
		dir := "DESC"
		if sort == "count_asc" {
			dir = "ASC"
		}
		hostRows, hostErr = s.readDB().QueryContext(ctx, `SELECT u.host FROM scan_urls u WHERE `+where+` GROUP BY u.host ORDER BY COUNT(*) `+dir+`, u.host ASC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	default:
		hostRows, hostErr = s.readDB().QueryContext(ctx, `SELECT DISTINCT u.host FROM scan_urls u WHERE `+where+` ORDER BY u.host ASC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	}
	if hostErr != nil {
		return nil, hostErr
	}
	pageHosts := make([]string, 0, limit)
	for hostRows.Next() {
		var h string
		if err := hostRows.Scan(&h); err != nil {
			hostRows.Close()
			return nil, err
		}
		pageHosts = append(pageHosts, h)
	}
	hostRows.Close()
	if err := hostRows.Err(); err != nil {
		return nil, err
	}

	page := &URLPage{Offset: offset, Limit: limit, Total: totalHosts, TotalURLs: totalURLs, GroupBy: "host"}
	if len(pageHosts) == 0 {
		return page, nil
	}

	hostArgs := make([]any, 0, len(args)+len(pageHosts)+1)
	hostArgs = append(hostArgs, args...)
	for _, h := range pageHosts {
		hostArgs = append(hostArgs, h)
	}
	rows, err := s.readDB().QueryContext(ctx, `SELECT u.host, u.url, u.status_code, u.content_type, u.title, u.kind, u.source, u.discovered_from, u.found_in, u.method, u.candidate_type, u.unverified, u.body_hash, u.parent_url, u.ws_status
FROM scan_urls u WHERE `+where+` AND u.host IN (`+sqlPlaceholders(len(pageHosts))+`) ORDER BY u.host ASC, u.url ASC LIMIT ?`, append(hostArgs, hostPageRowCap)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]URLRow, 0, 64)
	for rows.Next() {
		var u URLRow
		if err := rows.Scan(&u.Host, &u.URL, &u.StatusCode, &u.ContentType, &u.Title, &u.Kind, &u.Source, &u.DiscoveredFrom, &u.FoundIn, &u.Method, &u.CandidateType, &u.Unverified, &u.BodyHash, &u.ParentURL, &u.WSStatus); err != nil {
			return nil, err
		}
		items = append(items, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The client groups rows by first appearance, so return them in host-page order — a
	// count or descending sort does not match alphabetical host order.
	rank := make(map[string]int, len(pageHosts))
	for i, h := range pageHosts {
		rank[h] = i
	}
	slices.SortStableFunc(items, func(a, b URLRow) int { return rank[a.Host] - rank[b.Host] })
	items, _ = ApplyURLExclusions(items, sc.URLExcluded, sc.Excluded)
	items = markUnscannedURLs(items, sc.Hosts)
	page.Items = items
	return page, nil
}

// GetCrawlURLHashes returns the body hash recorded for every already-known URL, keyed by the
// raw stored URL. It is the re-crawl counterpart to GetCrawlSkipURLs: instead of telling the
// crawler what to refuse, it tells it what it has already analysed, and the crawler normalizes
// the keys itself. Rows written before body hashes were kept have an empty hash and are left
// out, so a URL whose only history is hash-less counts as new and is analysed in full.
func (s *Store) GetCrawlURLHashes(id string) (map[string]string, error) {
	rows, err := s.readDB().Query(`SELECT url, body_hash FROM scan_urls WHERE scan_id=? AND kind<>'route' AND body_hash<>''`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hashes := map[string]string{}
	for rows.Next() {
		var u, hash string
		if err := rows.Scan(&u, &hash); err != nil {
			return nil, err
		}
		hashes[u] = hash
	}
	return hashes, rows.Err()
}

// GetCrawlSkipURLs returns only URL keys needed to resume a crawl; it avoids loading
// titles, response metadata, and other scan data into memory.
func (s *Store) GetCrawlSkipURLs(id string) ([]string, error) {
	rows, err := s.readDB().Query(`SELECT url FROM scan_urls WHERE scan_id=? AND kind<>'route' ORDER BY url`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var urls []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		urls = append(urls, u)
	}
	return urls, rows.Err()
}

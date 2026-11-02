package platform

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

func (s *Store) InsertParams(id string, params []ParamRow) error {
	if len(params) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`INSERT INTO scan_params
  (scan_id, host, param_name, source_url, param_type, http_method, endpoint, body_shape, content_type, bound, value_kind, occurrences)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id, host, param_name, source_url, endpoint) DO UPDATE SET
    occurrences = CASE WHEN excluded.occurrences > occurrences THEN excluded.occurrences ELSE occurrences END,
    bound = excluded.bound,
    value_kind = excluded.value_kind`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, p := range params {
		if _, err := stmt.Exec(id, p.Host, p.ParamName, p.SourceURL, p.ParamType, p.HTTPMethod, p.Endpoint, p.BodyShape, p.ContentType, boolInt(p.Bound), p.ValueKind, occurrenceCount(p.Occurrences)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) loadParams(ctx context.Context, id string) ([]ParamRow, error) {
	rows, err := s.readDB().QueryContext(ctx, `
SELECT host, param_name, source_url, param_type, http_method, endpoint, body_shape, content_type, bound, value_kind, occurrences
FROM scan_params WHERE scan_id=? ORDER BY host, param_name, endpoint`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ParamRow
	for rows.Next() {
		var p ParamRow
		p.ScanID = id
		if err := rows.Scan(&p.Host, &p.ParamName, &p.SourceURL, &p.ParamType, &p.HTTPMethod, &p.Endpoint, &p.BodyShape, &p.ContentType, &p.Bound, &p.ValueKind, &p.Occurrences); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	s.backfillPathMethods(id, out)
	for i := range out {
		out[i].Skeleton = SkeletonFor(out[i])
	}
	return out, rows.Err()
}

// backfillPathMethods completes context-less path-param rows from what route
// verification recorded: a verified route row whose URL structurally matches a
// path template owns the pair's verb. Extraction cannot know the verb (JS only
// names `/users/:id`), and the verifier only learns it by asking the server —
// so the join between the two is the read, not the write.
func (s *Store) backfillPathMethods(id string, rows []ParamRow) {
	dirty := false
	for _, p := range rows {
		if p.ParamType == "path" && strings.TrimSpace(p.HTTPMethod) == "" {
			dirty = true
			break
		}
	}
	if !dirty {
		return
	}
	type verifiedRoute struct {
		url    string
		method string
	}
	byHost := make(map[string][]verifiedRoute)
	hosts := make(map[string]bool)
	for _, p := range rows {
		if p.ParamType == "path" && strings.TrimSpace(p.HTTPMethod) == "" {
			hosts[p.Host] = true
		}
	}
	for host := range hosts {
		routes, err := s.readDB().Query(`
SELECT url, method FROM scan_urls
WHERE scan_id=? AND host=? AND kind='route' AND unverified=0 AND method<>''`, id, host)
		if err != nil {
			continue
		}
		for routes.Next() {
			var u, m string
			if err := routes.Scan(&u, &m); err == nil {
				byHost[host] = append(byHost[host], verifiedRoute{url: u, method: strings.ToUpper(m)})
			}
		}
		routes.Close()
	}
	if len(byHost) == 0 {
		return
	}
	for i := range rows {
		p := &rows[i]
		if p.ParamType != "path" || strings.TrimSpace(p.HTTPMethod) != "" {
			continue
		}
		for _, vr := range byHost[p.Host] {
			if templateMatchesVerifiedRoute(p.Endpoint, vr.url) {
				p.HTTPMethod = vr.method
				break
			}
		}
	}
}

// templateMatchesVerifiedRoute checks a path template against a verified route
// URL position-by-position. Literal segments must agree case-insensitively; a
// template placeholder accepts any hydrated value (an all-digit id, a UUID, or
// a short word), which is exactly what the verifier inserts during probing.
func templateMatchesVerifiedRoute(template, route string) bool {
	template = strings.TrimSpace(template)
	route = strings.TrimSpace(route)
	if template == "" || route == "" {
		return false
	}
	ts := strings.Split(strings.Trim(template, "/"), "/")
	rs := strings.Split(strings.Trim(route, "/"), "/")
	if len(ts) == 0 || len(ts) != len(rs) {
		return false
	}
	for i := range ts {
		if strings.EqualFold(ts[i], rs[i]) {
			continue
		}
		if isPathPlaceholder(ts[i]) && looksHydratedValue(rs[i]) {
			continue
		}
		return false
	}
	return true
}

func isPathPlaceholder(seg string) bool {
	if seg == "" {
		return false
	}
	if strings.HasPrefix(seg, ":") {
		return true
	}
	return (strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")) || seg == "EXPR"
}

func looksHydratedValue(seg string) bool {
	// A hydrated placeholder reads as a small number, a UUID, or a short plain
	// token. Longer (64+) segments are file paths or prose, not stand-in values.
	if seg == "" || len(seg) > 64 {
		return false
	}
	if observedIntPattern.MatchString(seg) || observedUUIDPattern.MatchString(seg) {
		return true
	}
	for _, r := range seg {
		if !(r == '-' || r == '_' || r == '.' || r == '@' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

var (
	observedIntPattern  = regexp.MustCompile(`^\d{1,10}$`)
	observedUUIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

func (s *Store) GetParamsPage(id string, offset, limit int) ([]ParamRow, int, error) {
	if limit < 1 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}

	var total int
	if err := s.readDB().QueryRow(`SELECT COUNT(*) FROM scan_params WHERE scan_id=?`, id).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := s.readDB().Query(`
SELECT host, param_name, source_url, param_type, http_method, endpoint, body_shape, content_type, bound, value_kind, occurrences
FROM scan_params WHERE scan_id=? ORDER BY host, param_name, endpoint LIMIT ? OFFSET ?`, id, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []ParamRow
	for rows.Next() {
		var p ParamRow
		p.ScanID = id
		if err := rows.Scan(&p.Host, &p.ParamName, &p.SourceURL, &p.ParamType, &p.HTTPMethod, &p.Endpoint, &p.BodyShape, &p.ContentType, &p.Bound, &p.ValueKind, &p.Occurrences); err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	s.backfillPathMethods(id, out)
	for i := range out {
		out[i].Skeleton = SkeletonFor(out[i])
	}
	return out, total, rows.Err()
}

func (s *Store) MergeParams(id string, params []ParamRow) error {
	if len(params) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`INSERT INTO scan_params
  (scan_id, host, param_name, source_url, param_type, http_method, endpoint, body_shape, content_type, bound, value_kind, occurrences)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id, host, param_name, source_url, endpoint) DO UPDATE SET
    occurrences = CASE WHEN excluded.occurrences > occurrences THEN excluded.occurrences ELSE occurrences END,
    bound = excluded.bound,
    value_kind = excluded.value_kind`)
	if err != nil {
		return fmt.Errorf("prepare merge params: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, p := range params {
		if _, err := stmt.Exec(id, p.Host, p.ParamName, p.SourceURL, p.ParamType, p.HTTPMethod, p.Endpoint, p.BodyShape, p.ContentType, boolInt(p.Bound), p.ValueKind, occurrenceCount(p.Occurrences)); err != nil {
			return fmt.Errorf("exec merge params: %w", err)
		}
	}
	return tx.Commit()
}

// GetAllParams is the Parameters tab's read: every param row for a scan, with
// the same backfill and skeleton treatment the payload used to carry. The
// paged endpoint keeps its 500-row cap for API callers; the tab wants the
// whole set once, on open, for its client-side type filters and host grouping.
func (s *Store) GetAllParams(id string) ([]ParamRow, error) {
	return s.loadParams(context.Background(), id)
}

// GetParamsPageFiltered returns a paginated list of params with optional host and type filters.
func (s *Store) GetParamsPageFiltered(id string, offset, limit int, hostFilter, typeFilter string) ([]ParamRow, int, error) {
	if limit < 1 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}

	var whereClause strings.Builder
	args := []any{id}
	whereClause.WriteString("scan_id = ?")
	if hostFilter != "" {
		whereClause.WriteString(" AND host = ?")
		args = append(args, hostFilter)
	}
	if typeFilter != "" {
		whereClause.WriteString(" AND param_type = ?")
		args = append(args, typeFilter)
	}

	var total int
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM scan_params WHERE %s", whereClause.String())
	if err := s.readDB().QueryRow(countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	query := fmt.Sprintf(`SELECT host, param_name, source_url, param_type, http_method, endpoint, body_shape, content_type, bound, value_kind, occurrences
		FROM scan_params WHERE %s ORDER BY host, param_name, endpoint LIMIT ? OFFSET ?`, whereClause.String())
	args = append(args, limit, offset)

	rows, err := s.readDB().Query(query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []ParamRow
	for rows.Next() {
		var p ParamRow
		p.ScanID = id
		if err := rows.Scan(&p.Host, &p.ParamName, &p.SourceURL, &p.ParamType, &p.HTTPMethod, &p.Endpoint, &p.BodyShape, &p.ContentType, &p.Bound, &p.ValueKind, &p.Occurrences); err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	s.backfillPathMethods(id, out)
	for i := range out {
		out[i].Skeleton = SkeletonFor(out[i])
	}
	return out, total, rows.Err()
}

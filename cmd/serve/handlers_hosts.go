package main

import (
	"net/http"
	"strconv"
	"strings"

	"jsscan/internal/platform"
)

// handleScanHosts serves the Hosts tab's rows (§3.106): the full host records
// with the scan's exclusions applied, exactly as the shell used to carry them.
// The shell carries only the count summary now, so this is the one read that
// pays the TLS-parse cost — once per scan visit, on the WAL reader pool, never
// on the SSE refresh path.
func (s *server) handleScanHosts(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	rows, err := s.store.ScanHosts(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	total := len(rows)
	if rows == nil {
		rows = []platform.HostRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hosts": rows,
		"total": total,
	})
}

// handleScanNames serves the enumerated names the shell no longer carries
// (§3.106). Names are short strings and the whole set is what the page total
// must describe, so the endpoint filters and pages in memory: `q` narrows to
// substrings, `offset`/`limit` page (default 1000, max 5000).
func (s *server) handleScanNames(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	limit := 1000
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 5000 {
		limit = 5000
	}
	offset := 0
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			offset = n
		}
	}
	rows, err := s.store.ScanNames(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	total := len(rows)
	if q != "" {
		filtered := make([]platform.NameRow, 0, len(rows))
		for _, n := range rows {
			if strings.Contains(strings.ToLower(n.Name), q) {
				filtered = append(filtered, n)
			}
		}
		rows = filtered
	}
	if offset > len(rows) {
		offset = len(rows)
	}
	rows = rows[offset:]
	if len(rows) > limit {
		rows = rows[:limit]
	}
	if rows == nil {
		rows = []platform.NameRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"names":  rows,
		"total":  total,
		"matched": len(rows),
	})
}

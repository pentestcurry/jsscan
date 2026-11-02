package main

import (
	"net/http"
	"strconv"

	"jsscan/internal/platform"
)

// handleSourceNames serves a scan's source-map identifiers (§3.78), grouped by
// the map they came from. The rows are identifiers the pre-bundled code used —
// nothing here is a credential, and the names travel verbatim. This is the read
// side README_UI §9 asked for: the data was persisted with no endpoint or view.
func (s *server) handleSourceNames(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	rows, err := s.store.SourceNamesAll(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	type nameGroup struct {
		Host      string   `json:"host"`
		SourceURL string   `json:"source_url"`
		Count     int      `json:"count"`
		Names     []string `json:"names"`
	}
	maps := []nameGroup{}
	byURL := map[string]*nameGroup{}
	for _, r := range rows {
		g, ok := byURL[r.SourceURL]
		if !ok {
			maps = append(maps, nameGroup{Host: r.Host, SourceURL: r.SourceURL, Names: []string{}})
			g = &maps[len(maps)-1]
			byURL[r.SourceURL] = g
		}
		g.Names = append(g.Names, r.Name)
		g.Count++
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"maps":  maps,
		"total": len(rows),
	})
}

// handleModuleExports serves a scan's one-hop export→import bindings (§3.79):
// the module that defines a symbol and the module that imports it. The rows are
// structure facts, not credentials. Limit defaults to 1000 and caps at 5000 —
// the table has no insert-time cap, so the read is bounded instead.
func (s *server) handleModuleExports(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	limit := 1000
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 5000 {
		limit = 5000
	}
	rows, err := s.store.ModuleExports(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	total := len(rows)
	if rows == nil {
		rows = []platform.ModuleExportRow{}
	}
	if len(rows) > limit {
		rows = rows[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rows":  rows,
		"total": total,
	})
}

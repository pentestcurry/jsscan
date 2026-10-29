package main

import (
	"bytes"
	"io/fs"
	"log"
	"net/http"

	"jsscan/internal/enum"
	"jsscan/internal/nuclei"
	"jsscan/internal/platform"
)

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	b, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "ui missing", http.StatusInternalServerError)
		return
	}
	// Stamp the shell with the build it was served from, so the page can tell
	// whether the dashboard was rebuilt underneath it.
	b = bytes.ReplaceAll(b, []byte("{{BUILD}}"), []byte(buildStamp()))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The shell is embedded at build time just like /assets/: a browser that
	// reuses a cached index.html keeps the old header (no Agent nav/pill) even
	// though app.js is no-store. Serve the shell no-store as well.
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

// handleBuild reports the build stamp the running server serves. A page that was
// loaded from an older build compares it with the stamp in its own <meta> tag
// and warns that the dashboard moved underneath it.
func (s *server) handleBuild(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"build": buildStamp(),
	})
}

func (s *server) handleTools(w http.ResponseWriter, r *http.Request) {
	// Reliability comes from what the scans already recorded: a source that
	// failed every recent run is marked so, and the dashboard does not
	// pre-check it.
	reliability, err := s.store.SourceReliability(20)
	if err != nil {
		log.Printf("source reliability: %v", err)
		reliability = map[string]platform.SourceReliabilityEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"registry": enum.ReportToolStatus(nil),
		"kali":     enum.ReportKaliToolStatus(nil),
		"nuclei":   nuclei.ReportNucleiStatus(),
		"passive":  enum.PassiveSources,
		"recommended": map[string][]string{
			"passive": enum.RecommendedPassiveSources,
			"tools":   enum.RecommendedTools,
		},
		"reliability": reliability,
	})
}

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// noStore stops the browser reusing a cached asset after a rebuild. The UI is embedded in
// the binary, so a stale app.js would pair new markup with old logic and make controls look
// like they do nothing.
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// setupUI mounts the embedded UI files.
func (s *server) setupUI(mux *http.ServeMux) {
	uiContent, err := fs.Sub(uiFS, "ui")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", noStore(http.FileServer(http.FS(uiContent)))))
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /scan/{id}", s.handleIndex)
	mux.HandleFunc("GET /history", s.handleIndex)
}

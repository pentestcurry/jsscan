package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"jsscan/internal/platform"
)

func (s *server) handleListScans(w http.ResponseWriter, r *http.Request) {
	// ?domain= narrows the list to one target's runs. The scan page's compare
	// picker needs exactly that, and pulling the whole estate to filter it in
	// the browser made every scan open pay for the history list.
	var (
		list []platform.ScanListItem
		err  error
	)
	if domain := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("domain"))); domain != "" {
		list, err = s.store.ListScansByDomain(domain)
	} else {
		list, err = s.store.ListScans()
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if list == nil {
		list = []platform.ScanListItem{}
	}
	writeJSON(w, http.StatusOK, list)
}

// handleScanFingerprint serves the row counts of a scan's data tables.
//
// A reader that caches a payload needs a cheap way to tell that the payload
// went stale: a crawl or a verify-secrets pass added to a *finished* scan
// leaves the scan's status alone, so the status cannot see it. The counts
// change when the data changes.
func (s *server) handleScanFingerprint(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	fp, err := s.store.ScanFingerprint(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, fp)
}

// scanExists answers 404 when the store does not know the id, and reports
// whether the caller may continue.
//
// Every id-scoped endpoint answers the same way: a scan that does not exist
// is a 404, whether the caller asked for its URLs, its parameters, its
// event stream or tried to stop it. A stop for an unknown id is a 404, not a
// conflict — there is no run to stop.
func (s *server) scanExists(w http.ResponseWriter, id string) bool {
	ok, err := s.store.ScanExists(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return false
	}
	if !ok {
		writeErr(w, http.StatusNotFound, fmt.Errorf("scan not found"))
		return false
	}
	return true
}

func (s *server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	var opts platform.Options
	if err := json.Unmarshal(body, &opts); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	opts = applyScanDefaults(opts, raw)
	opts.Domain = strings.TrimSpace(strings.ToLower(opts.Domain))
	if opts.Domain == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("domain is required"))
		return
	}
	opts.PolicyURL = strings.TrimSpace(opts.PolicyURL)
	// Only the dashboard's start form sends this header. The Pi scan-start
	// tool does not, so an agent-initiated scan can never cause the harness
	// policy file to be rewritten; the body field is ignored.
	opts.AutoPolicy = r.Header.Get("X-JSSCAN-Auto-Policy") == "1"
	id := newID()
	sc, err := s.store.CreateScan(id, opts)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	s.runner.Start(context.Background(), id, opts)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": sc.ID, "status": sc.Status})
}

// applyScanDefaults fills the one field whose absence used to mean "enumerate
// only". The dashboard's live checkbox is checked by default; before this, a
// body that simply omitted the key stored live:false and the scan finished
// "done" with 0 hosts. An explicit "live": false is still an intentional
// enum-only run.
func applyScanDefaults(opts platform.Options, raw map[string]json.RawMessage) platform.Options {
	if _, present := raw["live"]; !present {
		opts.Live = true
	}
	return opts
}

func (s *server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// The request context, so a browser that navigates away releases the store's
	// single connection instead of holding it to the end of the read. The shell
	// keeps the payload free of the big row tables: /secrets and /params carry
	// the rows when a tab opens (changelog §3.66).
	sc, err := s.store.GetScanShellContext(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, redactScan(sc))
}

// handlePatchSchedule edits an existing scan's monitoring settings in place — interval,
// paused flag and webhook URL. Findings and history are untouched, so a finished scan can
// be turned into a monitor (or paused) without deleting and re-running it.
func (s *server) handlePatchSchedule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		ScheduleIntervalMin *int    `json:"schedule_interval_min"`
		SchedulePaused      *bool   `json:"schedule_paused"`
		WebhookURL          *string `json:"webhook_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	sc, err := s.store.GetScanShell(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	interval := sc.Options.ScheduleIntervalMin
	paused := sc.Options.SchedulePaused
	webhook := sc.Options.WebhookURL
	if body.ScheduleIntervalMin != nil {
		if *body.ScheduleIntervalMin < 0 {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("schedule_interval_min cannot be negative"))
			return
		}
		interval = *body.ScheduleIntervalMin
	}
	if body.SchedulePaused != nil {
		paused = *body.SchedulePaused
	}
	if body.WebhookURL != nil {
		webhook = *body.WebhookURL
	}
	// Clearing the interval clears the monitor outright; a paused flag on a scan that no
	// longer recurs would only confuse the history badge.
	if interval <= 0 {
		paused = false
	}
	if err := s.store.SetScanSchedule(id, interval, paused, webhook); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	next, err := s.store.GetScanShell(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, redactScan(next))
}

// handleVerifySecrets runs the opt-in active verification pass against a scan's stored
// secrets on demand, instead of only at the end of a crawl that had verify_secrets set.
// It is the same bounded, read-only probe set the runner uses; the store records the
// verdicts and promotes confirmed-live values.
func (s *server) handleVerifySecrets(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	if err := s.store.VerifySecrets(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	// The verdict counts come from one GROUP BY now, not from loading every
	// secret row (§3.66): the response carries the shell, and the Secrets tab
	// refetches its rows through /secrets.
	checked, verified, notConfirmed, err := s.store.SecretVerdictCounts(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	sc, err := s.store.GetScanShellContext(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scan":          redactScan(sc),
		"checked":       checked,
		"verified":      verified,
		"not_confirmed": notConfirmed,
		// Kept for older clients; the number means the same thing.
		"rejected": notConfirmed,
	})
}

func (s *server) handleCancel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	if err := s.runner.Cancel(id); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopping"})
}

func (s *server) handleResume(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	if err := s.runner.Resume(context.Background(), id); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "resuming"})
}

func (s *server) handleRescan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	if err := s.runner.Rescan(context.Background(), id); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "rescanning"})
}

func (s *server) handleDeleteScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	if err := s.runner.Delete(id); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "status": "deleted"})
}

// handleBulkDeleteScans deletes several scans in one request and reports a per-id
// outcome, so one still-running scan cannot fail the whole batch.
func (s *server) handleBulkDeleteScans(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	if len(body.IDs) == 0 {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("ids is required"))
		return
	}
	deleted := make([]string, 0, len(body.IDs))
	skipped := map[string]string{}
	for _, id := range body.IDs {
		if err := s.runner.Delete(id); err != nil {
			skipped[id] = err.Error()
			continue
		}
		deleted = append(deleted, id)
	}
	resp := map[string]any{"deleted": deleted}
	if len(skipped) > 0 {
		resp["skipped"] = skipped
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleExclude(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Text  string   `json:"text"`
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	hosts := body.Hosts
	if body.Text != "" {
		hosts = append(hosts, platform.ParseExcludeText(body.Text)...)
	}
	// de-dupe
	hosts = platform.ParseExcludeText(strings.Join(hosts, "\n"))
	if !s.scanExists(w, id) {
		return
	}
	if err := s.store.SetExclusions(id, hosts); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	sc, err := s.store.GetScanShellContext(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, redactScan(sc))
}

func (s *server) handleClearExclude(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.SetExclusions(id, nil); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	sc, err := s.store.GetScanShellContext(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, redactScan(sc))
}

func (s *server) handleExcludeURLs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Text     string   `json:"text"`
		Patterns []string `json:"patterns"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	patterns := append([]string{}, body.Patterns...)
	if body.Text != "" {
		patterns = append(patterns, platform.ParseURLExcludeText(body.Text)...)
	}
	patterns = platform.ParseURLExcludeText(strings.Join(patterns, "\n"))
	if !s.scanExists(w, id) {
		return
	}
	if err := s.store.SetURLExclusions(id, patterns); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	sc, err := s.store.GetScanShellContext(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, redactScan(sc))
}

func (s *server) handleClearExcludeURLs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.SetURLExclusions(id, nil); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	sc, err := s.store.GetScanShellContext(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, redactScan(sc))
}

func (s *server) handleClearCrawl(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.runner.IsRunning(id) {
		writeErr(w, http.StatusConflict, fmt.Errorf("stop the crawl before clearing"))
		return
	}
	if !s.scanExists(w, id) {
		return
	}
	if err := s.store.ClearCrawl(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	// If stopped mid-crawl, return to done so a fresh crawl can start cleanly.
	sc, err := s.store.GetScanShellContext(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if sc.Status == platform.StatusStopped || sc.Status == platform.StatusCancelled {
		_ = s.store.ClearStoppedStage(id)
		_ = s.store.SetStatus(id, platform.StatusDone, "")
		sc, err = s.store.GetScanShellContext(r.Context(), id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, redactScan(sc))
}

func (s *server) handleCrawl(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		// Mode is accepted for compatibility with older clients and ignored:
		// the crawl has one mode now — unlimited, with every feature gate
		// open. The Mild / Intermediate / Max buttons chose budgets, and the
		// strongest of them still stopped the crawl long before it had seen
		// the site.
		Mode string `json:"mode"`
		// All flags are optional: when absent the scan's stored value is left alone, so a
		// plain {mode} request cannot silently clear any of them.
		Unlimited            *bool `json:"unlimited"`
		IgnoreRobots         *bool `json:"ignore_robots"`
		FetchExternalScripts *bool `json:"fetch_external_scripts"`
		AuthDiff             *bool `json:"auth_diff"`
		ProbeWebsockets      *bool `json:"probe_websockets"`
		ConfirmSignals       *bool `json:"confirm_signals"`
		VerifySecrets        *bool `json:"verify_secrets"`
		ArchivedBundles      *bool `json:"archived_bundles"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	if !s.scanExists(w, id) {
		return
	}
	if body.Unlimited != nil {
		if err := s.store.SetUnlimited(id, *body.Unlimited); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	if body.IgnoreRobots != nil {
		if err := s.store.SetIgnoreRobots(id, *body.IgnoreRobots); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	if body.FetchExternalScripts != nil {
		if err := s.store.SetFetchExternalScripts(id, *body.FetchExternalScripts); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	if body.AuthDiff != nil {
		if err := s.store.SetAuthDiff(id, *body.AuthDiff); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	if body.ProbeWebsockets != nil {
		if err := s.store.SetProbeWebsockets(id, *body.ProbeWebsockets); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	if body.ConfirmSignals != nil {
		if err := s.store.SetConfirmSignals(id, *body.ConfirmSignals); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	if body.VerifySecrets != nil {
		if err := s.store.SetVerifySecrets(id, *body.VerifySecrets); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	if body.ArchivedBundles != nil {
		if err := s.store.SetArchivedBundles(id, *body.ArchivedBundles); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	if err := s.runner.StartCrawl(context.Background(), id); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "crawling", "mode": "unlimited"})
}

func (s *server) handleAuthDiff(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	rows, err := s.store.GetAuthDiff(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *server) handleParams(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	parseInt := func(key string, fallback int) int {
		value, err := strconv.Atoi(r.URL.Query().Get(key))
		if err != nil {
			return fallback
		}
		return value
	}
	offset := parseInt("offset", 0)
	limit := parseInt("limit", 100)
	if limit < 1 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	// all=1 is the Parameters tab's read: the whole row set, once, on tab open —
	// the same rows (and the same backfill/skeleton treatment) the scan payload
	// used to carry before it became a shell (§3.66). The 500-row page cap only
	// limits the paged branch.
	if r.URL.Query().Get("all") == "1" {
		all, err := s.store.GetAllParams(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		total := len(all)
		writeJSON(w, http.StatusOK, map[string]any{
			"params": all,
			"total":  total,
			"offset": 0,
			"limit":  total,
		})
		return
	}
	hostFilter := r.URL.Query().Get("host")
	typeFilter := r.URL.Query().Get("type")

	params, total, err := s.store.GetParamsPageFiltered(id, offset, limit, hostFilter, typeFilter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}

	// Skeleton is rendered at the store read; assemble a lean row for the wire.
	rows := make([]map[string]any, 0, len(params))
	for _, p := range params {
		rows = append(rows, map[string]any{
			"scan_id":     p.ScanID,
			"host":        p.Host,
			"param_name":  p.ParamName,
			"source_url":  p.SourceURL,
			"param_type":  p.ParamType,
			"http_method": p.HTTPMethod,
			"endpoint":    p.Endpoint,
			"body_shape":  p.BodyShape,
			"skeleton":    p.Skeleton,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"params": rows,
		"total":  total,
		"offset": offset,
		"limit":  limit,
	})
}

// handleScanSecrets serves a scan's secret rows to the Secrets tab. The scan
// payload is a shell now (§3.66) — the tab fetches the rows here when it opens.
// Values are verbatim per the never-mask rule; verified verdicts and
// verify_detail ride the row exactly as stored, and total is the honest row
// count so the badge stays a whole-data number. The UI still groups and
// filters locally, as it always has.
func (s *server) handleScanSecrets(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.scanExists(w, id) {
		return
	}
	rows, err := s.store.GetScanSecrets(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	total := len(rows)
	if rows == nil {
		rows = []platform.SecretRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secrets": rows,
		"total":   total,
	})
}

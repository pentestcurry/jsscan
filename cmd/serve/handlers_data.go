package main

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"jsscan/internal/platform"
	"jsscan/internal/tls"
)

// writeURLErr maps "scan not found" to 404 and anything else to 500.
func writeURLErr(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	if strings.Contains(err.Error(), "scan not found") {
		code = http.StatusNotFound
	}
	writeErr(w, code, err)
}

func (s *server) handleListURLs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	parseInt := func(key string, fallback int) int {
		value, err := strconv.Atoi(r.URL.Query().Get(key))
		if err != nil {
			return fallback
		}
		return value
	}
	filter := r.URL.Query().Get("filter")
	switch filter {
	// Every filter the URL predicate understands, so the dashboard's chips are all
	// answerable server-side: kind filters (page/js/other/route), route-verification
	// state (verified/unverified) and crawl-generated sources (config-probe/ws-discovery).
	case "", "all", "in_scope", "out_of_scope", "page", "js", "other", "route",
		"verified", "unverified", "config-probe", "ws-discovery":
	default:
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid URI filter"))
		return
	}
	if filter == "" {
		filter = "in_scope"
	}
	offset, limit := parseInt("offset", 0), parseInt("limit", 100)
	q := r.URL.Query().Get("q")
	sort := r.URL.Query().Get("sort")
	switch sort {
	case "", "count_asc", "count_desc":
	default:
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid URI sort"))
		return
	}

	// The UI groups the listing by subdomain, so it pages in host units by default:
	// offset and limit count hosts and every URL of those hosts comes back. group=url
	// restores row-based paging for API clients that want it.
	if r.URL.Query().Get("group") == "url" {
		page, err := s.store.GetURLPageByID(id, offset, limit, filter, q, sort)
		if err != nil {
			writeURLErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, page)
		return
	}
	page, err := s.store.GetURLPageByHostContext(r.Context(), id, offset, limit, filter, q, sort)
	if err != nil {
		writeURLErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *server) handleExport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	sc, err := s.store.GetScanSummary(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	// The summary view does not load the URL table (that is the full-scan view's
	// job), so every export that iterates sc.URLs re-fetches the full scan;
	// openapi and postman already do the same inside their own cases.
	switch format {
	case "json", "urls", "urls-all", "js", "routes", "routes-verified":
		if sc, err = s.store.GetScan(id); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	switch format {
	case "json":
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.json"`, sc.Domain))
		writeJSON(w, http.StatusOK, redactScan(sc))
	case "names":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-names.txt"`, sc.Domain))
		for _, n := range sc.Names {
			fmt.Fprintln(w, n.Name)
		}
	case "alive":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-alive-inscope.txt"`, sc.Domain))
		for _, h := range sc.Hosts {
			if h.Status == "alive" && !h.OutOfScope {
				fmt.Fprintln(w, h.Host)
			}
		}
	case "alive-all":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-alive-all.txt"`, sc.Domain))
		for _, h := range sc.Hosts {
			if h.Status == "alive" {
				fmt.Fprintln(w, h.Host)
			}
		}
	case "excluded":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-excluded.txt"`, sc.Domain))
		for _, h := range sc.Excluded {
			fmt.Fprintln(w, h)
		}
	case "urls":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-urls-inscope.txt"`, sc.Domain))
		for _, u := range sc.URLs {
			if !u.OutOfScope && u.Kind != "route" {
				fmt.Fprintln(w, u.URL)
			}
		}
	case "urls-all":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-urls-all.txt"`, sc.Domain))
		for _, u := range sc.URLs {
			if u.Kind != "route" {
				fmt.Fprintln(w, u.URL)
			}
		}
	case "js":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-js-inscope.txt"`, sc.Domain))
		for _, u := range sc.URLs {
			if u.Kind == "js" && !u.OutOfScope {
				fmt.Fprintln(w, u.URL)
			}
		}
	case "routes":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-js-route-candidates.txt"`, sc.Domain))
		for _, u := range sc.URLs {
			if u.Kind == "route" && !u.OutOfScope {
				fmt.Fprintln(w, u.URL)
			}
		}
	case "takeovers":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-takeovers.txt"`, sc.Domain))
		for _, h := range sc.Hosts {
			if h.TakeoverVulnerable && h.TakeoverProvider != "" {
				fmt.Fprintf(w, "%s\t%s\t%s\n", h.Host, h.CNAME, h.TakeoverProvider)
			}
		}
	case "cnames":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-cnames.txt"`, sc.Domain))
		for _, h := range sc.Hosts {
			if h.CNAME != "" {
				fmt.Fprintf(w, "%s\t%s\n", h.Host, h.CNAME)
			}
		}
	case "params":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-params.txt"`, sc.Domain))
		for _, p := range sc.Params {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Host, p.ParamName, p.ParamType, p.HTTPMethod, p.Endpoint, p.BodyShape, p.SourceURL)
		}
	case "skeletons":
		// Ready-to-send request templates rendered from the stored extraction
		// context. One row per parameter; method "?" means extraction could not
		// know the verb. Nothing here is ever sent by the tool.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-skeletons.txt"`, sc.Domain))
		for _, p := range sc.Params {
			if sk := platform.SkeletonFor(p); sk != "" {
				fmt.Fprintf(w, "%s\t%s\n", p.Host, sk)
			}
		}
	case "params-wordlist":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-params-wordlist.txt"`, sc.Domain))
		seen := make(map[string]bool)
		for _, p := range sc.Params {
			if !seen[p.ParamName] {
				fmt.Fprintln(w, p.ParamName)
				seen[p.ParamName] = true
			}
		}
	case "routes-verified":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-routes-verified.txt"`, sc.Domain))
		for _, u := range sc.URLs {
			if u.Kind == "route" && !u.OutOfScope && !u.Unverified {
				fmt.Fprintf(w, "%s\t%s\t%s\n", u.URL, u.Method, u.Source)
			}
		}
	case "openapi":
		// Verified routes live in the URL table; the summary view does not load it.
		full, err := s.store.GetScan(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-openapi.json"`, sc.Domain))
		writeJSON(w, http.StatusOK, buildOpenAPI(full))
	case "postman":
		full, err := s.store.GetScan(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-postman.json"`, sc.Domain))
		writeJSON(w, http.StatusOK, buildPostman(full))
	case "evidence":
		rows, _, err := s.store.GetEvidence(id, platform.EvidenceFilter{Limit: 1000, IncludeDetail: true})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		summary, err := s.store.GetEvidenceSummary(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-evidence.json"`, sc.Domain))
		writeJSON(w, http.StatusOK, map[string]any{
			"scan_id": id,
			"domain":  sc.Domain,
			"summary": summary,
			"rows":    rows,
		})
	case "secrets":
		// Every severity, values verbatim: this is the plain-text form meant to be
		// pasted straight into a provider's key-checker.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-secrets.txt"`, sc.Domain))
		for _, sec := range sc.Secrets {
			fmt.Fprintf(w, "%s\t%s\t%s\t%.2f\t%s\t%s\t%d\n", sec.Type, sec.Severity, sec.Value, sec.Entropy, sec.Confidence, sec.SourceURL, sec.LineNumber)
		}
	case "secrets-high":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-secrets-high.txt"`, sc.Domain))
		for _, sec := range sc.Secrets {
			if (sec.Severity == "high" || sec.Severity == "critical") &&
				sec.Policy != "DEMOTED_PUBLIC" && sec.Policy != "INVALID_CHECKSUM" {
				fmt.Fprintf(w, "%s\t%s\t%.2f\t%s\n", sec.Type, sec.Value, sec.Entropy, sec.SourceURL)
			}
		}
	case "secrets-signal":
		// The rollup's "worth a look" set, verbatim: typed findings only —
		// no unnamed entropy, no loose context guesses, nothing demoted to
		// info or a public/invalid policy verdict. This is the export that
		// matches what the dashboard's signal count claims.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-secrets-signal.tsv"`, sc.Domain))
		fmt.Fprintln(w, "type\tvalue\tseverity\tverified\tsource_url")
		for _, sec := range sc.Secrets {
			if sec.Type == "high_entropy_string" || sec.Type == "credential_context_string" ||
				sec.Severity == "info" ||
				sec.Policy == "DEMOTED_PUBLIC" || sec.Policy == "INVALID_CHECKSUM" {
				continue
			}
			verified := ""
			if sec.Verified != nil {
				verified = strconv.FormatBool(*sec.Verified)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", sec.Type, sec.Value, sec.Severity, verified, sec.SourceURL)
		}
	case "secrets-values":
		// One row per distinct value: a credential found in six bundles is one
		// finding with six locations, not six findings. The value is verbatim.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-secrets-values.tsv"`, sc.Domain))
		type valueRow struct {
			sec       platform.SecretRow
			locations int
		}
		first := map[string]*valueRow{}
		order := []string{}
		for _, sec := range sc.Secrets {
			key := sec.Type + "\x00" + sec.Value
			row, ok := first[key]
			if !ok {
				first[key] = &valueRow{sec: sec}
				order = append(order, key)
				continue
			}
			row.locations++
		}
		fmt.Fprintln(w, "type\tvalue\tseverity\tverified\tlocations\tfirst_source")
		for _, key := range order {
			row := first[key]
			verified := ""
			if row.sec.Verified != nil {
				verified = strconv.FormatBool(*row.sec.Verified)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n", row.sec.Type, row.sec.Value, row.sec.Severity, verified, row.locations+1, row.sec.SourceURL)
		}
	default:
		writeErr(w, http.StatusBadRequest, fmt.Errorf("format must be json, names, alive, alive-all, excluded, urls, urls-all, js, routes, takeovers, cnames, params, params-wordlist, skeletons, routes-verified, openapi, postman, evidence, secrets, secrets-high, secrets-signal or secrets-values"))
	}
}

func (s *server) handleTLS(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.store.GetScanSummary(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}

	type TLSHost struct {
		Host    string       `json:"host"`
		TLSInfo *tls.TLSInfo `json:"tls_info"`
	}

	var tlsHosts []TLSHost
	for _, h := range sc.Hosts {
		if h.TLSInfo != nil {
			tlsHosts = append(tlsHosts, TLSHost{Host: h.Host, TLSInfo: h.TLSInfo})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"scan_id":   id,
		"domain":    sc.Domain,
		"tls_hosts": tlsHosts,
		"count":     len(tlsHosts),
	})
}

// handleFindings serves the scan's signals findings, strongest first.
func (s *server) handleFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.store.GetScanSummary(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	findings, rollup, err := s.store.GetFindingsWithRollup(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scan_id":  id,
		"domain":   sc.Domain,
		"findings": findings,
		"rollup":   rollup,
		"count":    len(findings),
	})
}

// handleReport renders the scan's findings as markdown: an estate-wide overview of the
// patterns shared by >= 3 hosts, one section per finding with its kind, score, URL,
// verbatim evidence and the exact GET that was sent, and the delta rows condensed into
// a closing "Changes since the previous scan" list.
func (s *server) handleReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.store.GetScanSummary(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	findings, rollup, err := s.store.GetFindingsWithRollup(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, renderSignalsReport(sc.Domain, id, findings, rollup))
}

// renderSignalsReport writes the markdown the report endpoint returns. Every section is
// reproducible by hand: the evidence is verbatim and the proof-of-concept line is the
// request that produced it. Delta rows are condensed into their own closing section —
// they are bookkeeping ("what changed"), not findings, and each carries the severity of
// the thing it reports.
func renderSignalsReport(domain, id string, findings []platform.FindingRow, rollup []platform.FindingRollup) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Signals report — %s\n\n", domain)

	// Delta rows are split out everywhere: the estate rollup must not fold them in,
	// and the numbered sections below describe findings only.
	var changes, listed []platform.FindingRow
	for _, f := range findings {
		if f.Kind == "delta" {
			changes = append(changes, f)
		} else {
			listed = append(listed, f)
		}
	}

	fmt.Fprintf(&b, "Scan `%s` · %d finding(s)", id, len(listed))
	if len(changes) > 0 {
		fmt.Fprintf(&b, " · %d change(s) since the previous scan", len(changes))
	}
	b.WriteString("\n\n")
	if len(findings) == 0 {
		b.WriteString("No findings were recorded for this scan.\n")
		return b.String()
	}

	// Estate-wide patterns first: one line per (kind, evidence) seen on three or more
	// hosts, with the blast radius, so the systemic issues are readable before the
	// per-host detail. The per-host rows stay in the numbered sections below.
	if len(rollup) > 0 {
		b.WriteString("## Estate-wide patterns (≥3 hosts)\n\n")
		for _, e := range rollup {
			// Host-level facts like the edge WAF carry no URL; print the count only
			// when there is one.
			urls := ""
			if e.URLs > 0 {
				urls = fmt.Sprintf(", %d URL(s)", e.URLs)
			}
			fmt.Fprintf(&b, "- **%s** — %s/score %d · %d host(s)%s · evidence: `%s`\n",
				e.Kind, e.Severity, e.Score, len(e.Hosts), urls, strings.ReplaceAll(e.Evidence, "`", "'"))
		}
		b.WriteString("\n")
	}

	for i, f := range listed {
		fmt.Fprintf(&b, "## %d. %s — score %d (%s)\n\n", i+1, f.Kind, f.Score, f.Severity)
		if f.Host != "" {
			fmt.Fprintf(&b, "- Host: `%s`\n", f.Host)
		}
		if f.URL != "" {
			fmt.Fprintf(&b, "- URL: `%s`\n", f.URL)
		}
		if f.Param != "" {
			fmt.Fprintf(&b, "- Parameter: `%s`\n", f.Param)
		}
		fmt.Fprintf(&b, "- Detail: %s\n", f.Detail)
		// Backticks in the evidence would break the fence it sits in.
		fmt.Fprintf(&b, "- Evidence: `%s`\n", strings.ReplaceAll(f.Evidence, "`", "'"))
		if f.URL != "" {
			fmt.Fprintf(&b, "\nPoC:\n\n```http\nGET %s\n```\n\n", f.URL)
		}
	}

	if len(changes) > 0 {
		fmt.Fprintf(&b, "## Changes since the previous scan (%d)\n\n", len(changes))
		for _, f := range changes {
			loc := ""
			if f.Host != "" {
				loc = "`" + f.Host + "`"
			}
			if f.URL != "" {
				if loc != "" {
					loc += " · "
				}
				loc += "`" + strings.ReplaceAll(f.URL, "`", "'") + "`"
			}
			line := "- " + f.Detail
			if loc != "" {
				line += " — " + loc
			}
			if f.Evidence != "" && f.Evidence != f.URL {
				line += " — evidence: `" + strings.ReplaceAll(f.Evidence, "`", "'") + "`"
			}
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// handleScopeImport accepts a scope file — the shape a bug-bounty programme publishes —
// and folds it onto the scan's existing exclusions, so out-of-scope hosts are skipped
// from here on. It reuses the exclusion setters rather than introducing a scope engine,
// and silently ignores lines it cannot parse. The setters replace, so the import
// merges what the scan already keeps before calling them: exclusions an operator added
// by hand are user data, and a one-line import must not be able to erase them.
func (s *server) handleScopeImport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.store.GetScanSummary(id); err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	inScope, excluded := parseScopeText(string(body))

	var hostExcl, urlExcl []string
	for _, line := range excluded {
		if strings.ContainsAny(line, "/*") {
			urlExcl = append(urlExcl, line)
		} else {
			hostExcl = append(hostExcl, line)
		}
	}
	if len(hostExcl) > 0 {
		existing, gerr := s.store.GetExclusions(id)
		if gerr != nil {
			writeErr(w, http.StatusInternalServerError, gerr)
			return
		}
		if err := s.store.SetExclusions(id, mergeUnique(existing, hostExcl)); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	if len(urlExcl) > 0 {
		existing, gerr := s.store.GetURLExclusions(id)
		if gerr != nil {
			writeErr(w, http.StatusInternalServerError, gerr)
			return
		}
		if err := s.store.SetURLExclusions(id, mergeUnique(existing, urlExcl)); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scan_id":        id,
		"in_scope_lines": len(inScope),
		"excluded_lines": len(excluded),
		"excluded_hosts": len(hostExcl),
		"excluded_urls":  len(urlExcl),
	})
}

// mergeUnique lowercases de-duplicates two exclusion lists so an imported scope file
// adds to what the scan keeps rather than replacing it. Case folding matches the
// exclusion setters, which store lowercased lines; an imported duplicate of a kept
// host therefore cannot exist twice after the merge.
func mergeUnique(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	add := func(s string) {
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, s := range a {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			add(s)
		}
	}
	for _, s := range b {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			add(s)
		}
	}
	return out
}

// parseScopeText splits a scope document into in-scope entries and exclusions. A line
// starting with "!" or prefixed "out of scope:" is an exclusion; blank lines and
// comments are dropped.
func parseScopeText(text string) (inScope, excluded []string) {
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "!") {
			if v := strings.TrimSpace(strings.TrimPrefix(line, "!")); v != "" {
				excluded = append(excluded, v)
			}
			continue
		}
		if len(line) >= len("out of scope:") && strings.EqualFold(line[:len("out of scope:")], "out of scope:") {
			if v := strings.TrimSpace(line[len("out of scope:"):]); v != "" {
				excluded = append(excluded, v)
			}
			continue
		}
		inScope = append(inScope, line)
	}
	return inScope, excluded
}

func (s *server) handleNuclei(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.store.GetScanSummary(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"scan_id":        id,
		"domain":         sc.Domain,
		"nuclei":         sc.Nuclei,
		"nuclei_results": sc.NucleiResults,
		"count":          len(sc.NucleiResults),
	})
}

func (s *server) handleEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// An unknown id must not open a stream that never sends anything: the
	// caller would wait for events that can never arrive.
	if !s.scanExists(w, id) {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := s.hub.Subscribe(id)
	defer unsub()
	// Subscribe before reading the persisted snapshot so progress cannot be lost
	// between the snapshot and live stream registration. The snapshot is the
	// two-field read: GetScanSummary loads the whole params/secrets rows into
	// memory on every connect (§3.66), and the shell still loads names, hosts,
	// the rollup and the URL aggregates — all far too heavy for a progress frame
	// and a status, which is the whole of what a stream connect needs.
	if progress, status, errMsg, err := s.store.ScanProgress(id); err == nil {
		if progress != nil {
			writeSSE(w, flusher, *progress)
			if progress.Done {
				return
			}
		}
		switch status {
		case platform.StatusDone, platform.StatusError, platform.StatusStopped, platform.StatusCancelled:
			ev := platform.Event{Stage: "done", Pct: 100, Message: "finished", Done: true}
			if status == platform.StatusError {
				ev = platform.Event{Stage: "error", Pct: 100, Message: errMsg, Error: errMsg, Done: true}
			} else if status == platform.StatusStopped || status == platform.StatusCancelled {
				ev = platform.Event{Stage: "stopped", Pct: 100, Message: "stopped — data kept", Done: true}
			}
			writeSSE(w, flusher, ev)
			return
		}
	}

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Verify scan still exists — the cheap check, not the summary read.
			if ok, err := s.store.ScanExists(id); err != nil || !ok {
				return
			}
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case ev, ok := <-ch:
			if !ok {
				return
			}
			writeSSE(w, flusher, ev)
			if ev.Done {
				return
			}
		}
	}
}

func (s *server) handleStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// An unknown id must not open a stream that never sends anything: the
	// caller would wait for events that can never arrive.
	if !s.scanExists(w, id) {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/jsonl; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	// Replay historical events from store
	s.replayStreamEvents(w, flusher, id)

	ch, unsub := s.hub.SubscribeJSONL(id)
	defer unsub()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Verify scan still exists — the cheap check, not the summary read.
			if ok, err := s.store.ScanExists(id); err != nil || !ok {
				return
			}
			// Send keepalive as empty line
			fmt.Fprintf(w, "\n")
			flusher.Flush()
		case ev, ok := <-ch:
			if !ok {
				return
			}
			writeJSONL(w, flusher, ev)
			if ev.Type == "scan_complete" || ev.Type == "scan_error" {
				return
			}
		}
	}
}

func (s *server) replayStreamEvents(w http.ResponseWriter, flusher http.Flusher, id string) {
	// Shell read: the replay only re-publishes the name/host rows and the
	// start frame, never the secrets/params tables.
	sc, err := s.store.GetScanShell(id)
	if err != nil {
		return
	}

	// Send scan_start
	scanStart := platform.StreamEvent{
		Type:      "scan_start",
		Timestamp: sc.CreatedAt,
		ScanID:    id,
		Domain:    sc.Domain,
		Data:      platform.StreamScanStartData{Options: sc.Options},
	}
	writeJSONL(w, flusher, scanStart)

	// Replay enum names
	if sc.Names != nil {
		for _, n := range sc.Names {
			writeJSONL(w, flusher, platform.StreamEvent{
				Type:      "enum_name",
				Timestamp: sc.CreatedAt,
				ScanID:    id,
				Domain:    sc.Domain,
				Data:      platform.StreamEnumNameData{Name: n.Name, Sources: n.Sources},
			})
		}
	}

	// Replay live hosts
	if sc.Hosts != nil {
		for _, h := range sc.Hosts {
			if h.Status == "alive" {
				writeJSONL(w, flusher, platform.StreamEvent{
					Type:      "host_live",
					Timestamp: sc.CreatedAt,
					ScanID:    id,
					Domain:    sc.Domain,
					Data:      platform.StreamHostLiveData{HostRow: h},
				})
			}
		}
	}

	// Replay URLs
	if sc.URLs != nil {
		for _, u := range sc.URLs {
			writeJSONL(w, flusher, platform.StreamEvent{
				Type:      "url_found",
				Timestamp: sc.CreatedAt,
				ScanID:    id,
				Data:      platform.StreamURLFoundData{URLRow: u},
			})
		}
	}

	// Replay secrets
	if sc.Secrets != nil {
		for _, sec := range sc.Secrets {
			writeJSONL(w, flusher, platform.StreamEvent{
				Type:      "secret_found",
				Timestamp: sc.CreatedAt,
				ScanID:    id,
				Data:      platform.StreamSecretFoundData{SecretRow: sec},
			})
		}
	}

	// If scan is done/error, send final event
	if sc.Status == platform.StatusDone || sc.Status == platform.StatusError || sc.Status == platform.StatusStopped || sc.Status == platform.StatusCancelled {
		eventType := "scan_complete"
		if sc.Status == platform.StatusError {
			eventType = "scan_error"
		}
		writeJSONL(w, flusher, platform.StreamEvent{
			Type:      eventType,
			Timestamp: time.Now(),
			ScanID:    id,
			Data: platform.StreamCompleteData{
				DurationMS: time.Since(sc.CreatedAt).Milliseconds(),
				Stats: struct {
					Names   int `json:"names"`
					Alive   int `json:"alive"`
					URLs    int `json:"urls"`
					Secrets int `json:"secrets"`
				}{
					Names:   len(sc.Names),
					Alive:   countAlive(sc.Hosts),
					URLs:    len(sc.URLs),
					Secrets: len(sc.Secrets),
				},
			},
		})
	}
}

func countAlive(hosts []platform.HostRow) int {
	count := 0
	for _, h := range hosts {
		if h.Status == "alive" {
			count++
		}
	}
	return count
}

func (s *server) handleDiff(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	other := r.URL.Query().Get("other")
	if other == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("other scan ID required"))
		return
	}
	oldScan, err := s.store.GetScanSummary(other)
	if err != nil {
		writeErr(w, http.StatusNotFound, fmt.Errorf("other scan not found: %v", err))
		return
	}
	newScan, err := s.store.GetScanSummary(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, fmt.Errorf("scan not found: %v", err))
		return
	}

	diff := platform.ComputeDiff(oldScan, newScan)
	writeJSON(w, http.StatusOK, diff)
}

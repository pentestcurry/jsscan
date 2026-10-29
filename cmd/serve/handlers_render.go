package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"jsscan/internal/crawl"
	"jsscan/internal/netguard"
	"jsscan/internal/platform"
	"jsscan/internal/render"
)

// maxRenderHosts bounds one render action. The browser fetches the target's own
// subresources — images, fonts, third-party scripts — at a rate the crawl's limiter
// never sees, so this stays an operator action over a handful of hosts and never part
// of a scan.
const maxRenderHosts = 10

// renderTargets picks what to render: only hosts the scan holds and holds in scope,
// in the order asked for, capped. A host the caller names that the scan does not have
// in scope is refused rather than fetched — the scope rules are not the caller's to
// override.
func renderTargets(sc *platform.Scan, wanted []string, limit int) []string {
	inScope := make(map[string]bool, len(sc.Hosts))
	for _, h := range sc.Hosts {
		if h.Status != "alive" || h.OutOfScope {
			continue
		}
		inScope[strings.ToLower(h.Host)] = true
	}
	var out []string
	seen := make(map[string]bool, len(wanted))
	add := func(host string) {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || seen[host] || !inScope[host] || len(out) >= limit {
			return
		}
		seen[host] = true
		out = append(out, host)
	}
	if len(wanted) > 0 {
		for _, h := range wanted {
			add(h)
		}
		return out
	}
	// Default: the hosts with the most URLs, so a bounded pass looks where the app is.
	sort.SliceStable(sc.Hosts, func(i, j int) bool { return sc.Hosts[i].Host < sc.Hosts[j].Host })
	for _, h := range sc.Hosts {
		add(h.Host)
	}
	return out
}

// renderOutcome is one host's render result.
type renderOutcome struct {
	Host  string `json:"host"`
	Links int    `json:"links"`
	Error string `json:"error,omitempty"`
}

// renderSummary says what a render pass did. A host that timed out or failed is named
// in a warning: a page that produced no links because it never loaded is not a page
// that had nothing in it, and the two must not read the same.
func renderSummary(outs []renderOutcome) (stored int, warnings []string) {
	var failed []string
	for _, o := range outs {
		stored += o.Links
		if o.Error != "" {
			failed = append(failed, fmt.Sprintf("%s (%s)", o.Host, o.Error))
		}
	}
	if len(failed) > 0 {
		warnings = append(warnings, fmt.Sprintf("render: %d of %d host(s) produced no DOM: %s",
			len(failed), len(outs), strings.Join(failed, ", ")))
	}
	return stored, warnings
}

// handleRender builds the DOM a browser would build for a bounded set of in-scope
// hosts and stores the URLs that DOM names.
//
// Out of process by design: a headless browser runs the target's own code, fetches the
// subresources that code asks for, and cannot be given the crawl's netguard dialer. It
// is handed a pinned address instead (netguard.Resolve + --host-resolver-rules), and it
// runs only when an operator asks — never as part of a scan.
func (s *server) handleRender(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.store.GetScanSummaryContext(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}

	var body struct {
		Hosts []string `json:"hosts"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	browser, err := render.Find()
	if err != nil {
		sc.Warnings = append(sc.Warnings, "render: "+err.Error())
		_ = s.store.SetWarnings(id, sc.Warnings)
		writeJSON(w, http.StatusOK, map[string]any{
			"browser": "missing",
			"error":   err.Error(),
		})
		return
	}

	hosts := renderTargets(sc, body.Hosts, maxRenderHosts)
	outs := make([]renderOutcome, 0, len(hosts))
	for _, host := range hosts {
		if r.Context().Err() != nil {
			break
		}
		url := "https://" + host + "/"
		ips, rerr := netguard.Resolve(r.Context(), host)
		if rerr != nil {
			outs = append(outs, renderOutcome{Host: host, Error: rerr.Error()})
			continue
		}
		dom, rerr := render.Render(r.Context(), browser, url, ips[0].String(), render.DefaultTimeout)
		if rerr != nil {
			outs = append(outs, renderOutcome{Host: host, Error: rerr.Error()})
			continue
		}
		rows := make([]platform.URLRow, 0, 64)
		for _, rec := range crawl.LinksFromHTML(dom, url) {
			rows = append(rows, platform.URLRow{
				Host:   rec.Host,
				URL:    rec.URL,
				Kind:   rec.Kind,
				Source: rec.Source,
			})
		}
		if len(rows) > 0 {
			if werr := s.store.InsertCrawlURLs(id, rows); werr != nil {
				outs = append(outs, renderOutcome{Host: host, Error: werr.Error()})
				continue
			}
		}
		outs = append(outs, renderOutcome{Host: host, Links: len(rows)})
	}

	stored, warnings := renderSummary(outs)
	if len(warnings) > 0 {
		sc.Warnings = append(sc.Warnings, warnings...)
		_ = s.store.SetWarnings(id, sc.Warnings)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"browser":  browser,
		"hosts":    len(hosts),
		"stored":   stored,
		"outcomes": outs,
		"warnings": warnings,
	})
}

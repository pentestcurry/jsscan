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

// maxCanaryHosts bounds the fragment-canary feed, which costs two extra browser
// renders per host. The baseline render is reused; nothing here runs in a scan.
const maxCanaryHosts = 5

// canaryFlow turns one host's three renders into at most one row per structural
// context. A row requires: the baseline does not already contain a token, the
// canary appears under feed A, and the same context appears under a second,
// distinct token. A single-render hit is a warning, never a row — a churning
// page must not manufacture a flow.
func canaryFlow(host, pageURL, canaryA, canaryB, baseline, domA, domB string) ([]platform.FindingRow, []string) {
	if strings.Contains(baseline, canaryA) || strings.Contains(baseline, canaryB) {
		return nil, []string{fmt.Sprintf("%s: the canary already occurs in the baseline DOM; fragment feed skipped", host)}
	}
	hitsA := render.FindCanary(domA, canaryA)
	if len(hitsA) == 0 {
		return nil, nil
	}
	hitsB := render.FindCanary(domB, canaryB)
	if len(hitsB) == 0 {
		return nil, []string{fmt.Sprintf("%s: a fragment canary reached the DOM once but was not reproduced; not stored", host)}
	}
	contextsB := make(map[string]bool, len(hitsB))
	for _, hit := range hitsB {
		contextsB[hit.Context] = true
	}
	seen := make(map[string]bool, len(hitsA))
	rows := make([]platform.FindingRow, 0, len(hitsA))
	for _, hit := range hitsA {
		if !contextsB[hit.Context] || seen[hit.Context] {
			continue
		}
		seen[hit.Context] = true
		severity, score := "low", 20
		switch hit.Context {
		case "template", "template content", "textarea", "script body", "style body":
			// The canary is present but inert: say so at info, never as markup.
			severity, score = "info", 5
		}
		rows = append(rows, platform.FindingRow{
			Kind: "dom_flow", Severity: severity, Score: score, Host: host, URL: pageURL,
			Evidence: hit.Snippet,
			Detail: "A location.hash fragment canary was reproduced in " + hit.Context +
				" under two distinct tokens. Client-side data reached the DOM; this is not an execution claim.",
		})
	}
	if len(rows) == 0 {
		return nil, []string{fmt.Sprintf("%s: canary occurrences did not reproduce in the same context", host)}
	}
	return rows, nil
}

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
		// Canary opts into the fragment feed (two extra renders per host). It is
		// an API-only operator flag; no scan and no UI default uses it.
		Canary bool `json:"canary"`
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

	// The scan's session cookies ride along so the render sees the authenticated
	// DOM the crawl saw; name=value pairs are the shape Chrome's --cookie takes.
	var authCookies []string
	if sc.Options.AuthConfig != nil {
		for _, c := range sc.Options.AuthConfig.Cookies {
			if c.Name != "" {
				authCookies = append(authCookies, c.Name+"="+c.Value)
			}
		}
	}

	hosts := renderTargets(sc, body.Hosts, maxRenderHosts)
	outs := make([]renderOutcome, 0, len(hosts))
	var canaryRows []platform.FindingRow
	var canaryWarnings []string
	canaryHosts := len(hosts)
	if body.Canary && canaryHosts > maxCanaryHosts {
		canaryHosts = maxCanaryHosts
		canaryWarnings = append(canaryWarnings, fmt.Sprintf("render: canary feed capped at %d of %d host(s)", maxCanaryHosts, len(hosts)))
	}
	for i, host := range hosts {
		if r.Context().Err() != nil {
			break
		}
		url := "https://" + host + "/"
		ips, rerr := netguard.Resolve(r.Context(), host)
		if rerr != nil {
			outs = append(outs, renderOutcome{Host: host, Error: rerr.Error()})
			continue
		}
		dom, rerr := render.Render(r.Context(), browser, url, ips[0].String(), authCookies, render.DefaultTimeout)
		if rerr != nil {
			outs = append(outs, renderOutcome{Host: host, Error: rerr.Error()})
			continue
		}
		// The fragment feed: the fragment is never sent to the server, and the
		// canary is inert. Two distinct tokens must reach the same context.
		if body.Canary && i < canaryHosts {
			canaryA := render.NewCanary()
			if strings.Contains(dom, canaryA) {
				canaryWarnings = append(canaryWarnings, fmt.Sprintf("%s: the generated canary already occurs in the baseline DOM; fragment feed skipped", host))
			} else {
				fedA := url + "#jsscan=" + canaryA
				domA, aerr := render.Render(r.Context(), browser, fedA, ips[0].String(), authCookies, render.DefaultTimeout)
				if aerr != nil {
					canaryWarnings = append(canaryWarnings, fmt.Sprintf("%s: canary feed A failed: %v", host, aerr))
				} else if len(render.FindCanary(domA, canaryA)) > 0 {
					canaryB := render.NewCanary()
					fedB := url + "#jsscan=" + canaryB
					domB, berr := render.Render(r.Context(), browser, fedB, ips[0].String(), authCookies, render.DefaultTimeout)
					if berr != nil {
						canaryWarnings = append(canaryWarnings, fmt.Sprintf("%s: canary feed B failed: %v", host, berr))
					} else {
						rows, ws := canaryFlow(host, url, canaryA, canaryB, dom, domA, domB)
						canaryRows = append(canaryRows, rows...)
						canaryWarnings = append(canaryWarnings, ws...)
					}
				}
			}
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
	if len(canaryRows) > 0 {
		if ferr := s.store.SaveFindings(id, canaryRows); ferr != nil {
			canaryWarnings = append(canaryWarnings, fmt.Sprintf("render: canary flow rows not stored: %v", ferr))
		}
	}
	warnings = append(warnings, canaryWarnings...)
	if len(warnings) > 0 {
		sc.Warnings = append(sc.Warnings, warnings...)
		_ = s.store.SetWarnings(id, sc.Warnings)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"browser":  browser,
		"hosts":    len(hosts),
		"stored":   stored,
		"canary":   body.Canary,
		"flows":    len(canaryRows),
		"outcomes": outs,
		"warnings": warnings,
	})
}

package platform

import (
	"context"
	"fmt"
	"jsscan/internal/enum"
	"jsscan/internal/nuclei"
	"strings"
	"time"
)

// runNucleiPass runs the nuclei stage, or — when the binary is absent — says so. Nuclei
// is the only source of vulnerability findings, so a missing binary otherwise yields a
// scan that completes with zero findings and looks successful. The warning goes out as a
// scan_warning stream event and a progress frame, so the JSONL consumer and the
// dashboard banner both see it.
func (r *Runner) runNucleiPass(ctx context.Context, id string, targets []URLRow) {

	if sc, err := r.Store.GetScanSummary(id); err == nil && sc != nil && sc.Options.SkipNuclei {
		return
	}
	if !nucleiAvailable() {
		r.persistWarnings(id, nucleiMissingMessage)
		r.publishJSONL(id, StreamEvent{
			Type:      "scan_warning",
			Timestamp: time.Now(),
			ScanID:    id,
			Data:      StreamScanWarningData{Message: nucleiMissingMessage, Stage: "nuclei"},
		})
		r.publish(id, Event{Stage: "nuclei", Pct: 100, Message: nucleiMissingMessage})
		return
	}
	if err := r.runNuclei(ctx, id, targets); err != nil {
		r.emit(id, "nuclei", 98, fmt.Sprintf("nuclei scan completed with errors: %v", err))
		return
	}
	r.emit(id, "nuclei", 100, "nuclei vulnerability scan complete")
}

func (r *Runner) runNuclei(ctx context.Context, id string, urls []URLRow) error {

	hosts, err := r.Store.loadHosts(ctx, id)
	if err != nil {
		hosts = []HostRow{}
	}
	hostTechMap := make(map[string][]string)
	aliveRestrictedHosts := make(map[string]bool)
	for _, h := range hosts {
		hostTechMap[h.Host] = h.TechHints
		if h.Status == "alive_restricted" {
			aliveRestrictedHosts[h.Host] = true
		}
	}

	targetSet := make(map[string]bool)
	urlTechMap := make(map[string][]string)

	for _, u := range urls {
		if (u.StatusCode >= 200 && u.StatusCode < 400) ||
			u.StatusCode == 401 || u.StatusCode == 403 || u.StatusCode == 405 || u.StatusCode == 500 {
			targetSet[u.URL] = true
			urlTechMap[u.URL] = hostTechMap[u.Host]
		}
	}

	for _, u := range urls {
		if u.Kind == "route" && u.Unverified && isPlausibleAPIRoute(u.URL) {

			fullURL := u.URL
			if !strings.HasPrefix(fullURL, "http://") && !strings.HasPrefix(fullURL, "https://") {
				scheme := "https"
				if hostTechMap[u.Host] != nil {

					for _, h := range hosts {
						if h.Host == u.Host && h.TLSValid != nil && !*h.TLSValid {
							scheme = "http"
							break
						}
					}
				}
				fullURL = scheme + "://" + u.Host + fullURL
			}
			targetSet[fullURL] = true
			urlTechMap[fullURL] = hostTechMap[u.Host]
		}
	}

	for _, h := range hosts {
		if h.Status == "alive_restricted" {
			scheme := "https"
			if h.TLSValid != nil && !*h.TLSValid {
				scheme = "http"
			}
			rootURL := scheme + "://" + h.Host + "/"
			targetSet[rootURL] = true
			urlTechMap[rootURL] = h.TechHints
		}
	}

	if len(targetSet) == 0 {
		return nil
	}

	// Build smart targets with tech hints
	var smartTargets []nuclei.SmartTarget
	for t := range targetSet {
		techHints := urlTechMap[t]
		smartTargets = append(smartTargets, nuclei.SmartTarget{
			URL:       t,
			Host:      extractHost(t),
			TechHints: techHints,
		})
	}

	// Run nuclei scan with smart targeting.
	//
	// The stage has a fixed budget — 15 minutes — and the request cost of the
	// high-signal template set is 1,366 requests per target (1,376 with a
	// cloudflare group's extra tags; the tech tags are nearly free). Against
	// a local server that is 28 seconds per target at the scan's 50 requests
	// per second; against the real target it measured 64 and then 72 seconds
	// per target — the extra is the response time and the hangs, not the
	// request count.
	//
	// Eight targets fit the stage with room for the per-group process
	// start-ups: twelve finished in 14½ minutes, which is a pass that ends
	// just inside its budget instead of one that ends. The operator can
	// widen it (nuclei.Options.MaxTargets) and `unlimited` lifts the cap and
	// the stage timeout together.
	const nucleiSmartTargetCap = 8
	opts := nuclei.DefaultSmartOptions()
	opts.MaxTargets = nucleiSmartTargetCap

	opts.Tags = nil
	opts.Severities = nil
	opts.Concurrency = 10
	opts.RateLimit = 50

	opts.Timeout = 10
	unlimitedScan := false
	if sc, gerr := r.Store.GetScanSummary(id); gerr == nil {
		unlimitedScan = sc.Options.Unlimited
		if sc.Options.Nuclei != nil {
			applyNucleiOverrides(&opts.Options, sc.Options.Nuclei)
		}

		if sc.Options.AuthConfig != nil {
			opts.Headers = append(opts.Headers, sc.Options.AuthConfig.HeaderPairs()...)
		}
	}
	if unlimitedScan {

		opts.MaxTargets = 0
	}
	opts.Silent = true
	opts.JSONL = true

	nctx := ctx
	if !unlimitedScan {
		var cancel context.CancelFunc
		nctx, cancel = context.WithTimeout(ctx, nucleiStageTimeout)
		defer cancel()
	}

	scanURLs := len(smartTargets)
	scanCap := scanURLs
	if opts.MaxTargets > 0 && scanCap > opts.MaxTargets {
		scanCap = opts.MaxTargets
	}
	if unlimitedScan && opts.MaxTargets <= 0 {
		r.emit(id, "nuclei", 96, fmt.Sprintf("nuclei: scanning %d URL(s) (unlimited — no target cap)", scanURLs))
	} else {
		r.emit(id, "nuclei", 96, fmt.Sprintf("nuclei: scanning up to %d prioritized URL(s) with the high-signal template set (%d candidates, ~15m stage timeout)", scanCap, scanURLs))
	}

	beatDone := make(chan struct{})
	defer close(beatDone)
	go func() {
		t := time.NewTicker(45 * time.Second)
		defer t.Stop()
		start := time.Now()
		for {
			select {
			case <-beatDone:
				return
			case <-nctx.Done():
				return
			case <-t.C:
				elapsed := time.Since(start).Round(time.Second)
				r.emit(id, "nuclei", 97, fmt.Sprintf("nuclei still running (%s elapsed) — findings appear when the pass finishes", elapsed))
			}
		}
	}()

	result, scanErr := nuclei.ScanSmart(nctx, smartTargets, opts)
	if result == nil {
		if scanErr != nil {
			return fmt.Errorf("nuclei scan: %w", scanErr)
		}
		return nil
	}
	if len(result.Errors) > 0 {

		shown := result.Errors
		if len(shown) > 3 {
			shown = shown[:3]
		}
		issuesMsg := fmt.Sprintf("nuclei: %d issue(s): %s", len(result.Errors), strings.Join(shown, " | "))
		r.emit(id, "nuclei", 98, issuesMsg)
		r.persistWarnings(id, issuesMsg)
	}

	nucleiRows := make([]NucleiResultRow, 0, len(result.Results))
	severityCounts := make(map[string]int)
	tagCounts := make(map[string]int)
	seenFinding := map[string]bool{}
	matches := 0
	for _, res := range result.Results {
		matches++
		key := res.TemplateID + "\x00" + res.Host
		if seenFinding[key] {
			continue
		}
		seenFinding[key] = true
		nucleiRows = append(nucleiRows, NucleiResultRow{
			TemplateID:       res.TemplateID,
			Template:         res.Template,
			Type:             res.Type,
			Host:             res.Host,
			MatchedAt:        res.MatchedAt,
			MatcherName:      res.MatcherName,
			ExtractorResults: res.ExtractorResults,
			IP:               res.IP,
			Timestamp:        res.Timestamp,
			CurlCommand:      res.CurlCommand,
			Severity:         res.Severity,
			Tags:             res.Tags,
			Reference:        res.Reference,
			Description:      res.Description,
		})
		if res.Severity != "" {
			severityCounts[res.Severity]++
		}
		for _, tag := range res.Tags {
			tagCounts[tag]++
		}
	}

	if err := r.Store.SaveNuclei(id, NucleiSummary{
		Count:      len(nucleiRows),
		Matches:    matches,
		Severities: severityCounts,
		Tags:       tagCounts,
	}, nucleiRows); err != nil {
		return fmt.Errorf("save nuclei results: %w", err)
	}
	if scanErr != nil {
		r.persistWarnings(id, fmt.Sprintf("nuclei stage cut short (%s) with %d result(s) — %v", nucleiCoverageNote(result), len(nucleiRows), scanErr))
		return fmt.Errorf("nuclei scan (partial results saved): %w", scanErr)
	}

	for _, row := range nucleiRows {
		r.publishJSONL(id, StreamEvent{
			Type:      "nuclei_finding",
			Timestamp: time.Now(),
			ScanID:    id,
			Data:      row,
		})
	}

	return nil
}

func buildSources(opts Options) ([]enum.Source, error) {
	sources := opts.Sources
	tools := opts.Tools
	if len(sources) == 0 && len(tools) == 0 {

		sources = append([]string{}, enum.RecommendedPassiveSources...)
		tools = append([]string{}, enum.RecommendedTools...)
	}

	if opts.Brute {
		sources = append(sources, "_brute:"+opts.Domain)
	}

	var out []enum.Source
	for _, name := range sources {

		if strings.HasPrefix(name, "_brute:") {
			domain := strings.TrimPrefix(name, "_brute:")
			out = append(out, enum.NewBruteSourceForDomain(domain))
			continue
		}

		src, err := enum.NewPassiveSource(name)
		if err == nil {
			out = append(out, src)
			continue
		}
		if ksrc, kerr := enum.NewKaliSource(name); kerr == nil {
			out = append(out, ksrc)
			continue
		}
		tsrc, terr := enum.NewToolSource(name, nil)
		if terr != nil {
			return nil, fmt.Errorf("unknown source %q (try passive: %v, tools: %v, kali: %v)", name, enum.PassiveSources, enum.AllCompareTools, enum.KaliSources)
		}
		out = append(out, tsrc)
	}
	for _, name := range tools {
		if src, err := enum.NewKaliSource(name); err == nil {
			out = append(out, src)
			continue
		}
		src, err := enum.NewToolSource(name, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no sources or tools selected")
	}
	return out, nil
}

func isPlausibleAPIRoute(urlStr string) bool {
	lower := strings.ToLower(urlStr)
	for _, pattern := range apiPathPatterns {
		if strings.Contains(lower, pattern) {
			return true
		}
	}
	return false
}

// nucleiCoverageNote says how much of a cut-short nuclei pass actually ran.
//
// A pass that only reports "no results" is indistinguishable from one that
// finished and found nothing — and the two mean very different things. The
// honest unit here is the template group: nuclei is driven one group at a
// time, and a group is only finished or not.
func nucleiCoverageNote(result *nuclei.ScanResult) string {
	if result == nil || result.GroupsTotal == 0 {
		return "no coverage recorded"
	}
	note := fmt.Sprintf("%d of %d template group(s) completed", result.GroupsDone, result.GroupsTotal)
	switch {
	case result.TargetsDone > 0:
		note += fmt.Sprintf(", %d of %d URL(s) reached", result.TargetsDone, result.TargetsTotal)
	case result.GroupsStarted > result.GroupsDone:
		note += fmt.Sprintf(", no URL finished — the pass was still inside the group holding %d of the %d URL(s) when it was cut",
			result.TargetsStarted, result.TargetsTotal)
	}
	return note
}

// applyNucleiOverrides layers user-chosen nuclei settings over the
// defaults, replacing only the fields the user actually set.
func applyNucleiOverrides(base *nuclei.Options, user *nuclei.Options) {
	if user.TemplatesDir != "" {
		base.TemplatesDir = user.TemplatesDir
	}
	if len(user.Severities) > 0 {
		base.Severities = user.Severities
	}
	if len(user.Tags) > 0 {
		base.Tags = user.Tags
	}
	if len(user.ExcludeTags) > 0 {
		base.ExcludeTags = user.ExcludeTags
	}
	if user.Concurrency > 0 {
		base.Concurrency = user.Concurrency
	}
	if user.RateLimit > 0 {
		base.RateLimit = user.RateLimit
	}
	if user.Timeout > 0 {
		base.Timeout = user.Timeout
	}
	if user.Retries > 0 {
		base.Retries = user.Retries
	}
	if user.ProxyURL != "" {
		base.ProxyURL = user.ProxyURL
	}
	if user.MaxTargets > 0 {
		base.MaxTargets = user.MaxTargets
	}
	if len(user.Headers) > 0 {
		base.Headers = user.Headers
	}
	if len(user.Variables) > 0 {
		base.Variables = user.Variables
	}
	if user.MaxTargets > 0 {
		base.MaxTargets = user.MaxTargets
	}
}

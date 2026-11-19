package platform

import (
	"context"
	"fmt"
	"jsscan/internal/auth"
	"jsscan/internal/crawl"
	"jsscan/internal/secrets"
	"jsscan/internal/signals"
	"log"
	"net/url"
	"strings"
	"sync"
	"time"
)

// runCrawl returns (stopped, error). On stop it still persists URLs found so far.
func (r *Runner) runCrawl(ctx context.Context, id string, seeds []crawl.SeedHost, hist crawlHistory, merge bool, authCfg, secondaryAuth *auth.AuthConfig) (bool, error) {
	_ = r.Store.SetStatus(id, StatusCrawling, "")
	_ = r.Store.SetStoppedStage(id, StageCrawling)
	r.emit(id, "crawling", 5, fmt.Sprintf("crawling %d in-scope host(s) (unlimited)", len(seeds)))
	if len(hist.frontier) > 0 {
		r.emit(id, "crawling", 5, fmt.Sprintf("resuming — %d pending URL(s) from the stopped run", len(hist.frontier)))
	}

	if len(seeds) == 0 {
		return false, fmt.Errorf("no in-scope alive hosts to crawl")
	}

	crawlUnlimited, crawlIgnoreRobots, crawlExternalScripts, crawlAuthDiff := true, false, false, false
	crawlStallPages := 0
	scanUnlimited := false
	var crawlExternalHosts []string
	var crawlProbeWS, crawlConfirmSignals, crawlArchivedBundles bool
	crawlDomain := ""
	if sc, oerr := r.Store.GetScanSummary(id); oerr == nil && sc != nil {

		crawlIgnoreRobots = sc.Options.IgnoreRobots
		crawlExternalScripts = sc.Options.FetchExternalScripts
		crawlExternalHosts = sc.Options.AllowedExternalHosts
		crawlAuthDiff = sc.Options.AuthDiff
		crawlProbeWS = sc.Options.ProbeWebsockets
		crawlConfirmSignals = sc.Options.ConfirmSignals
		crawlArchivedBundles = sc.Options.ArchivedBundles
		crawlStallPages = sc.Options.StallPages
		scanUnlimited = sc.Options.Unlimited
		crawlDomain = sc.Domain
	}
	crawlStallPages = stallPagesOrDefault(crawlStallPages, scanUnlimited)

	batchWriter := r.Store.NewBatchWriter(id, 500, 500*time.Millisecond)
	defer func() {
		if err := batchWriter.Close(); err != nil {
			log.Printf("scan %s: final batch flush failed: %v", id, err)
		}
	}()

	var progressMu sync.Mutex
	lastProgress := 0
	var routeMu sync.Mutex
	var secretMu sync.Mutex
	var findingMu sync.Mutex
	// headerSeen de-duplicates host-level header findings: a missing CSP is one
	// fact about the host, however many URLs the crawl sees it on.
	var headerMu sync.Mutex
	headerSeen := make(map[string]struct{})
	// Load source-map original identifiers once so EnrichSecretRow
	// can label secrets whose minified variable name carries no signal.
	sourceNamesSet := make(map[string]struct{})
	if nameRows, err := r.Store.SourceNamesAll(id); err == nil {
		for _, nr := range nameRows {
			sourceNamesSet[nr.Name] = struct{}{}
		}
	}
	jsAnalyzed, routeCount := 0, 0
	var allSecrets []secrets.Secret

	secretSeen := make(map[string]struct{})

	suppressedPublic := 0
	findingCount := 0

	handleSecrets := func(sourceURL string, found []secrets.Secret) {
		secretMu.Lock()
		defer secretMu.Unlock()
		for _, secret := range found {

			if _, public := secrets.IsPublicByDesign(secret.Type, secret.Value); public {
				suppressedPublic++
				continue
			}
			if _, ok := secretSeen[secret.Type+"\x00"+secret.Value]; !ok {
				secretSeen[secret.Type+"\x00"+secret.Value] = struct{}{}
				allSecrets = append(allSecrets, secret)
			}
			secretRow := SecretRow{
				Type:        secret.Type,
				Value:       secret.Value,
				Context:     secret.Context,
				SourceURL:   secret.SourceURL,
				LineNumber:  secret.LineNumber,
				Severity:    secret.Severity,
				Description: secret.Description,
				Entropy:     secret.Entropy,
				Confidence:  secret.Confidence,

				Note: secrets.NoteFor(secret.Type, secret.Value),
			}

			EnrichSecretRowWithNames(&secretRow, sourceNamesSet)
			r.publishJSONL(id, StreamEvent{
				Type:      "secret_found",
				Timestamp: time.Now(),
				ScanID:    id,
				Data:      StreamSecretFoundData{SecretRow: secretRow},
			})
			if err := batchWriter.AddSecret(secretRow); err != nil {
				return
			}
		}
		r.emit(id, "crawling", 5, fmt.Sprintf("secrets: %d new from %s (total: %d)", len(found), sourceURL, len(allSecrets)))
	}

	handleParams := func(sourceURL string, params []crawl.ParamRecord) {
		paramRows := make([]ParamRow, 0, len(params))
		for _, p := range params {
			host := p.SourceURL
			if u, err := url.Parse(p.SourceURL); err == nil {
				host = u.Hostname()
			}
			valueKind := p.ValueKind
			if valueKind == "" {
				valueKind = crawl.KindFromPlaceholderName(p.Name)
			}
			paramRows = append(paramRows, ParamRow{
				ScanID:      id,
				Host:        host,
				ParamName:   p.Name,
				SourceURL:   p.SourceURL,
				ParamType:   p.Type,
				HTTPMethod:  p.Method,
				Endpoint:    p.Endpoint,
				BodyShape:   p.BodyShape,
				ContentType: p.ContentType,
				Bound:       p.Bound || strings.TrimSpace(p.Endpoint) != "",
				ValueKind:   valueKind,
				Occurrences: occurrenceCount(p.Occurrences),
			})
		}
		for _, row := range paramRows {
			if err := batchWriter.AddParam(row); err != nil {
				return
			}
		}
	}
	handleFindings := func(sourceURL string, found []signals.Finding) {

		headerMu.Lock()
		found = signals.DedupeHostFindings(found, headerSeen)
		headerMu.Unlock()
		rows := r.emitFindings(id, batchWriter, found)
		if len(rows) == 0 {
			return
		}
		findingMu.Lock()
		findingCount += len(rows)
		findingMu.Unlock()
	}

	res, err := crawlRun(ctx, seeds, crawl.Options{
		Mode:                 crawl.ModeMax,
		Unlimited:            crawlUnlimited,
		IgnoreRobots:         crawlIgnoreRobots,
		FetchExternalScripts: crawlExternalScripts,
		AllowedExternalHosts: crawlExternalHosts,
		AuthDiff:             crawlAuthDiff,
		StallPages:           crawlStallPages,
		SkipURLs:             hist.skipURLs,
		Frontier:             hist.frontier,
		SeenHashes:           hist.hashes,
		AuthConfig:           authCfg,
		SecondaryAuth:        secondaryAuth,
		Progress: func(completed int) {
			progressMu.Lock()
			defer progressMu.Unlock()
			if completed <= lastProgress {
				return
			}
			lastProgress = completed
			if completed == 1 || completed%5 == 0 {
				r.emit(id, "crawling", 5, fmt.Sprintf("checked %d URLs", completed))
			}
		},
		OnRoutes: func(sourceURL string, routes []crawl.URLRecord) {
			rows := make([]URLRow, 0, len(routes))
			for _, route := range routes {
				urlRow := URLRow{
					Host: route.Host, URL: route.URL, Kind: "route", Source: sourceURL,

					DiscoveredFrom: "route-candidate",
					FoundIn:        sourceURL,
					Method:         route.Method, CandidateType: route.CandidateType, Unverified: true,
				}
				rows = append(rows, urlRow)
				r.publishJSONL(id, StreamEvent{
					Type:      "crawl_route",
					Timestamp: time.Now(),
					ScanID:    id,
					Data:      StreamCrawlRouteData{URLRow: urlRow},
				})
			}
			routeMu.Lock()
			defer routeMu.Unlock()
			for _, row := range rows {
				if err := batchWriter.AddURL(row); err != nil {
					return
				}
			}
			jsAnalyzed++
			routeCount += len(rows)
			if jsAnalyzed%5 == 0 || routeCount == len(rows) || routeCount%25 < len(rows) {
				r.emit(id, "crawling", 5, fmt.Sprintf("JS route candidates: %d from %d scripts with matches (latest: %s)", routeCount, jsAnalyzed, sourceURL))
			}
		},
		OnSecrets: handleSecrets,
		OnParams:  handleParams,
		OnSourceNames: func(sourceURL string, names []string) {
			host := sourceURL
			if u, err := url.Parse(sourceURL); err == nil {
				host = u.Hostname()
			}
			if err := r.Store.InsertSourceNames(id, host, sourceURL, names); err != nil {
				r.persistWarnings(id, fmt.Sprintf("source-map names for %s not stored: %v", sourceURL, err))
			}
		},
		OnFindings: handleFindings,
	})
	if err != nil {
		_ = batchWriter.Flush()
		return false, fmt.Errorf("crawl: %w", err)
	}

	archivedHosts := make([]string, 0, len(seeds))
	for _, seed := range seeds {
		if seed.Host != "" {
			archivedHosts = append(archivedHosts, seed.Host)
		}
	}
	archivedURLs := r.collectArchivedBundles(ctx, id, crawlDomain, crawlArchivedBundles, archivedSinks{
		hosts:    archivedHosts,
		secrets:  handleSecrets,
		params:   handleParams,
		findings: handleFindings,
	})

	if res != nil && len(res.ModuleBindings) > 0 {
		rows := make([]ModuleExportRow, 0, len(res.ModuleBindings))
		for _, b := range res.ModuleBindings {
			host := b.SourceURL
			if u, err := url.Parse(b.SourceURL); err == nil {
				host = u.Hostname()
			}
			rows = append(rows, ModuleExportRow{
				Host:           host,
				SourceURL:      b.SourceURL,
				ModuleID:       b.ModuleID,
				ExportedSymbol: b.ExportedSymbol,
				RefURL:         b.RefURL,
			})
		}
		if err := r.Store.InsertModuleExports(id, rows); err != nil {
			r.persistWarnings(id, fmt.Sprintf("module bindings not stored: %v", err))
		}
	}

	if res != nil {
		if ctx.Err() != nil {
			if ferr := r.Store.SetCrawlFrontier(id, res.Frontier); ferr != nil {
				log.Printf("scan %s: save crawl frontier: %v", id, ferr)
			} else if len(res.Frontier) > 0 {
				r.emit(id, "crawling", 5, fmt.Sprintf("stopped — %d pending URL(s) saved for resume", len(res.Frontier)))
			}
		} else {
			_ = r.Store.SetCrawlFrontier(id, nil)
		}
	}

	if len(res.URLs) > 0 {
		fetched := make([]string, 0, len(res.URLs))
		for _, u := range res.URLs {
			fetched = append(fetched, u.URL)
		}
		if pruned, perr := r.Store.PruneMaskedSecrets(id, fetched); perr == nil && pruned > 0 {
			r.emit(id, "crawling", 95, fmt.Sprintf("replaced %d masked secret value(s) from an earlier release", pruned))
		}
	}

	urls := make([]URLRow, 0, len(res.URLs))
	for _, u := range res.URLs {
		urlRow := URLRow{
			Host:          u.Host,
			URL:           u.URL,
			StatusCode:    u.StatusCode,
			ContentType:   u.ContentType,
			Title:         u.Title,
			Kind:          u.Kind,
			Source:        u.Source,
			Method:        u.Method,
			CandidateType: u.CandidateType,
			Unverified:    u.Unverified,

			BodyHash: u.BodyHash,
		}
		urls = append(urls, urlRow)
		r.publishJSONL(id, StreamEvent{
			Type:      "url_found",
			Timestamp: time.Now(),
			ScanID:    id,
			Data:      StreamURLFoundData{URLRow: urlRow},
		})
	}

	if len(archivedURLs) > 0 {
		seen := make(map[string]bool, len(urls))
		for _, u := range urls {
			seen[u.URL] = true
		}
		for _, u := range archivedURLs {
			if !seen[u.URL] {
				urls = append(urls, u)
			}
		}
	}

	// Blast-radius notes for the provider credentials this run found, and — when the
	// scan asked for it — the active confirmation pass. The notes are static capability
	// text and contact nobody; the confirmer is the only part of this stage that issues
	// new requests, and it is off unless the scan opted in. Both go through the same
	// scoring and streaming path as the crawl's own findings.
	var extraFindings []signals.Finding
	// Delta findings: what this run added that the previous completed scan of the same
	// domain did not have. Pure bookkeeping — no request is issued to produce them.
	var hostNames []string
	for _, s := range seeds {
		if s.Host != "" {
			hostNames = append(hostNames, s.Host)
		}
	}
	var verifiedRoutes []URLRow
	for _, u := range urls {
		if u.Kind == "route" && !u.Unverified {
			verifiedRoutes = append(verifiedRoutes, u)
		}
	}
	extraFindings = append(extraFindings, r.deltaFindings(id, crawlDomain, hostNames, verifiedRoutes, allSecrets)...)

	for _, s := range dedupeForBlast(allSecrets) {
		if s.Confidence != "high" {
			continue
		}
		extraFindings = append(extraFindings, signals.BlastRadius(s.Type, s.Value, s.SourceURL)...)
	}
	if crawlConfirmSignals {
		extraFindings = append(extraFindings, r.confirmSignals(ctx, id)...)
	}
	if rows := r.emitFindings(id, batchWriter, extraFindings); len(rows) > 0 {
		findingMu.Lock()
		findingCount += len(rows)
		findingMu.Unlock()
	}

	if err := batchWriter.Flush(); err != nil {
		return false, fmt.Errorf("batch flush: %w", err)
	}

	findingMu.Lock()
	totalFindings := findingCount
	findingMu.Unlock()
	if totalFindings > 0 {
		r.emit(id, "crawling", 96, fmt.Sprintf("signals: %d finding(s)", totalFindings))
	}

	if merge || ctx.Err() != nil {
		if err := r.Store.MergeCrawl(id, crawlModeLabel, urls); err != nil {
			return false, err
		}
	} else {
		summary := CrawlSummary{Mode: crawlModeLabel, Counts: res.Counts}
		if err := r.Store.SaveCrawl(id, summary, urls); err != nil {
			return false, err
		}
	}

	// Source-map names[] land in scan_source_names while the crawl runs, after
	// the secrets they could label were already flushed — so the label pass is
	// a post-crawl backfill over the stored rows, not an ingest-time lookup.
	if labelled, lerr := r.Store.EnrichSecretsWithSourceNames(id); lerr != nil {
		r.persistWarnings(id, fmt.Sprintf("source-name secret labelling failed: %v", lerr))
	} else if labelled > 0 {
		r.emit(id, "crawling", 96, fmt.Sprintf("source maps: %d secret(s) labelled with original identifiers", labelled))
	}

	if suppressedPublic > 0 {
		r.persistWarnings(id, fmt.Sprintf(
			"suppressed %d public-by-design value(s) — publishable keys that cannot authenticate, counted rather than stored",
			suppressedPublic))
	}
	if len(res.Warnings) > 0 {
		r.persistWarnings(id, res.Warnings...)
	}

	if len(res.AuthDiff) > 0 {
		rows := make([]AuthDiffRow, 0, len(res.AuthDiff))
		for _, a := range res.AuthDiff {
			row := AuthDiffRow{
				ScanID: id, Host: a.Host, URL: a.URL, Method: a.Method,
				AuthStatus: a.AuthStatus, UnauthStatus: a.UnauthStatus,
				Verdict: a.Verdict, Note: a.Note, SecondID: a.SecondID,
			}
			rows = append(rows, row)
			r.publishJSONL(id, StreamEvent{
				Type:      "authdiff_finding",
				Timestamp: time.Now(),
				ScanID:    id,
				Data:      StreamAuthDiffData{AuthDiffRow: row},
			})
		}
		if err := r.Store.SaveAuthDiff(id, rows); err != nil {
			r.emit(id, "crawling", 96, fmt.Sprintf("auth-differential replay: rows unavailable (%v)", err))
		} else {
			bac, idor := 0, 0
			for _, a := range res.AuthDiff {
				switch a.Verdict {
				case crawl.AuthDiffPotentialBAC:
					bac++
				case crawl.AuthDiffConfirmedIDOR:
					idor++
				}
			}
			r.emit(id, "crawling", 96, fmt.Sprintf("auth-differential replay: %d endpoint(s) replayed, %d flagged, %d confirmed", len(rows), bac, idor))
		}
	} else if note := authDiffCoverageNote(res.AuthDiffCoverage); note != "" {

		r.persistWarnings(id, note)
	}
	r.emit(id, "crawling", 95, fmt.Sprintf("urls=%d js=%d pages=%d secrets=%d",
		res.Counts["urls"], res.Counts["js"], res.Counts["page"], len(allSecrets)))

	if crawlProbeWS {

		storedWS, wsErr := r.Store.GetURLsBySource(id, "ws-discovery")
		if wsErr != nil {
			r.emit(id, "crawling", 96, fmt.Sprintf("realtime probe: stored ws-discovery rows unavailable (%v)", wsErr))
		}
		combined := make([]URLRow, 0, len(urls)+len(storedWS))
		combined = append(combined, urls...)
		combined = append(combined, storedWS...)
		r.probeWebSockets(ctx, id, combined)
	}

	targets := urls
	if page, perr := r.Store.GetURLPageByHostByID(id, 0, 2000, "in_scope", "", ""); perr == nil && len(page.Items) > len(targets) {
		targets = page.Items
	}

	r.runNucleiPass(ctx, id, targets)

	if ctx.Err() != nil {
		_ = r.Store.SetStoppedStage(id, StageCrawling)
		_ = r.Store.SetStatus(id, StatusStopped, "stopped — partial crawl kept")
		return true, nil
	}
	return false, nil
}

// stallPagesOrDefault mirrors the Rust queue's rule (routes_scans.rs): an
// explicit value wins; an unlimited scan keeps 0 so the stall gate stays off;
// everyone else gets the pipeline default so a plain crawl still terminates.
// The stored row keeps the user's 0 — only the crawl call is defaulted.
func stallPagesOrDefault(v int, unlimited bool) int {
	if v != 0 {
		return v
	}
	if unlimited {
		return 0
	}
	return 10
}

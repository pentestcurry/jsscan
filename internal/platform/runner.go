package platform

import (
	"context"
	"crypto/sha256"
	cryptotls "crypto/tls"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"jsscan/internal/auth"
	"jsscan/internal/crawl"
	"jsscan/internal/dns"
	"jsscan/internal/enum"
	"jsscan/internal/evidence"
	"jsscan/internal/live"
	"jsscan/internal/netguard"
	"jsscan/internal/nuclei"
	"jsscan/internal/secrets"
	"jsscan/internal/signals"
)

// Start launches a scan in the background.
func (r *Runner) Start(parent context.Context, id string, opts Options) {
	ctx, cancel := context.WithCancel(parent)
	r.track(id, cancel)

	go func() {
		defer r.untrack(id)
		defer cancel()
		stopped, err := r.run(ctx, id, opts)
		if err != nil {
			if ctx.Err() != nil {
				r.finishStopped(id, StageEnumerating, "stopped — partial data kept")
				return
			}
			_ = r.Store.SetStatus(id, StatusError, err.Error())
			r.emitDone(id, err.Error())
			return
		}
		if stopped || ctx.Err() != nil {
			// Stage already recorded inside run.
			r.emitStopped(id)
			return
		}
		r.verifySecretsIfAsked(id)
		_ = r.Store.ClearStoppedStage(id)
		_ = r.Store.SetStatus(id, StatusDone, "")
		r.emitDone(id, "")
	}()
}

// verifySecretsIfAsked runs the scan's opt-in active secret verification just before the
// terminal status is written, so the dashboard paints the final state in one frame. The
// option is read back from the store instead of captured at launch: the URI page may
// toggle verify_secrets while a stage this goroutine launched is still running, and the
// toggle must win over the launch-time snapshot. Every terminal path that marks a scan
// done after a crawl (Start, StartCrawl, Resume, Rescan) calls this — one function, so
// the contract cannot drift between the four.
func (r *Runner) verifySecretsIfAsked(id string) {
	sc, err := r.Store.GetScanSummary(id)
	if err != nil {
		return
	}
	if !sc.Options.VerifySecrets {
		return
	}
	if perr := r.Store.VerifySecrets(id); perr != nil {
		log.Printf("verify secrets %s: %v", id, perr)
	}
}

// StartCrawl launches Stage-2 crawl on in-scope alive hosts.
//
// The crawl has one mode — unlimited — so there is nothing to choose.
func (r *Runner) StartCrawl(parent context.Context, id string) error {
	if r.IsRunning(id) {
		return fmt.Errorf("scan is already running")
	}
	sc, err := r.Store.GetScanSummary(id)
	if err != nil {
		return err
	}
	switch sc.Status {
	case StatusQueued, StatusEnumerating, StatusProbing, StatusCrawling:
		return fmt.Errorf("stage still running (status=%s)", sc.Status)
	}

	seeds := inScopeAliveSeeds(sc.Hosts)
	if len(seeds) == 0 {
		return fmt.Errorf("no in-scope alive hosts to crawl")
	}

	// A crawl started from the dashboard re-traverses the target: it may have been redeployed
	// since the last run, and the only way to find newly deployed JS is to fetch the entry points
	// again and compare what comes back.
	hist, err := r.reCrawlHistory(id)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(parent)
	r.track(id, cancel)

	go func() {
		defer r.untrack(id)
		defer cancel()
		stopped, err := r.runCrawl(ctx, id, seeds, hist, hist.prior > 0, sc.Options.AuthConfig, sc.Options.SecondaryAuth)
		if err != nil {
			if ctx.Err() != nil {
				r.finishStopped(id, StageCrawling, "stopped — partial crawl kept")
				return
			}
			_ = r.Store.SetStatus(id, StatusError, err.Error())
			r.emitDone(id, err.Error())
			return
		}
		if stopped || ctx.Err() != nil {
			r.emitStopped(id)
			return
		}
		r.verifySecretsIfAsked(id)
		_ = r.Store.ClearStoppedStage(id)
		_ = r.Store.SetStatus(id, StatusDone, "")
		r.emitDone(id, "")
	}()
	return nil
}

// Resume continues a stopped/cancelled scan from the interrupted stage.
func (r *Runner) Resume(parent context.Context, id string) error {
	if r.IsRunning(id) {
		return fmt.Errorf("scan is already running")
	}
	sc, err := r.Store.GetScanSummary(id)
	if err != nil {
		return err
	}
	switch sc.Status {
	case StatusStopped, StatusCancelled:
		// ok
	default:
		return fmt.Errorf("nothing to resume (status=%s)", sc.Status)
	}

	stage := sc.StoppedStage
	if stage == "" {
		stage = inferResumeStage(sc)
	}

	ctx, cancel := context.WithCancel(parent)
	r.track(id, cancel)

	go func() {
		defer r.untrack(id)
		defer cancel()
		_ = r.Store.ClearStoppedStage(id)

		var stopped bool
		var runErr error
		switch stage {
		case StageEnumerating:
			stopped, runErr = r.run(ctx, id, sc.Options)
		case StageProbing:
			stopped, runErr = r.resumeLive(ctx, id, sc)
		case StageCrawling:
			seeds := inScopeAliveSeeds(sc.Hosts)
			// A resume continues the run that stopped, so the URLs it already fetched in that
			// same run are refused rather than fetched a second time.
			hist, err := r.resumeHistory(id)
			if err != nil {
				runErr = err
				break
			}
			stopped, runErr = r.runCrawl(ctx, id, seeds, hist, true, sc.Options.AuthConfig, sc.Options.SecondaryAuth)
		default:
			runErr = fmt.Errorf("unknown resume stage %q", stage)
		}

		if runErr != nil {
			if ctx.Err() != nil {
				r.finishStopped(id, stage, "stopped — partial data kept")
				return
			}
			_ = r.Store.SetStatus(id, StatusError, runErr.Error())
			r.emitDone(id, runErr.Error())
			return
		}
		if stopped || ctx.Err() != nil {
			r.emitStopped(id)
			return
		}
		r.verifySecretsIfAsked(id)
		_ = r.Store.ClearStoppedStage(id)
		_ = r.Store.SetStatus(id, StatusDone, "")
		r.emitDone(id, "")
	}()
	return nil
}

// Rescan re-runs enumeration, live probing, and crawling against an
// existing scan, merging the freshly collected data into what is
// already stored. Unlike Resume, it works from any terminal status
// (done, stopped, cancelled, error) and never discards prior results.
func (r *Runner) Rescan(parent context.Context, id string) error {
	if r.IsRunning(id) {
		return fmt.Errorf("scan is already running")
	}
	sc, err := r.Store.GetScanSummary(id)
	if err != nil {
		return err
	}
	switch sc.Status {
	case StatusQueued, StatusEnumerating, StatusProbing, StatusCrawling:
		return fmt.Errorf("stage still running (status=%s)", sc.Status)
	}

	ctx, cancel := context.WithCancel(parent)
	r.track(id, cancel)

	go func() {
		defer r.untrack(id)
		defer cancel()
		_ = r.Store.ClearStoppedStage(id)
		// The new run's warnings replace the old run's. A warning that
		// repeats with a different number — "source X contributed 0 names
		// …; 148 names are uncorroborated" — is the same condition, and
		// keeping both copies made one problem look like two.
		_ = r.Store.SetWarnings(id, nil)

		stopped, runErr := r.runRescan(ctx, id, sc)
		if runErr != nil {
			if ctx.Err() != nil {
				r.finishStopped(id, StageEnumerating, "stopped — partial data kept")
				return
			}
			_ = r.Store.SetStatus(id, StatusError, runErr.Error())
			r.emitDone(id, runErr.Error())
			return
		}
		if stopped || ctx.Err() != nil {
			r.emitStopped(id)
			return
		}
		r.verifySecretsIfAsked(id)
		_ = r.Store.ClearStoppedStage(id)
		_ = r.Store.SetStatus(id, StatusDone, "")
		r.emitDone(id, "")
	}()
	return nil
}

// Delete removes a terminal scan and all of its data.
// A running scan cannot be deleted — stop it first.
func (r *Runner) Delete(id string) error {
	if r.IsRunning(id) {
		return fmt.Errorf("scan is running — stop it before deleting")
	}
	return r.Store.DeleteScan(id)
}

func inferResumeStage(sc *Scan) string {
	if len(sc.Names) == 0 {
		return StageEnumerating
	}
	pendingLive := false
	for _, h := range sc.Hosts {
		if h.Status == "not_checked" || h.Status == "" {
			pendingLive = true
			break
		}
	}
	if len(sc.Hosts) == 0 || pendingLive {
		return StageProbing
	}
	if sc.Crawl != nil || len(sc.URLs) > 0 || sc.StoppedStage == StageCrawling {
		return StageCrawling
	}
	return StageProbing
}

func (r *Runner) finishStopped(id, stage, msg string) {
	_ = r.Store.SetStoppedStage(id, stage)
	_ = r.Store.SetStatus(id, StatusStopped, msg)
	r.emitStopped(id)
}

func (r *Runner) emitStopped(id string) {
	r.publish(id, Event{Stage: "stopped", Pct: 100, Message: "stopped — data kept", Done: true})
	// A terminal moment is a quiet moment: the redirected working DB (DrvFS +
	// JSSCAN_WORK_DIR) is copied back to its requested home. No-op unredirected.
	if err := r.Store.Evacuate(); err != nil {
		log.Printf("evacuate after scan %s: %v", id, err)
	}
}

func inScopeAliveSeeds(hosts []HostRow) []crawl.SeedHost {
	var out []crawl.SeedHost
	for _, h := range hosts {
		// Include alive hosts and 401/403-gated hosts (which become crawlable
		// when an auth config is supplied); skip wildcard clones and dead hosts.
		if (h.Status != "alive" && h.Status != "alive_restricted") || h.OutOfScope {
			continue
		}
		scheme := ""
		if h.TLSValid != nil {
			scheme = "https"
		} else if h.Code > 0 {
			scheme = "http"
		}
		out = append(out, crawl.SeedHost{Host: h.Host, Scheme: scheme})
	}
	return out
}

// crawlHistory is what a crawl is told about the scan's existing URL set. Normally exactly one
// of the two carries anything: a resume refuses the URLs it already fetched, while a re-crawl
// re-fetches them and lets the body hash decide whether to analyse them again.
type crawlHistory struct {
	skipURLs []string
	hashes   map[string]string
	// frontier is the pending queue saved by the run that stopped. A resume
	// restores it so the discovered-but-unfetched URLs continue; without it the
	// stage restarts from the host seeds, whose pages are in skipURLs and cannot
	// be re-read to rediscover their links.
	frontier []crawl.FrontierItem
	// prior is how many rows the scan already had, hashed or not, which decides whether this run
	// merges into an existing crawl summary or looks like a first crawl.
	prior int
}

// reCrawlHistory is the history for a re-crawl or rescan. It deliberately does not refuse
// anything: the target may have been redeployed since the last run, and a body can change behind
// a URL that does not. The crawler re-fetches, and compares each stored hash against what came
// back — so what it re-analyses is exactly what changed. Passing the URL set as a skip list
// instead is what used to leave a re-crawl with nothing to do: the entry points were refused,
// so no page was ever re-read and newly deployed JS could not be discovered.
func (r *Runner) reCrawlHistory(id string) (crawlHistory, error) {
	hashes, err := r.Store.GetCrawlURLHashes(id)
	if err != nil {
		return crawlHistory{}, err
	}
	// A scan recorded before body hashes were kept still counts as history, even though none of
	// its URLs can be compared — it will simply be re-analysed in full.
	prior, err := r.Store.GetCrawlSkipURLs(id)
	if err != nil {
		return crawlHistory{}, err
	}
	return crawlHistory{hashes: hashes, prior: len(prior)}, nil
}

// resumeHistory is the history for a resume. The URLs it lists were fetched moments ago in the
// same run, so the crawl refuses them outright rather than re-fetching its own recent work.
func (r *Runner) resumeHistory(id string) (crawlHistory, error) {
	skip, err := r.Store.GetCrawlSkipURLs(id)
	if err != nil {
		return crawlHistory{}, err
	}
	frontier, err := r.Store.GetCrawlFrontier(id)
	if err != nil {
		return crawlHistory{}, err
	}
	return crawlHistory{skipURLs: skip, prior: len(skip), frontier: frontier}, nil
}

// crawlRun is indirected so the runner's crawl configuration can be asserted
// in a test without crawling anything.
var crawlRun = crawl.Crawl

// crawlModeLabel is what the crawl summary records. The crawl has one mode:
// unlimited, with every feature gate open.
const crawlModeLabel = "unlimited"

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

	// The crawl has one mode now: unlimited, with every feature gate open.
	// The old Mild / Intermediate / Max buttons were budget choices, and the
	// strongest of them still capped the work — 5,000 requests, a depth limit,
	// 50 URLs per host — so the crawl of a real estate stopped long before it
	// had seen the site. ModeMax is the tier whose feature gates are all open
	// (source maps, GraphQL introspection, webpack/vite and Next.js chunk
	// discovery) and Unlimited lifts what is left: the request, duration,
	// depth, per-host, data-file and external-script ceilings, the aggregate
	// body budget, the route-candidate guards and the route-verification caps.
	//
	// The rate limit, the per-host delay and the scope guards stay: they are
	// politeness, not budget.
	crawlUnlimited, crawlIgnoreRobots, crawlExternalScripts, crawlAuthDiff := true, false, false, false
	var crawlExternalHosts []string
	var crawlProbeWS, crawlConfirmSignals, crawlArchivedBundles bool
	crawlDomain := ""
	if sc, oerr := r.Store.GetScanSummary(id); oerr == nil && sc != nil {
		// crawlUnlimited stays true: the crawl is always unlimited. The
		// scan's own unlimited flag still governs the other stages (the
		// enumeration's per-source timeout, the nuclei budget).
		crawlIgnoreRobots = sc.Options.IgnoreRobots
		crawlExternalScripts = sc.Options.FetchExternalScripts
		crawlExternalHosts = sc.Options.AllowedExternalHosts
		crawlAuthDiff = sc.Options.AuthDiff
		crawlProbeWS = sc.Options.ProbeWebsockets
		crawlConfirmSignals = sc.Options.ConfirmSignals
		crawlArchivedBundles = sc.Options.ArchivedBundles
		crawlDomain = sc.Domain
	}

	// Create batched writer for efficient DB writes
	// §3.109: 500 rows per flush (was 100). Fewer, larger flushes mean fewer
	// WAL lock round-trips on the DrvFS store, and the buffers are small.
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
	jsAnalyzed, routeCount := 0, 0
	var allSecrets []secrets.Secret
	// allSecrets keeps one entry per distinct (type, value): delta findings and
	// blast radius only care about values, and the crawl used to append every
	// occurrence — on a real estate that is ~10x the distinct count, held in
	// memory for the whole run. Findings are counted rather than retained: the
	// rows are already in the batch writer, and the slice was only ever read
	// for its length.
	secretSeen := make(map[string]struct{})
	// suppressedPublic counts the values IsPublicByDesign removes from the sink:
	// a publishable key cannot authenticate, so it belongs in a warning, not in
	// the findings. Counting it keeps the suppression visible.
	suppressedPublic := 0
	findingCount := 0
	// The same sink serves the crawl's scripts and the archived bundles: a
	// fetched body is a fetched body, and the public-by-design gate, dedupe,
	// enrichment and stream must not drift between the two.
	handleSecrets := func(sourceURL string, found []secrets.Secret) {
		secretMu.Lock()
		defer secretMu.Unlock()
		for _, secret := range found {
			// A value that cannot authenticate (a publishable Stripe/Mapbox key,
			// the GA4 measurement secret) is not a finding. It still counts, so
			// the operator sees what the gate removed.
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
				// Advisory only: a publishable or test key is meant to be in the
				// bundle, so the row says so. Severity is left exactly as detected.
				Note: secrets.NoteFor(secret.Type, secret.Value),
			}
			// Ingest-time triage: record the call-site bucket and the GA4
			// pairing while the body context is fresh (ingest_enrich.go).
			// Enrichment never changes the value or the severity.
			EnrichSecretRow(&secretRow)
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
		// Header findings are per host, not per URL. The callbacks run
		// concurrently, so the shared seen map is guarded here.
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
					// The route was read out of this file: the file is the
					// provenance, and the discovery label says it was a
					// candidate rather than a fetched URL.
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
		_ = batchWriter.Flush() // best effort
		return false, fmt.Errorf("crawl: %w", err)
	}

	// The archived bundles are an explicit opt-in pass. The bodies go through the
	// same analyzer and sinks as the crawl's own scripts, but every request goes
	// to the archive host, never to the target.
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

	// The one-hop export→import bindings the crawl resolved. They are facts the
	// modules stated, so they persist even when a stopped run's crawl is partial.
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

	// A stopped run keeps its pending frontier so the next Resume continues with
	// the URLs it had discovered but not fetched. A run that reached the end of
	// its frontier clears it — stale pending work would replay URLs the site has
	// since moved on from.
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

	// A secret's middle was masked before storage by an older release. Now that these URLs
	// have been fetched again, drop those placeholders so only the verbatim values remain.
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
			// Carried through so a later run can compare a body it has already analysed against
			// what comes back. Dropping it here is silent: the crawl would still work, but every
			// re-crawl would re-analyse everything, and a body changed behind an unchanged URL
			// could never be told apart from one that did not move.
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

	// Archived URL rows join the crawl's own; a URL the crawl already fetched
	// keeps its live row (the archived body was still scanned for secrets).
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
	// BlastRadius notes are only useful for secrets where we are confident enough
	// to act on the finding. Skip low-confidence / entropy-only hits.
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

	// Flush any remaining batched records before final save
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

	if suppressedPublic > 0 {
		r.persistWarnings(id, fmt.Sprintf(
			"suppressed %d public-by-design value(s) — publishable keys that cannot authenticate, counted rather than stored",
			suppressedPublic))
	}
	if len(res.Warnings) > 0 {
		r.persistWarnings(id, res.Warnings...)
	}

	// The differential replay's rows persist with the scan and stream at once, so
	// they are rendered by the same read that serves every other crawl finding.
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
		// The replay was asked for and produced nothing. Say why: an empty Auth
		// diff tab must not read as "no broken access control" when the stage
		// never ran. This is the rule the nuclei pass already follows.
		r.persistWarnings(id, note)
	}
	r.emit(id, "crawling", 95, fmt.Sprintf("urls=%d js=%d pages=%d secrets=%d",
		res.Counts["urls"], res.Counts["js"], res.Counts["page"], len(allSecrets)))

	// Opt-in realtime probe: dial the WebSocket endpoints the crawl discovered, after the
	// crawl has drained, and annotate their rows with the handshake verdict. Off unless
	// asked for — opening a socket at a page-advertised endpoint is active probing.
	if crawlProbeWS {
		// A re-crawl does not re-analyse unchanged bodies, so this run's rows can miss
		// ws-discovery endpoints the scan already stored: the probe would then silently
		// skip the scan's known channels on every run after the first. Fold the stored
		// rows in — the pass deduplicates by URL and stays within its own cap.
		storedWS, wsErr := r.Store.GetURLsBySource(id, "ws-discovery")
		if wsErr != nil {
			r.emit(id, "crawling", 96, fmt.Sprintf("realtime probe: stored ws-discovery rows unavailable (%v)", wsErr))
		}
		combined := make([]URLRow, 0, len(urls)+len(storedWS))
		combined = append(combined, urls...)
		combined = append(combined, storedWS...)
		r.probeWebSockets(ctx, id, combined)
	}

	// Nuclei needs the scan's whole in-scope URL set, not just this run's crawl output. A
	// rescan skips URLs it has already crawled, so res.URLs can be nearly empty while the
	// scan still holds thousands of URLs worth testing.
	targets := urls
	if page, perr := r.Store.GetURLPageByHostByID(id, 0, 2000, "in_scope", "", ""); perr == nil && len(page.Items) > len(targets) {
		targets = page.Items
	}

	// Run nuclei scan on discovered URLs if nuclei is available.
	r.runNucleiPass(ctx, id, targets)

	if ctx.Err() != nil {
		_ = r.Store.SetStoppedStage(id, StageCrawling)
		_ = r.Store.SetStatus(id, StatusStopped, "stopped — partial crawl kept")
		return true, nil
	}
	return false, nil
}

// nucleiAvailable is indirected so the "binary missing" branch can be exercised in
// tests without manipulating PATH.
var nucleiAvailable = nuclei.IsAvailable

// nucleiMissingMessage is the operator-facing text when the post-crawl vulnerability
// pass cannot run.
const nucleiMissingMessage = "nuclei binary not found — vulnerability scan skipped"

// runNucleiPass runs the nuclei stage, or — when the binary is absent — says so. Nuclei
// is the only source of vulnerability findings, so a missing binary otherwise yields a
// scan that completes with zero findings and looks successful. The warning goes out as a
// scan_warning stream event and a progress frame, so the JSONL consumer and the
// dashboard banner both see it.
func (r *Runner) runNucleiPass(ctx context.Context, id string, targets []URLRow) {
	// The scan can opt out of the vulnerability pass without losing its crawl.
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

// maxWSProbes bounds the realtime handshake pass: one dial per discovered endpoint, so a
// page advertising hundreds of channels cannot turn into a flood.
const maxWSProbes = 100

// probeWebSockets dials each source=ws-discovery endpoint and records the handshake
// verdict on its URL row for the URI page. Only the handshake is attempted —
// crawl.ProbeWebSocket sends no frame — and the pass is bounded and context-aware.
func (r *Runner) probeWebSockets(ctx context.Context, id string, urls []URLRow) {
	// The caller may fold stored ws-discovery rows into this run's own rows, so the same
	// endpoint can appear twice; a dup must not turn into a second dial.
	seen := make(map[string]struct{}, len(urls))
	probed, connected := 0, 0
	for _, u := range urls {
		if u.Source != "ws-discovery" || u.URL == "" {
			continue
		}
		if _, dup := seen[u.URL]; dup {
			continue
		}
		seen[u.URL] = struct{}{}
		if probed >= maxWSProbes || ctx.Err() != nil {
			break
		}
		verdict := crawl.ProbeWebSocket(ctx, u.URL, 5*time.Second)
		if err := r.Store.SetURLWSStatus(id, u.URL, verdict); err != nil {
			continue
		}
		probed++
		if verdict == crawl.WSConnected {
			connected++
		}
	}
	if probed > 0 {
		r.emit(id, "crawling", 96, fmt.Sprintf("realtime probe: %d endpoint(s) dialled, %d connected", probed, connected))
	}
}

// Confirmation caps. Each is a separate budget so one shape cannot spend another's:
// forty parameters, twenty of them redirect-style, one CORS check per alive host, and
// fifteen cache probes per crawl. Every request is a GET carrying one canary.
const (
	maxConfirmParams   = 40
	maxConfirmRedirect = 20
	maxConfirmCache    = 15
	// The middleware probe is fingerprint-gated and runs only on walled routes of
	// hosts the live stage already identified as Next.js: ten routes per run.
	maxConfirmMiddleware = 10
)

// emitFindings is the single path every finding takes — from the crawl callbacks, the
// live stage, the blast notes and the confirmer. Scoring and streaming happen here so
// they cannot drift between the four. The rows are returned for callers that also keep
// a running count. bw may be nil for callers that persist separately.
func (r *Runner) emitFindings(id string, bw *BatchWriter, found []signals.Finding) []FindingRow {
	if len(found) == 0 {
		return nil
	}
	signals.Score(found)
	rows := make([]FindingRow, 0, len(found))
	for _, f := range found {
		row := FindingRow{
			Kind: f.Kind, Severity: f.Severity, Score: f.Score,
			Host: f.Host, URL: f.URL, Param: f.Param,
			Evidence: f.Evidence, Detail: f.Detail,
		}
		rows = append(rows, row)
		r.publishJSONL(id, StreamEvent{
			Type:      "signal_found",
			Timestamp: time.Now(),
			ScanID:    id,
			Data:      StreamingFinding(row),
		})
		if bw != nil {
			if err := bw.AddFinding(row); err != nil {
				break
			}
		}
	}
	return rows
}

// StreamingFinding wraps a row for the JSONL stream.
func StreamingFinding(row FindingRow) StreamFindingData {
	return StreamFindingData{FindingRow: row}
}

// deltaFindings reports what this run added that the previous completed scan of the same
// domain did not have: a host, a verified route, a secret value. Evidence is the value
// itself, verbatim. It is bookkeeping — "what changed since last time" — and issues no
// requests. A secret delta inherits the secret's own severity (see deltaSeverity); it is
// presented as its own "Changes" section rather than counted among the findings.
// With no previous completed scan there is nothing to compare, so it returns
// nothing rather than reporting every host as new.
func (r *Runner) deltaFindings(id, domain string, hosts []string, routes []URLRow, secs []secrets.Secret) []signals.Finding {
	if domain == "" {
		return nil
	}
	prev, err := r.Store.PreviousDoneScanID(id, domain)
	if err != nil || prev == "" {
		return nil
	}
	var out []signals.Finding

	if psc, perr := r.Store.GetScanSummary(prev); perr == nil && psc != nil && len(psc.Hosts) > 0 {
		known := make(map[string]bool, len(psc.Hosts))
		for _, h := range psc.Hosts {
			known[strings.ToLower(h.Host)] = true
		}
		for _, h := range hosts {
			if h == "" || known[strings.ToLower(h)] {
				continue
			}
			out = append(out, signals.Finding{
				Kind: signals.KindDelta, Severity: signals.SevInfo, Host: h, Evidence: h,
				Detail: "Host was absent from the previous completed scan of this domain.",
			})
		}
	}

	if len(routes) > 0 {
		if page, perr := r.Store.GetURLPageByHostByID(prev, 0, 5000, "in_scope", "", ""); perr == nil {
			known := make(map[string]bool, len(page.Items))
			for _, u := range page.Items {
				known[u.URL] = true
			}
			for _, u := range routes {
				if u.URL == "" || known[u.URL] {
					continue
				}
				out = append(out, signals.Finding{
					Kind: signals.KindDelta, Severity: signals.SevInfo,
					Host: u.Host, URL: u.URL, Evidence: u.URL,
					Detail: "Verified route that the previous completed scan did not have.",
				})
			}
		}
	}

	if prevSecs, serr := r.Store.loadSecrets(context.Background(), prev); serr == nil {
		known := make(map[string]bool, len(prevSecs))
		for _, s := range prevSecs {
			known[s.Type+"\x00"+s.Value] = true
		}
		for _, s := range dedupeForBlast(secs) {
			if known[s.Type+"\x00"+s.Value] {
				continue
			}
			host := ""
			if u, uerr := url.Parse(s.SourceURL); uerr == nil {
				host = u.Hostname()
			}
			out = append(out, signals.Finding{
				Kind: signals.KindDelta, Severity: deltaSeverity(s.Severity),
				Host: host, URL: s.SourceURL, Evidence: s.Value,
				Detail: "Secret value first seen in this scan; the previous completed scan did not record it.",
			})
		}
	}
	return out
}

// deltaSeverity maps a secret's own severity onto the finding scale, so the "new
// secret" change feed says what the secret is instead of a flat medium. A flat medium
// counted every high-entropy string the secrets pass logs as a medium finding on the
// next crawl, which made the medium band mostly a second copy of the Secrets tab.
// Critical collapses to high: the findings scale stops there.
func deltaSeverity(secretSeverity string) string {
	switch strings.ToLower(secretSeverity) {
	case "critical", "high":
		return signals.SevHigh
	case "medium":
		return signals.SevMedium
	case "low":
		return signals.SevLow
	}
	return signals.SevInfo
}

// persistWarnings merges operator-facing warnings into the scan's stored list so they
// survive a restart. The stream event and progress frame that announce a warning are
// transient; without this, a scan that skipped or truncated a stage re-opens looking
// clean.
func (r *Runner) persistWarnings(id string, msgs ...string) {
	if len(msgs) == 0 {
		return
	}
	existing := []string{}
	if sc, err := r.Store.GetScanSummary(id); err == nil {
		existing = sc.Warnings
	}
	_ = r.Store.SetWarnings(id, mergeUniqueWarnings(existing, msgs))
}

// mergeUniqueWarnings appends new lines onto existing scan warnings without repeating
// an identical string (e.g. the CGO route-extractor note on every re-crawl).
func mergeUniqueWarnings(existing, add []string) []string {
	if len(add) == 0 {
		return existing
	}
	seen := make(map[string]struct{}, len(existing)+len(add))
	out := make([]string, 0, len(existing)+len(add))
	for _, w := range existing {
		if w == "" {
			continue
		}
		if _, ok := seen[w]; ok {
			continue
		}
		seen[w] = struct{}{}
		out = append(out, w)
	}
	for _, w := range add {
		if w == "" {
			continue
		}
		if _, ok := seen[w]; ok {
			continue
		}
		seen[w] = struct{}{}
		out = append(out, w)
	}
	return out
}

// dedupeForBlast collapses the secrets found across many bundles to one entry per
// distinct type and value, so a key inlined into five scripts produces one note rather
// than five.
//
// The occurrence that is kept is the one that says where the credential lives. A
// URL list — a sitemap or a robots.txt — names paths, and a path can carry a token,
// but the list is not where the token is: a token in a bundle and in the sitemap
// that lists the bundle is the bundle's. So a URL-list source loses to every other
// source, and among the rest the first seen wins.
func dedupeForBlast(all []secrets.Secret) []secrets.Secret {
	type pick struct {
		at   int
		rank int
	}
	seen := make(map[string]pick, len(all))
	out := make([]secrets.Secret, 0, len(all))
	for _, s := range all {
		if s.Value == "" {
			continue
		}
		key := s.Type + "\x00" + s.Value
		rank := secretSourceRank(s.SourceURL)
		if p, ok := seen[key]; ok {
			if rank < p.rank {
				out[p.at] = s
				p.rank = rank
				seen[key] = p
			}
			continue
		}
		seen[key] = pick{at: len(out), rank: rank}
		out = append(out, s)
	}
	return out
}

// secretSourceRank orders a secret's source by how likely it is to be where the
// credential lives. A URL list — a sitemap or a robots.txt — names paths, so it is
// the least informative source to attribute a credential to.
func secretSourceRank(sourceURL string) int {
	u, err := url.Parse(sourceURL)
	if err != nil {
		return blastRankSource
	}
	p := strings.ToLower(u.Path)
	base := p
	if i := strings.LastIndex(p, "/"); i >= 0 {
		base = p[i+1:]
	}
	if base == "robots.txt" || strings.Contains(base, "sitemap") {
		return blastRankURList
	}
	return blastRankSource
}

const (
	// blastRankSource is a file a credential can live in: a bundle, a config,
	// a page.
	blastRankSource = 0
	// blastRankURList is a list of paths. It beats nothing.
	blastRankURList = 1
)

// confirmSignals runs the opt-in active pass. It is the narrowest part of the pipeline:
// GET only, one harmless canary per request, a fixed budget per shape, and the same
// netguard-pinned, no-cross-host-redirect client the crawl uses. A parameter is only
// replayed where it can actually be sent — as a query string — and anything that cannot
// be confirmed is simply not reported.
func (r *Runner) confirmSignals(ctx context.Context, id string) []signals.Finding {
	if ctx.Err() != nil {
		return nil
	}
	client := r.signalsClient()
	var out []signals.Finding

	params, _ := r.Store.loadParams(ctx, id)
	paramUsed, redirectUsed := 0, 0
	for _, p := range params {
		if ctx.Err() != nil || paramUsed >= maxConfirmParams {
			break
		}
		if p.ParamType != "query" || p.ParamName == "" {
			continue
		}
		target := p.Endpoint
		if target == "" || !strings.Contains(target, "?") {
			continue
		}
		if signals.RedirectParam(p.ParamName) {
			if redirectUsed >= maxConfirmRedirect {
				continue
			}
			redirectUsed++
			out = append(out, signals.ConfirmRedirect(client, target, p.ParamName, signals.NewCanary())...)
			continue
		}
		paramUsed++
		out = append(out, signals.ConfirmReflection(client, target, p.ParamName, signals.NewCanary())...)
	}

	page, err := r.Store.GetURLPageByHostByID(id, 0, 500, "in_scope", "", "")
	if err == nil && ctx.Err() == nil {
		// CVE-2025-29927 is a Next.js middleware bug: only a host the live stage
		// fingerprinted as Next.js is worth a header probe, and only a route the
		// crawl saw walled can show the header turning a refusal into a success.
		hosts, _ := r.Store.loadHosts(ctx, id)
		nextHosts := make(map[string]bool, len(hosts))
		for _, h := range hosts {
			for _, tech := range h.TechHints {
				if strings.Contains(strings.ToLower(tech), "next") {
					nextHosts[strings.ToLower(h.Host)] = true
					break
				}
			}
		}
		middlewareUsed := 0
		for _, u := range page.Items {
			if ctx.Err() != nil || middlewareUsed >= maxConfirmMiddleware {
				break
			}
			if !nextHosts[strings.ToLower(u.Host)] {
				continue
			}
			if u.StatusCode != 401 && u.StatusCode != 403 {
				continue
			}
			middlewareUsed++
			out = append(out, signals.ConfirmMiddlewareBypass(client, u.URL)...)
		}
		// One CORS check per alive host: the header is a property of the host's
		// configuration, so checking it twice says nothing new.
		seenHost := make(map[string]bool, 16)
		for _, u := range page.Items {
			if ctx.Err() != nil {
				break
			}
			if u.Host == "" || u.URL == "" || seenHost[u.Host] {
				continue
			}
			seenHost[u.Host] = true
			out = append(out, signals.ConfirmCORS(client, u.URL)...)
		}
		for n, u := range page.Items {
			if ctx.Err() != nil || n >= maxConfirmCache {
				break
			}
			if u.URL == "" {
				continue
			}
			out = append(out, signals.ConfirmCache(client, u.URL, signals.NewCanary())...)
		}
	}
	return out
}

// collectArchivedBundles fetches the archived JS/JSON captures the operator
// opted into, scans each body through the same secret sink as the crawl, and
// returns the URL rows to persist. It never contacts the target: the collector
// asks the public archive only.
type archivedSinks struct {
	hosts    []string
	secrets  func(string, []secrets.Secret)
	params   func(string, []crawl.ParamRecord)
	findings func(string, []signals.Finding)
}

func (r *Runner) collectArchivedBundles(ctx context.Context, id, domain string, enabled bool, sinks archivedSinks) []URLRow {
	if !enabled || domain == "" || ctx.Err() != nil {
		return nil
	}
	bundles, warnings := evidence.CollectArchivedBundles(ctx, domain, evidence.ArchivedOptions{
		Limit:     200,
		MaxBodies: 25,
		MaxBytes:  8 << 20,
	})
	if len(warnings) > 0 {
		r.persistWarnings(id, warnings...)
	}
	if len(bundles) == 0 {
		return nil
	}
	r.emit(id, "crawling", 5, fmt.Sprintf("archived bundles: %d capture(s) from the public archive", len(bundles)))
	out := make([]URLRow, 0, len(bundles))
	for _, b := range bundles {
		if ctx.Err() != nil {
			break
		}
		row := archivedURLRow(b.Item, b.Body)
		out = append(out, row)
		r.publishJSONL(id, StreamEvent{
			Type:      "url_found",
			Timestamp: time.Now(),
			ScanID:    id,
			Data:      StreamURLFoundData{URLRow: row},
		})

		// The crawler's own analyzer reads both languages: a JS bundle yields
		// routes, parameters and sinks; a JSON body still yields the text
		// detectors' secrets. Nothing here fetches or records by itself.
		analysis := crawl.AnalyzeJSBody(b.Item.Original, b.Body, sinks.hosts, true)
		if sinks.secrets != nil && len(analysis.Secrets) > 0 {
			sinks.secrets(b.Item.Original, analysis.Secrets)
		}
		if sinks.params != nil && len(analysis.Params) > 0 {
			sinks.params(b.Item.Original, analysis.Params)
		}
		if sinks.findings != nil && len(analysis.Findings) > 0 {
			sinks.findings(b.Item.Original, analysis.Findings)
		}
		for _, route := range analysis.Routes {
			routeRow := archivedRouteRow(b.Item.Original, route)
			out = append(out, routeRow)
			r.publishJSONL(id, StreamEvent{
				Type:      "url_found",
				Timestamp: time.Now(),
				ScanID:    id,
				Data:      StreamURLFoundData{URLRow: routeRow},
			})
		}
	}
	return out
}

// archivedRouteRow records a route candidate read out of an archived script.
// It is a candidate like any other: unverified, sourced from the script and
// found in it, with the archived script's own URL row saying where it came from.
func archivedRouteRow(script string, route crawl.URLRecord) URLRow {
	return URLRow{
		Host:           route.Host,
		URL:            route.URL,
		Kind:           "route",
		Source:         script,
		FoundIn:        script,
		DiscoveredFrom: "route-candidate",
		Method:         route.Method,
		CandidateType:  route.CandidateType,
		Unverified:     true,
	}
}

// archivedURLRow records an archived capture honestly: the original URL, the
// archive as the discovery source, the mimetype the CDX index stated, and the
// body's own hash and length.
func archivedURLRow(item evidence.ArchivedItem, body []byte) URLRow {
	host := ""
	if u, err := url.Parse(item.Original); err == nil {
		host = u.Hostname()
	}
	kind := "js"
	if strings.Contains(strings.ToLower(item.MIMEType), "json") {
		kind = "other"
	}
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	return URLRow{
		Host:        host,
		URL:         item.Original,
		StatusCode:  200,
		ContentType: item.MIMEType,
		Title:       item.MIMEType,
		Kind:        kind,
		Source:      "wayback-archive",
		BodyHash:    hash,
	}
}

// signalsClient is the pinned client the confirmer uses: netguard dialling, no redirect
// following, a short timeout. Built here rather than borrowed so the confirmer cannot
// accidentally inherit a more permissive transport.
func (r *Runner) signalsClient() *http.Client {
	return &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           netguard.DialContext,
			TLSClientConfig:       &cryptotls.Config{InsecureSkipVerify: true, MinVersion: cryptotls.VersionTLS12}, //nolint:gosec
			TLSHandshakeTimeout:   5 * time.Second,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     false,
			ResponseHeaderTimeout: 8 * time.Second,
		},
	}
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

// runRescan re-runs the pipeline against an existing scan, merging
// fresh enumeration, live, and crawl data into what is stored.
func (r *Runner) runRescan(ctx context.Context, id string, sc *Scan) (bool, error) {
	opts := sc.Options
	domain := strings.TrimSpace(strings.ToLower(sc.Domain))
	if domain == "" {
		return false, fmt.Errorf("domain is required")
	}

	// Subdomain target: re-seed the host and go straight to
	// live probing and crawl, merging into the existing scan.
	if isSubdomainInput(domain) {
		return r.runSeededPipeline(ctx, id, domain, opts, true)
	}

	sources, err := buildSources(opts)
	if err != nil {
		return false, err
	}

	_ = r.Store.SetStatus(id, StatusEnumerating, "")
	_ = r.Store.SetStoppedStage(id, StageEnumerating)
	r.emit(id, "enumerating", 5, "rescanning subdomains for "+domain)

	r.emit(id, "enumerating", 5, "checking wildcard DNS and starting sources for "+domain)
	enumRes, err := enum.DiscoverWithProgressOpts(ctx, domain, sources, nil, func(done, total int, source string) {
		pct := 45
		if total > 0 {
			pct = 5 + done*40/total
		}
		r.emit(id, "enumerating", pct, fmt.Sprintf("source %s complete (%d/%d)", source, done, total))
	}, enum.DiscoverOptions{Unlimited: opts.Unlimited, KeepUnresolvable: opts.Unlimited})
	known := make(map[string]bool, len(sc.Names))
	for _, n := range sc.Names {
		known[n.Name] = true
	}
	if enumRes != nil && len(enumRes.Names) > 0 {
		summary := enumSummaryFrom(enumRes)
		// The rescan's own row is excluded from the history, so the comparison
		// is against the target's other runs, not against itself.
		drops := r.detectEnumSourceDrops(domain, id, enumRes)
		summary.SourceDrops = drops
		if sc.Enum != nil {
			mergeEnumCounts(&summary, sc.Enum)
		}
		merged, saveErr := r.Store.MergeEnum(id, summary, toNameRows(enumRes.Names))
		if saveErr != nil {
			return false, saveErr
		}
		// The enumeration's own warnings were never written on this path, so
		// the rescan looked complete even when a source was in trouble.
		r.persistWarnings(id, enumRes.Warnings...)
		for _, d := range drops {
			r.persistWarnings(id, d.Message(domain))
		}
		fresh := 0
		for _, n := range merged {
			if known[n.Name] {
				continue
			}
			fresh++
			r.publishJSONL(id, StreamEvent{
				Type:      "enum_name",
				Timestamp: time.Now(),
				ScanID:    id,
				Domain:    domain,
				Data:      StreamEnumNameData{Name: n.Name, Sources: n.Sources},
			})
		}
		r.emit(id, "enumerating", 45, fmt.Sprintf("found %d new name(s), %d total", fresh, len(merged)))
	}
	if err != nil {
		if ctx.Err() != nil {
			_ = r.Store.SetStoppedStage(id, StageEnumerating)
			_ = r.Store.SetStatus(id, StatusStopped, "stopped — partial enum kept")
			return true, nil
		}
		// Sources failing is recoverable when the scan already has names.
		if len(sc.Names) == 0 {
			return false, fmt.Errorf("enum: %w", err)
		}
		r.emit(id, "enumerating", 45, fmt.Sprintf("sources failed, keeping %d known name(s)", len(sc.Names)))
	}
	if ctx.Err() != nil {
		_ = r.Store.SetStoppedStage(id, StageEnumerating)
		_ = r.Store.SetStatus(id, StatusStopped, "stopped — partial enum kept")
		return true, nil
	}

	after, gerr := r.Store.GetScanSummary(id)
	if gerr != nil {
		return false, gerr
	}
	hostList := make([]string, 0, len(after.Names))
	for _, n := range after.Names {
		hostList = append(hostList, n.Name)
	}
	if len(hostList) == 0 {
		return false, fmt.Errorf("enum: empty result")
	}

	if !opts.Live {
		r.emit(id, "done", 100, "rescan complete (live check skipped)")
		return false, nil
	}

	stopped, lerr := r.runLive(ctx, id, domain, hostList, nil, enumRes.WildcardProfile, false)
	if stopped || lerr != nil || ctx.Err() != nil {
		return stopped, lerr
	}

	// Re-run the URI scan so newly discovered hosts are crawled and
	// their findings merge into the existing URL set. Skipped when auto-crawl is off,
	// so "Scan again" cannot start a crawl nobody asked for.
	if opts.AutoCrawl != nil && !*opts.AutoCrawl {
		r.emit(id, "done", 100, "rescan complete — crawl not started (auto-crawl off)")
		return false, nil
	}

	fresh, ferr := r.Store.GetScanSummary(id)
	if ferr != nil {
		return false, ferr
	}
	seeds := inScopeAliveSeeds(fresh.Hosts)
	if len(seeds) == 0 {
		r.emit(id, "done", 100, "rescan complete (no in-scope alive hosts to crawl)")
		return false, nil
	}
	hist, serr := r.reCrawlHistory(id)
	if serr != nil {
		return false, serr
	}
	return r.runCrawl(ctx, id, seeds, hist, true, opts.AuthConfig, opts.SecondaryAuth)
}

// mergeEnumCounts folds the previous enumeration totals into a fresh
// summary so cumulative counts keep growing across scan-again runs.
func mergeEnumCounts(dst *EnumSummary, prev *EnumSummary) {
	if dst.Counts == nil {
		dst.Counts = map[string]int{}
	}
	if dst.SourceCounts == nil {
		dst.SourceCounts = map[string]int{}
	}
	if dst.UpstreamCounts == nil {
		dst.UpstreamCounts = map[string]int{}
	}
	for k, v := range prev.Counts {
		if k == "unique" {
			continue
		}
		// The scope-aware counters describe one run's probe set. A merge
		// covers two runs' worth of hosts, so they are recomputed after the
		// scope filter rather than summed.
		if k == "in_scope" || k == "out_of_scope" || k == "confirmed_in_scope" || k == "sole_in_scope" {
			continue
		}
		// The name-level counters are about the estate, and a merged estate
		// is the union of two runs' names. Summing them described two
		// estates at once — "307 confirmed of 301 unique names" — so they
		// are recomputed over the stored names instead.
		if k == "confirmed" || k == "sole" {
			continue
		}
		// The resolution counters are one measurement of one run's names:
		// "this run resolved 126 of the 301 names it found". Summing two
		// runs' measurements gave "344 names do not resolve" for an estate
		// of 301 names. The latest measurement stands.
		if k == "resolves" || k == "not_resolves" {
			continue
		}
		dst.Counts[k] = dst.Counts[k] + v
	}
	for k, v := range prev.SourceCounts {
		dst.SourceCounts[k] += v
	}
	for k, v := range prev.UpstreamCounts {
		dst.UpstreamCounts[k] += v
	}
}

func toSecretRows(ss []secrets.Secret) []SecretRow {
	rows := make([]SecretRow, len(ss))
	for i, s := range ss {
		rows[i] = SecretRow{
			Type:        s.Type,
			Value:       s.Value,
			Context:     s.Context,
			SourceURL:   s.SourceURL,
			LineNumber:  s.LineNumber,
			Severity:    s.Severity,
			Description: s.Description,
			Entropy:     s.Entropy,
			Confidence:  s.Confidence,
			Note:        secrets.NoteFor(s.Type, s.Value),
			// The label the value is bound to is the symbol path the triage
			// columns carry: the name from the original source, which is
			// evidence rather than a verdict.
			SymbolPath: s.Label,
		}
	}
	EnrichSecretRows(rows)
	return rows
}

// multiLabelPublicSuffixes are well-known multi-label public suffixes.
// They let isSubdomainInput tell "example.co.uk" (a root domain)
// from "www.example.com" (a subdomain) without a full PSL lookup.
var multiLabelPublicSuffixes = map[string]bool{
	"co.uk": true, "gov.uk": true, "ac.uk": true, "org.uk": true, "me.uk": true,
	"co.in": true, "co.jp": true, "com.au": true, "net.au": true, "org.au": true,
	"co.nz": true, "co.za": true, "com.br": true, "com.mx": true, "com.ar": true,
	"com.tr": true, "co.kr": true, "or.kr": true, "co.id": true, "com.sg": true,
	"com.hk": true, "co.th": true, "com.ph": true, "com.my": true,
}

// isSubdomainInput reports whether the scan target is a subdomain
// rather than a root domain. Subdomain targets skip enumeration:
// there is nothing to discover beneath a host the user already named.
func isSubdomainInput(domain string) bool {
	labels := strings.Split(domain, ".")
	if len(labels) <= 2 {
		return false
	}
	suffix := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if multiLabelPublicSuffixes[suffix] {
		return len(labels) > 3
	}
	return true
}

// runSeededPipeline handles a subdomain target: the given host is
// the only candidate, so it is seeded directly and the pipeline
// goes to live probing and crawling without subdomain discovery.
// With merge=true the results fold into an existing scan (scan again).
func (r *Runner) runSeededPipeline(ctx context.Context, id string, domain string, opts Options, merge bool) (bool, error) {
	_ = r.Store.SetStatus(id, StatusEnumerating, "")
	_ = r.Store.SetStoppedStage(id, StageEnumerating)
	if merge {
		r.emit(id, "enumerating", 5, fmt.Sprintf("%s is a subdomain — rescanning the host directly", domain))
	} else {
		r.emit(id, "enumerating", 5, fmt.Sprintf("%s is a subdomain — skipping subdomain discovery", domain))
	}

	summary := EnumSummary{
		Counts:       map[string]int{"collected": 1, "unique": 1},
		SourceCounts: map[string]int{"input": 1},
	}
	nameRow := NameRow{Name: domain, Sources: []string{"input"}}
	if merge {
		if sc, err := r.Store.GetScanSummary(id); err == nil && sc.Enum != nil {
			mergeEnumCounts(&summary, sc.Enum)
		}
		if _, err := r.Store.MergeEnum(id, summary, []NameRow{nameRow}); err != nil {
			return false, err
		}
	} else {
		if err := r.Store.SaveEnum(id, summary, []NameRow{nameRow}); err != nil {
			return false, err
		}
	}
	r.publishJSONL(id, StreamEvent{
		Type:      "enum_name",
		Timestamp: time.Now(),
		ScanID:    id,
		Domain:    domain,
		Data:      StreamEnumNameData{Name: domain, Sources: []string{"input"}},
	})
	r.emit(id, "enumerating", 45, "target locked: "+domain)

	if !opts.Live {
		r.emit(id, "done", 100, "target locked (live check skipped)")
		return false, nil
	}

	// A rescan (merge=true) is not a fresh start: reuse the existing policy
	// draft rather than rewriting the operator's active file.
	stopped, err := r.runLive(ctx, id, domain, []string{domain}, nil, nil, opts.AutoPolicy && !merge)
	if stopped || err != nil || ctx.Err() != nil {
		return stopped, err
	}

	// The user named a specific host, so crawl it directly instead of waiting for a
	// manual stage-2 launch — unless auto-crawl is switched off for this scan.
	if opts.AutoCrawl != nil && !*opts.AutoCrawl {
		r.emit(id, "done", 100, "live complete — crawl not started (auto-crawl off)")
		return false, nil
	}
	return r.chainCrawl(ctx, id, opts, merge)
}

// chainCrawl runs the crawl stage that follows the live stage.
//
// The crawl has one mode — unlimited — so there is nothing to choose here.
func (r *Runner) chainCrawl(ctx context.Context, id string, opts Options, merge bool) (bool, error) {
	sc, gerr := r.Store.GetScanSummary(id)
	if gerr != nil {
		return false, gerr
	}
	seeds := inScopeAliveSeeds(sc.Hosts)
	if len(seeds) == 0 {
		r.emit(id, "done", 100, "complete (no in-scope alive hosts to crawl)")
		return false, nil
	}
	hist, serr := r.reCrawlHistory(id)
	if serr != nil {
		return false, serr
	}
	return r.runCrawl(ctx, id, seeds, hist, merge, opts.AuthConfig, opts.SecondaryAuth)
}

// run returns (stopped, error).
func (r *Runner) run(ctx context.Context, id string, opts Options) (bool, error) {
	domain := strings.TrimSpace(strings.ToLower(opts.Domain))
	if domain == "" {
		return false, fmt.Errorf("domain is required")
	}

	// A subdomain target has nothing to discover beneath it:
	// seed the host and go straight to live probing and crawl.
	if isSubdomainInput(domain) {
		return r.runSeededPipeline(ctx, id, domain, opts, false)
	}

	sources, err := buildSources(opts)
	if err != nil {
		return false, err
	}

	_ = r.Store.SetStatus(id, StatusEnumerating, "")
	_ = r.Store.SetStoppedStage(id, StageEnumerating)
	r.emit(id, "enumerating", 5, "discovering subdomains for "+domain)

	r.emit(id, "enumerating", 5, "checking wildcard DNS and starting sources for "+domain)
	enumRes, err := enum.DiscoverWithProgressOpts(ctx, domain, sources, nil, func(done, total int, source string) {
		pct := 45
		if total > 0 {
			pct = 5 + done*40/total
		}
		r.emit(id, "enumerating", pct, fmt.Sprintf("source %s complete (%d/%d)", source, done, total))
	}, enum.DiscoverOptions{Unlimited: opts.Unlimited, KeepUnresolvable: opts.Unlimited})
	// Always try to keep whatever Discover returned before deciding on cancel.
	if enumRes != nil && len(enumRes.Names) > 0 {
		if saveErr := r.persistEnum(id, domain, enumRes); saveErr != nil {
			return false, saveErr
		}
		r.emit(id, "enumerating", 45, fmt.Sprintf("found %d unique names", len(enumRes.Names)))
	}
	if err != nil {
		if ctx.Err() != nil {
			_ = r.Store.SetStoppedStage(id, StageEnumerating)
			_ = r.Store.SetStatus(id, StatusStopped, "stopped — partial enum kept")
			return true, nil
		}
		return false, fmt.Errorf("enum: %w", err)
	}
	if ctx.Err() != nil {
		_ = r.Store.SetStoppedStage(id, StageEnumerating)
		_ = r.Store.SetStatus(id, StatusStopped, "stopped — partial enum kept")
		return true, nil
	}

	if enumRes == nil {
		return false, fmt.Errorf("enum: empty result")
	}
	if err := r.persistEnum(id, domain, enumRes); err != nil {
		return false, err
	}

	hostList := make([]string, 0, len(enumRes.Names))
	for _, n := range enumRes.Names {
		hostList = append(hostList, n.Name)
	}
	r.emit(id, "enumerating", 45, fmt.Sprintf("found %d unique names", len(hostList)))

	if !opts.Live {
		// An enum-only scan is a legitimate mode, but a terminal row with zero
		// hosts looked identical to a complete scan. Say so on the record.
		r.persistWarnings(id, "live check skipped — this scan enumerated names only; no host was probed and nothing was crawled")
		r.emit(id, "done", 100, "enumeration complete (live check skipped)")
		return false, nil
	}

	stopped, lerr := r.runLive(ctx, id, domain, hostList, nil, enumRes.WildcardProfile, opts.AutoPolicy)
	if stopped || lerr != nil || ctx.Err() != nil {
		return stopped, lerr
	}

	// The crawl is the stage that produces URLs, parameters and secrets, and
	// an apex scan is where an operator most expects it. This path used to
	// return here, so a plain-domain scan ended after the live stage and the
	// crawl had to be started by hand — the "auto-crawl" switch did nothing
	// for the target people scan most.
	if opts.AutoCrawl != nil && !*opts.AutoCrawl {
		r.emit(id, "done", 100, "live complete — crawl not started (auto-crawl off)")
		return false, nil
	}
	return r.chainCrawl(ctx, id, opts, false)
}

// persistEnum stores an enumeration result. scanDomain is the target the run
// was for — the names themselves are sorted, so the first one is not the
// apex and cannot stand in for it.
func (r *Runner) persistEnum(id, scanDomain string, enumRes *enum.Result) error {
	names := toNameRows(enumRes.Names)
	domain := ""
	if len(enumRes.Names) > 0 {
		domain = strings.TrimSpace(strings.ToLower(enumRes.Names[0].Name))
	}
	for _, n := range names {
		r.publishJSONL(id, StreamEvent{
			Type:      "enum_name",
			Timestamp: time.Now(),
			ScanID:    id,
			Domain:    domain,
			Data: StreamEnumNameData{
				Name:    n.Name,
				Sources: n.Sources,
			},
		})
	}
	summary := enumSummaryFrom(enumRes)
	// Compare this run's per-source name counts with the same target's recent
	// runs before the summary is stored, so a source that quietly stopped
	// contributing is part of the record rather than a hunch.
	drops := r.detectEnumSourceDrops(scanDomain, id, enumRes)
	summary.SourceDrops = drops
	warnings := append([]string{}, enumRes.Warnings...)
	_ = r.Store.SetWarnings(id, warnings)
	if err := r.Store.SaveEnum(id, summary, names); err != nil {
		return err
	}
	// Added after the enum warnings are written, so they are merged in rather
	// than overwritten.
	for _, d := range drops {
		r.persistWarnings(id, d.Message(scanDomain))
	}
	return nil
}

// detectEnumSourceDrops compares this run's per-source name counts with the
// same target's recent runs.
//
// A source that quietly returns less is the failure a scan cannot otherwise
// see: nothing errors, the run looks complete, and the estate's
// corroboration thins out without a word about why.
func (r *Runner) detectEnumSourceDrops(domain, id string, res *enum.Result) []EnumSourceDrop {
	if domain == "" {
		return nil
	}
	history, err := r.Store.EnumSourceHistory(domain, id, enumSourceHistoryLimit)
	if err != nil || len(history) == 0 {
		return nil
	}
	return enumSourceDrops(EnumSourceSample{
		ScanID:      id,
		Unique:      res.Counts.Unique,
		Confirmed:   res.Counts.Confirmed,
		Sole:        res.Counts.Sole,
		SourceNames: res.SourceNameCounts,
	}, history)
}

func enumSummaryFrom(enumRes *enum.Result) EnumSummary {
	summary := EnumSummary{
		Wildcarded: enumRes.Wildcarded,
		Counts: map[string]int{
			"collected":              enumRes.Counts.Collected,
			"unique":                 enumRes.Counts.Unique,
			"excluded_as_wildcard":   enumRes.Counts.ExcludedAsWildcard,
			"excluded_as_apex":       enumRes.Counts.ExcludedAsApex,
			"excluded_out_of_domain": enumRes.Counts.ExcludedOutOfDomain,
			"confirmed":              enumRes.Counts.Confirmed,
			"sole":                   enumRes.Counts.Sole,
			"dropped_unresolvable":   enumRes.Counts.DroppedUnresolvable,
		},
		SourceCounts:     enumRes.SourceCounts,
		UpstreamCounts:   enumRes.UpstreamCounts,
		SourceNameCounts: enumRes.SourceNameCounts,
		SourceSoleCounts: enumRes.SourceSoleCounts,
		SourceDurations:  enumRes.SourceDurations,
	}
	// How many of the discovered names exist. The corroboration counts say how
	// many sources agreed; this says how many are hosts.
	if enumRes.Resolution != nil {
		summary.Counts["resolves"] = enumRes.Resolution.Resolved
		summary.Counts["not_resolves"] = enumRes.Resolution.Unresolved
		summary.SourceResolves = enumRes.Resolution.SourceResolves
		summary.SourceTotals = enumRes.Resolution.SourceTotals
	}
	if enumRes.Dropped.Dropped > 0 {
		dropped := enumRes.Dropped
		summary.Dropped = &dropped
	}
	for _, se := range enumRes.SourceErrors {
		summary.SourceErrors = append(summary.SourceErrors, se)
	}
	for _, sk := range enumRes.SkippedSources {
		summary.SkippedSources = append(summary.SkippedSources, sk)
	}
	return summary
}

func toNameRows(names []enum.Name) []NameRow {
	rows := make([]NameRow, 0, len(names))
	for _, n := range names {
		rows = append(rows, NameRow{Name: n.Name, Sources: n.Sources})
	}
	return rows
}

func (r *Runner) resumeLive(ctx context.Context, id string, sc *Scan) (bool, error) {
	domain := strings.TrimSpace(strings.ToLower(sc.Domain))
	pending := make([]string, 0)
	kept := make([]HostRow, 0, len(sc.Hosts))
	for _, h := range sc.Hosts {
		if h.Status == "not_checked" || h.Status == "" {
			pending = append(pending, h.Host)
			continue
		}
		kept = append(kept, h)
	}
	if len(pending) == 0 {
		// Live finished previously — nothing left; treat as done unless names exist without hosts.
		if len(sc.Hosts) == 0 && len(sc.Names) > 0 {
			for _, n := range sc.Names {
				pending = append(pending, n.Name)
			}
		} else {
			return false, nil
		}
	}
	// Get wildcard profile from stored scan summary
	sc, err := r.Store.GetScanSummary(id)
	var wildcardProfile *enum.WildcardProfile
	if err == nil && sc.Enum != nil && sc.Enum.Wildcarded {
		// We need to reconstruct the wildcard profile from the stored data
		// For now, pass nil since we don't persist the full profile yet
		// TODO: Persist WildcardProfile in enum summary
		wildcardProfile = nil
	}
	return r.runLive(ctx, id, domain, pending, kept, wildcardProfile, false)
}

func (r *Runner) runLive(ctx context.Context, id, domain string, hostList []string, kept []HostRow, wildcardProfile *enum.WildcardProfile, autoPolicy bool) (bool, error) {
	_ = r.Store.SetStatus(id, StatusProbing, "")
	_ = r.Store.SetStoppedStage(id, StageProbing)

	// The host the operator named is the one host that is in scope by
	// definition, and the enumeration drops it on purpose (the bare domain is
	// not a subdomain). The effect was that no scan ever probed its own
	// target: every upstox.com scan in the estate has zero rows for
	// upstox.com. The scope filter never excludes the apex either, so this
	// host is always probed.
	hostList = withTargetHost(domain, hostList)

	// Scan options are read back from the store rather than captured at launch:
	// the operator's policy link and any probe tuning must win over the
	// launch-time snapshot on every path (start, seeded, rescan, resume). The
	// URI page may also toggle options while the scan runs.
	var scanOpts Options
	if sc, err := r.Store.GetScan(id); err == nil && sc != nil {
		scanOpts = sc.Options
	}

	// Aim the stage by the domain's published authorisation record before any
	// request goes out: discovered hosts the record does not cover become
	// exclusions, so they are never probed (always on, additive to the
	// operator's own exclusions; see runner_scope.go).
	hostList = r.applyPublishedScope(ctx, id, domain, hostList, scanOpts.PolicyURL, autoPolicy)

	// The enumeration's summary describes what the sources produced, not what
	// the scan did: record how many of those names are actually in scope.
	r.noteEnumScope(id, hostList)

	r.emit(id, "probing", 50, fmt.Sprintf("live-checking %d hosts", len(hostList)))

	// Convert enum.WildcardProfile to live.WildcardMatcher
	var wildcardMatcher *live.WildcardMatcher
	if wildcardProfile != nil && len(wildcardProfile.IPs) > 0 {
		ipSet := make(map[string]struct{}, len(wildcardProfile.IPs))
		for _, ip := range wildcardProfile.IPs {
			ipSet[ip] = struct{}{}
		}
		wildcardMatcher = &live.WildcardMatcher{
			IPs:           ipSet,
			StatusCode:    wildcardProfile.HTTPStatusCode,
			ResponseHash:  wildcardProfile.ResponseHash,
			ContentLength: wildcardProfile.ContentLength,
		}
	}

	var progressMu sync.Mutex
	lastProgress := 0
	liveRes, err := live.Check(ctx, domain, hostList, live.Options{
		Progress: func(done, total int) {
			progressMu.Lock()
			defer progressMu.Unlock()
			if done <= lastProgress {
				return
			}
			lastProgress = done
			step := max(1, total/100)
			if done != 1 && done != total && done%step != 0 {
				return
			}
			pct := 50
			if total > 0 {
				pct += done * 45 / total
			}
			r.emit(id, "probing", pct, fmt.Sprintf("checked %d/%d hosts", done, total))
		},
		WildcardMatcher: wildcardMatcher,
		Resolvers:       scanOpts.DNSResolvers,
		NXDOMAINQuorum:  dns.DoHQuorum,
		ECHLookup:       dns.ECHAdvertised,
		ProbePorts:      scanOpts.ProbePorts,
		Deep:            scanOpts.Deep,
	})
	if err != nil {
		if ctx.Err() != nil {
			_ = r.Store.SetStoppedStage(id, StageProbing)
			_ = r.Store.SetStatus(id, StatusStopped, "stopped — partial live kept")
			return true, nil
		}
		return false, fmt.Errorf("live: %w", err)
	}

	hosts := append([]HostRow{}, kept...)
	for _, h := range liveRes.Hosts {
		hostRow := HostRow{
			Host:               h.Host,
			Status:             string(h.Status),
			IPs:                h.IPs,
			Code:               h.Code,
			Location:           h.Location,
			TLSValid:           h.TLSValid,
			Reason:             h.Reason,
			ElapsedMS:          h.ElapsedMS,
			TLSInfo:            h.TLSInfo,
			ECHAdvertised:      h.ECHAdvertised,
			ResponseHash:       h.ResponseHash,
			ContentLength:      h.ContentLength,
			CNAME:              h.CNAME,
			DNSRecords:         h.DNSRecords,
			OpenPorts:          h.OpenPorts,
			TechHints:          h.TechHints,
			TakeoverProvider:   h.TakeoverProvider,
			TakeoverClaimable:  h.TakeoverClaimable,
			TakeoverVulnerable: h.TakeoverVulnerable,
		}
		hosts = append(hosts, hostRow)
		r.publishJSONL(id, StreamEvent{
			Type:      "host_live",
			Timestamp: time.Now(),
			ScanID:    id,
			Domain:    domain,
			Data:      StreamHostLiveData{HostRow: hostRow},
		})
	}

	alive, dangling, dnsOnly, dead, noHTTP, notChecked := 0, 0, 0, 0, 0, 0
	for _, h := range hosts {
		switch h.Status {
		case "alive":
			alive++
		case "dangling":
			dangling++
		case "dns_only":
			dnsOnly++
		case "dead":
			dead++
		case "no_http":
			noHTTP++
		case "not_checked":
			notChecked++
		}
	}
	liveSummary := LiveSummary{Counts: map[string]int{
		"total":       len(hosts),
		"alive":       alive,
		"dangling":    dangling,
		"dns_only":    dnsOnly,
		"dead":        dead,
		"no_http":     noHTTP,
		"not_checked": notChecked,
	}}
	if len(liveRes.Warnings) > 0 {
		sc, _ := r.Store.GetScanSummary(id)
		existing := []string{}
		if sc != nil {
			existing = sc.Warnings
		}
		_ = r.Store.SetWarnings(id, mergeUniqueWarnings(existing, liveRes.Warnings))
	}
	if err := r.Store.SaveLive(id, liveSummary, hosts); err != nil {
		return false, err
	}
	// The live stage's passive findings — the security headers, cookies and edge vendor
	// observed on each probe response — persist with the scan. They were read from bytes
	// the probe already had, so this costs no requests.
	if rows := r.emitFindings(id, nil, liveRes.Findings); len(rows) > 0 {
		if err := r.Store.SaveFindings(id, rows); err != nil {
			r.emit(id, "probing", 96, fmt.Sprintf("signals: live findings unavailable (%v)", err))
		}
	}
	r.emit(id, "probing", 95, fmt.Sprintf("alive=%d dead=%d no_http=%d", alive, dead, noHTTP))

	if ctx.Err() != nil {
		_ = r.Store.SetStoppedStage(id, StageProbing)
		_ = r.Store.SetStatus(id, StatusStopped, "stopped — partial live kept")
		return true, nil
	}
	return false, nil
}

func buildSources(opts Options) ([]enum.Source, error) {
	sources := opts.Sources
	tools := opts.Tools
	if len(sources) == 0 && len(tools) == 0 {
		// The default set is the recommended one: sources that run, plus the
		// ones that find names nothing else finds. Everything else stays
		// selectable — a scan that wants crt.sh or amass can still ask.
		sources = append([]string{}, enum.RecommendedPassiveSources...)
		tools = append([]string{}, enum.RecommendedTools...)
	}
	// When brute is enabled, append DNS brute-force with the domain's own labels
	// injected so e.g. "kavayahcybersecurity" is always tried as a candidate word
	// when scanning "kavayahcybersecurity.in".
	if opts.Brute {
		sources = append(sources, "_brute:"+opts.Domain)
	}

	var out []enum.Source
	for _, name := range sources {
		// _brute:<domain> is an internal pseudo-source that injects the domain's own
		// labels into the wordlist before brute-forcing, so self-named subdomains like
		// kavayahcybersecurity.kavayahcybersecurity.in are always tried.
		if strings.HasPrefix(name, "_brute:") {
			domain := strings.TrimPrefix(name, "_brute:")
			out = append(out, enum.NewBruteSourceForDomain(domain))
			continue
		}
		// Clients label selectable sources differently: the dashboard's tool
		// registry, the built-in passive HTTP sources, and Kali apt tools can
		// all appear here. Route each name to whichever registry knows it
		// instead of rejecting names that only exist as tools.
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

// nucleiStageTimeout bounds the post-crawl nuclei pass. The default tag
// set matches thousands of community templates; against the 100-target
// cap that is hours of scanning, and an unbounded stage leaves a scan
// parked at 96% forever from the operator's point of view.
const nucleiStageTimeout = 15 * time.Minute

// apiPathPatterns are path patterns that indicate API/backend endpoints
// worth scanning even if they are unverified route candidates.
var apiPathPatterns = []string{
	"/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/admin", "/internal",
	"/auth", "/webhook", "/callback", "/oauth", "/sso", "/login",
	".json", ".xml", "/swagger", "/openapi", "/health", "/ready",
	"/metrics", "/debug", "/actuator", "/api-docs",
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

func (r *Runner) runNuclei(ctx context.Context, id string, urls []URLRow) error {
	// Load hosts to get tech hints and alive_restricted status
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

	// Extract unique alive URLs for nuclei scanning
	targetSet := make(map[string]bool)
	urlTechMap := make(map[string][]string)

	// Include verified URLs with status 200-399, 401, 403, 405, 500
	for _, u := range urls {
		if (u.StatusCode >= 200 && u.StatusCode < 400) ||
			u.StatusCode == 401 || u.StatusCode == 403 || u.StatusCode == 405 || u.StatusCode == 500 {
			targetSet[u.URL] = true
			urlTechMap[u.URL] = hostTechMap[u.Host]
		}
	}

	// Include plausible extracted JS routes (Kind=route) that look like API endpoints
	for _, u := range urls {
		if u.Kind == "route" && u.Unverified && isPlausibleAPIRoute(u.URL) {
			// Resolve relative routes to full URLs
			fullURL := u.URL
			if !strings.HasPrefix(fullURL, "http://") && !strings.HasPrefix(fullURL, "https://") {
				scheme := "https"
				if hostTechMap[u.Host] != nil {
					// Check if host has TLS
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

	// Include alive_restricted host roots (401/403) even if not in crawled URLs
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
	// The per-group tag set already carries the high-signal checks; adding
	// broad tags here (cve, vuln, exposure) put the pass back out of budget.
	opts.Tags = nil
	opts.Severities = nil
	opts.Concurrency = 10
	opts.RateLimit = 50
	// A hung path costs the whole timeout, and the stage is budgeted by the
	// clock: 10 seconds is long enough for a slow answer and short enough
	// that one hanging path does not eat a target's whole share.
	opts.Timeout = 10
	unlimitedScan := false
	if sc, gerr := r.Store.GetScanSummary(id); gerr == nil {
		unlimitedScan = sc.Options.Unlimited
		if sc.Options.Nuclei != nil {
			applyNucleiOverrides(&opts.Options, sc.Options.Nuclei)
		}
		// Run nuclei authenticated when the scan has an auth config, so
		// 401/403-gated targets are actually testable.
		if sc.Options.AuthConfig != nil {
			opts.Headers = append(opts.Headers, sc.Options.AuthConfig.HeaderPairs()...)
		}
	}
	if unlimitedScan {
		// MaxTargets <= 0 means no cap; the stage timeout is lifted below too.
		opts.MaxTargets = 0
	}
	opts.Silent = true
	opts.JSONL = true

	// A broad tag set against many targets can run for hours (the full
	// community template library matches thousands of templates per
	// target). Bound the stage so a scan always completes; whatever
	// nuclei streamed before the cutoff is still saved.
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

	// ScanSmart returns whatever earlier template groups produced before a cancellation,
	// so a non-nil result is persisted even when scanErr is set — a timed-out pass keeps
	// its partial rows. Only a nil result means the stage produced nothing at all.
	result, scanErr := nuclei.ScanSmart(nctx, smartTargets, opts)
	if result == nil {
		if scanErr != nil {
			return fmt.Errorf("nuclei scan: %w", scanErr)
		}
		return nil
	}
	if len(result.Errors) > 0 {
		// nuclei reports non-fatal problems (killed on timeout, bad
		// template output, non-zero exits) through Errors. Surface the
		// first few so a cut-short pass is visible instead of silent.
		shown := result.Errors
		if len(shown) > 3 {
			shown = shown[:3]
		}
		issuesMsg := fmt.Sprintf("nuclei: %d issue(s): %s", len(result.Errors), strings.Join(shown, " | "))
		r.emit(id, "nuclei", 98, issuesMsg)
		r.persistWarnings(id, issuesMsg)
	}

	// Convert results to platform types.
	//
	// One template can match many paths of one host — a WAF detection fired
	// on fourteen of them is one finding, not fourteen. The rows are keyed by
	// template and host, and the raw match count is kept beside them so the
	// report can say "1 finding, 14 matches".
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

	// Persist results — always save even when scanErr is set (partial results from timeout).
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
	// Emit JSONL events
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

// extractHost extracts the host from a URL string.
func extractHost(rawURL string) string {
	if strings.HasPrefix(rawURL, "http://") {
		rawURL = rawURL[7:]
	} else if strings.HasPrefix(rawURL, "https://") {
		rawURL = rawURL[8:]
	}
	if i := strings.Index(rawURL, "/"); i >= 0 {
		rawURL = rawURL[:i]
	}
	if i := strings.Index(rawURL, ":"); i >= 0 {
		rawURL = rawURL[:i]
	}
	return rawURL
}

// authDiffCoverageNote names what the differential replay did, or why it
// produced nothing.
//
// An empty Auth diff tab must not read as "no broken access control" when the
// stage never ran. This is the rule the nuclei pass already follows: a pass
// that says "0 results" is indistinguishable from one that finished and found
// nothing unless it says which.
func authDiffCoverageNote(c crawl.AuthDiffCoverage) string {
	switch {
	case !c.Enabled:
		return ""
	case c.Replayed > 0:
		// The crawl's own note carries the count and the coverage — unless the
		// second identity was an anonymous client, in which case the replay
		// tested for a missing check, not for one user reaching another's data.
		if c.SecondIdentity == crawl.AuthDiffIdentityUnauthenticated {
			return fmt.Sprintf("auth-differential replay: %d route(s) compared authenticated against an unauthenticated client — the two-real-roles comparison needs a second identity (crawl panel → Secondary / Low-Priv Auth), so broken access control between two real users is not covered", c.Replayed)
		}
		return ""
	case c.Candidates == 0:
		return "auth-differential replay: no verified route to replay — the route verifier confirmed no route, so there was nothing to compare"
	default:
		return fmt.Sprintf("auth-differential replay: %d verified route(s) were candidates and no comparison completed — the crawl ended before the stage, or every request failed", c.Candidates)
	}
}

package platform

import (
	"context"
	"fmt"
	"jsscan/internal/crawl"
	"jsscan/internal/enum"
	"jsscan/internal/nuclei"
	"jsscan/internal/secrets"
	"jsscan/internal/signals"
	"log"
	"strings"
	"time"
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

	seeds := inScopeAliveSeeds(sc.Hosts, sc.Domain)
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
	case StatusError:
		// Rows written by the Rust restart path before it learned to mark
		// them stopped. A real failure does not carry this prefix.
		if !strings.HasPrefix(sc.Error, "interrupted by server restart") {
			return fmt.Errorf("nothing to resume (status=%s)", sc.Status)
		}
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
			seeds := inScopeAliveSeeds(sc.Hosts, sc.Domain)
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

// crawlRun is indirected so the runner's crawl configuration can be asserted
// in a test without crawling anything.
var crawlRun = crawl.Crawl

// crawlModeLabel is what the crawl summary records. The crawl has one mode:
// unlimited, with every feature gate open.
const crawlModeLabel = "unlimited"

// nucleiAvailable is indirected so the "binary missing" branch can be exercised in
// tests without manipulating PATH.
var nucleiAvailable = nuclei.IsAvailable

// nucleiMissingMessage is the operator-facing text when the post-crawl vulnerability
// pass cannot run.
const nucleiMissingMessage = "nuclei binary not found — vulnerability scan skipped"

// maxWSProbes bounds the realtime handshake pass: one dial per discovered endpoint, so a
// page advertising hundreds of channels cannot turn into a flood.
const maxWSProbes = 100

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

const (
	// blastRankSource is a file a credential can live in: a bundle, a config,
	// a page.
	blastRankSource = 0
	// blastRankURList is a list of paths. It beats nothing.
	blastRankURList = 1
)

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
	seeds := inScopeAliveSeeds(sc.Hosts, sc.Domain)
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

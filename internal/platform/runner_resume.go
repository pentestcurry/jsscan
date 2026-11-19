package platform

import (
	"context"
	"fmt"
	"jsscan/internal/crawl"
	"jsscan/internal/enum"
	"log"
	"strings"
	"time"
)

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

	if err := r.Store.Evacuate(); err != nil {
		log.Printf("evacuate after scan %s: %v", id, err)
	}
}

// jsAppTechHints are the live probe's framework fingerprints: a host serving one
// of these stacks is where the JavaScript worth crawling lives.
var jsAppTechHints = map[string]bool{
	"react": true, "vue": true, "angular": true,
	"nextjs": true, "nodejs": true, "webpack": true,
}

// contentRichBodyBytes is the probe body size at which an alive host counts as
// having served a real document (HTML shell, app bundle entry, config) rather
// than an empty stub. It mirrors Rust's CONTENT_RICH_BODY_BYTES.
const contentRichBodyBytes = 512

// hostCrawlBoost is the crawl queue bias one probed host earns. A host that
// fingerprinted as a JS app or answered with a substantial body goes ahead of
// equal-URL-type peers; a host that answers every path with 401/403 or served
// an empty body goes last — it is still crawled (and still recorded), it just
// stops competing for the same budget as open app hosts.
func hostCrawlBoost(status string, hints []string, contentLength int64) int {
	boost := 0
	if status == "alive_restricted" {
		boost += 15
	}
	for _, hint := range hints {
		if jsAppTechHints[strings.ToLower(hint)] {
			boost -= 10
			break
		}
	}
	if status == "alive" {
		if contentLength >= contentRichBodyBytes {
			boost -= 5
		} else if contentLength == 0 {
			boost += 5
		}
	}
	return boost
}

func inScopeAliveSeeds(hosts []HostRow, domain string) []crawl.SeedHost {
	var out []crawl.SeedHost
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, h := range hosts {

		if (h.Status != "alive" && h.Status != "alive_restricted") || h.OutOfScope {
			continue
		}
		// Enumeration sources can still name hosts outside the scanned domain;
		// only names at or under it may seed the crawl.
		host := strings.ToLower(strings.TrimSpace(h.Host))
		if domain != "" && host != domain && !strings.HasSuffix(host, "."+domain) {
			continue
		}
		scheme := ""
		if h.TLSValid != nil {
			scheme = "https"
		} else if h.Code > 0 {
			scheme = "http"
		}
		out = append(out, crawl.SeedHost{Host: h.Host, Scheme: scheme, Boost: hostCrawlBoost(h.Status, h.TechHints, h.ContentLength)})
	}
	return out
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

// runRescan re-runs the pipeline against an existing scan, merging
// fresh enumeration, live, and crawl data into what is stored.
func (r *Runner) runRescan(ctx context.Context, id string, sc *Scan) (bool, error) {
	opts := sc.Options
	domain := strings.TrimSpace(strings.ToLower(sc.Domain))
	if domain == "" {
		return false, fmt.Errorf("domain is required")
	}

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

		drops := r.detectEnumSourceDrops(domain, id, enumRes)
		summary.SourceDrops = drops
		if sc.Enum != nil {
			mergeEnumCounts(&summary, sc.Enum)
		}
		merged, saveErr := r.Store.MergeEnum(id, summary, toNameRows(enumRes.Names))
		if saveErr != nil {
			return false, saveErr
		}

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

	if opts.AutoCrawl != nil && !*opts.AutoCrawl {
		r.emit(id, "done", 100, "rescan complete — crawl not started (auto-crawl off)")
		return false, nil
	}

	fresh, ferr := r.Store.GetScanSummary(id)
	if ferr != nil {
		return false, ferr
	}
	seeds := inScopeAliveSeeds(fresh.Hosts, fresh.Domain)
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

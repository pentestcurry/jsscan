package platform

import (
	"context"
	"fmt"
	"jsscan/internal/dns"
	"jsscan/internal/enum"
	"jsscan/internal/live"
	"strings"
	"sync"
	"time"
)

func (r *Runner) runLive(ctx context.Context, id, domain string, hostList []string, kept []HostRow, wildcardProfile *enum.WildcardProfile, autoPolicy bool) (bool, error) {
	_ = r.Store.SetStatus(id, StatusProbing, "")
	_ = r.Store.SetStoppedStage(id, StageProbing)

	hostList = withTargetHost(domain, hostList)

	// Scan options are read back from the store rather than captured at launch:
	// the operator's policy link and any probe tuning must win over the
	// launch-time snapshot on every path (start, seeded, rescan, resume). The
	// URI page may also toggle options while the scan runs.
	var scanOpts Options
	if sc, err := r.Store.GetScan(id); err == nil && sc != nil {
		scanOpts = sc.Options
	}

	hostList = r.applyPublishedScope(ctx, id, domain, hostList, scanOpts.PolicyURL, autoPolicy)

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

		if len(sc.Hosts) == 0 && len(sc.Names) > 0 {
			for _, n := range sc.Names {
				pending = append(pending, n.Name)
			}
		} else {
			return false, nil
		}
	}

	sc, err := r.Store.GetScanSummary(id)
	var wildcardProfile *enum.WildcardProfile
	if err == nil && sc.Enum != nil && sc.Enum.Wildcarded {

		wildcardProfile = nil
	}
	return r.runLive(ctx, id, domain, pending, kept, wildcardProfile, false)
}

package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"jsscan/internal/vdp"
)

// The published-scope step: every live stage derives the scan domain's
// authorisation record, turns it into machine-readable host scope
// (internal/vdp/scope.go) and excludes the discovered hosts the record does
// not cover before the first request goes out. Always on — it cannot be
// switched off; the only input it accepts is the operator's policy link
// (Options.PolicyURL), which names the governing document. Additive to
// whatever exclusions the operator set, and every application is recorded in
// the scan's warnings so it can be audited.
//
// What it can and cannot do: excluded hosts get zero requests from the stage
// (they are filtered out of the probe list and, because they are never
// probed, they produce no host rows); the scan's own domain is never excluded;
// and when nothing machine-readable can be derived the scan proceeds with the
// operator's exclusions only, carrying a note that says so.

// applyPublishedScope returns the subset of hostList the published scope keeps
// and persists the rest as exclusions. policyURL, when non-empty, is the
// operator's own policy link (Options.PolicyURL) — it governs the derivation.
// autoPolicy is true only on a fresh dashboard-started scan: the same record
// is then auto-drafted into the harness policy file before exclusions are
// classified. A policy file already loaded for this domain contributes its
// scope.out as additive exclusions (never its scope.in). Classification runs
// over every name the scan has discovered (hostList plus the stored enum
// names) so a resumed or partial stage still records the full exclusion set.
func (r *Runner) applyPublishedScope(ctx context.Context, id, domain string, hostList []string, policyURL string, autoPolicy bool) []string {
	rec, origin, err := r.scopeRecord(ctx, id, domain, policyURL)
	if err != nil {
		r.persistWarnings(id, fmt.Sprintf("published scope: authorisation lookup for %s failed (%v) — nothing excluded", domain, err))
		return hostList
	}
	if autoPolicy {
		r.autoDraftHarnessPolicy(id, domain, origin, rec)
	}
	scope := vdp.DeriveHostScope(rec, domain)
	// The policy file is the operator's boundary, not a second traffic
	// allowance: only its out list is applied, so this can only remove hosts.
	if added, policySource := r.applyHarnessPolicyOut(&scope, id, domain); added > 0 {
		r.persistWarnings(id, fmt.Sprintf(
			"harness policy: applied %d out-of-scope entr(ies) from %s to this scan's exclusions",
			added, policySource))
	}
	if scope.Empty() {
		if rec == nil {
			// No stored record, no lookup wiring and no policy file: leave the
			// scan untouched rather than guessing.
			return hostList
		}
		r.persistWarnings(id, fmt.Sprintf(
			"published scope: the authorisation record for %s carries no machine-readable host scope (%s, verdict %s) — nothing excluded",
			domain, origin, rec.Verdict()))
		return hostList
	}
	if rec == nil {
		origin = "stored harness policy"
	}

	all := append([]string{}, hostList...)
	if sc, serr := r.Store.GetScanSummary(id); serr == nil && sc != nil {
		for _, n := range sc.Names {
			all = append(all, n.Name)
		}
	}
	all = dedupeHosts(all)
	_, excluded := scope.ClassifyHosts(domain, all)
	if len(excluded) > 0 {
		existing, _ := r.Store.GetExclusions(id)
		if err := r.Store.SetExclusions(id, mergeUniqueHosts(existing, excluded)); err != nil {
			r.persistWarnings(id, fmt.Sprintf("published scope: saving exclusions failed (%v) — hosts may be probed this run", err))
			return hostList
		}
	}
	drop := make(map[string]struct{}, len(excluded))
	for _, h := range excluded {
		drop[strings.ToLower(h)] = struct{}{}
	}
	kept := make([]string, 0, len(hostList))
	for _, h := range hostList {
		if _, ok := drop[strings.ToLower(strings.TrimSpace(h))]; ok {
			continue
		}
		kept = append(kept, h)
	}
	r.persistWarnings(id, publishedScopeNote(scope, origin, len(all), len(excluded)))
	return kept
}

// scopeRecord loads the domain's authorisation record, stored first. A
// non-empty policyURL is the operator's own link: it is fetched fresh and
// stored on the record (Source "operator"), and that document alone governs —
// the automatic lookup is not consulted in that case. Otherwise a domain never
// looked up gets the bounded live lookup when the runner is wired for it (the
// serve process sets VDPHTTP/VDPDir); the lookup writes what it sees back to
// the store so the next scan is local.
func (r *Runner) scopeRecord(ctx context.Context, id, domain, policyURL string) (*vdp.Record, string, error) {
	var rec *vdp.Record
	body, _, fetchedAt, found, err := r.Store.GetVDPRecord(domain)
	if err != nil {
		return nil, "", err
	}
	if found {
		var stored vdp.Record
		if jerr := json.Unmarshal(body, &stored); jerr == nil {
			rec = &stored
		}
	}
	if policyURL != "" {
		if r.VDPHTTP == nil {
			return nil, "", fmt.Errorf("operator policy link %s cannot be fetched (no HTTP client wired)", policyURL)
		}
		return r.attachOperatorPage(ctx, id, domain, rec, policyURL), "operator link " + policyURL, nil
	}
	if rec != nil {
		origin := "stored record"
		if !fetchedAt.IsZero() {
			origin = "stored record from " + fetchedAt.UTC().Format("2006-01-02")
		}
		return rec, origin, nil
	}
	if r.VDPHTTP == nil && r.VDPDir == "" {
		return nil, "", nil
	}
	r.emit(id, "probing", 50, "published scope: looking up the authorisation record for "+domain)
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	rec = vdp.Lookup(lookupCtx, domain, vdp.LookupOptions{
		HTTP:     r.VDPHTTP,
		DumpsDir: r.VDPDir,
		Probe:    true,
	})
	if body, merr := json.Marshal(rec); merr == nil {
		_ = r.Store.SaveVDPRecord(domain, rec.Verdict(), rec.FetchedAt, body)
	}
	return rec, "live lookup", nil
}

// attachOperatorPage fetches the operator's policy link once, stores the
// document verbatim on the domain's record (Source "operator") and returns the
// updated record. The operator's latest link replaces earlier operator pages
// and any stored twin of the same URL; every other page stays as fetched
// evidence. A failed fetch is stored too — the record must show what the
// operator named and what came back.
func (r *Runner) attachOperatorPage(ctx context.Context, id, domain string, rec *vdp.Record, policyURL string) *vdp.Record {
	if rec == nil {
		rec = &vdp.Record{Domain: domain, FetchedAt: time.Now().UTC()}
	}
	r.emit(id, "probing", 50, "published scope: fetching the operator policy link")
	fctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	pp := vdp.FetchPolicyPage(fctx, r.VDPHTTP, policyURL)
	pp.Source = vdp.OperatorSource
	kept := make([]*vdp.PolicyPage, 0, len(rec.PolicyPages)+1)
	for _, old := range rec.PolicyPages {
		if old == nil || vdp.IsOperatorSource(old.Source) || old.URL == policyURL {
			continue
		}
		kept = append(kept, old)
	}
	rec.PolicyPages = append(kept, pp)
	switch {
	case pp.Status == http.StatusOK && strings.TrimSpace(pp.Raw) != "":
		rec.Note(fmt.Sprintf("operator policy link added at scan start: %s (HTTP %d)", policyURL, pp.Status))
	case pp.Status > 0:
		rec.Note(fmt.Sprintf("operator policy link %s could not be read: HTTP %d %s", policyURL, pp.Status, strings.TrimSpace(pp.Note)))
	default:
		rec.Note(fmt.Sprintf("operator policy link %s could not be fetched: %s", policyURL, strings.TrimSpace(pp.Note)))
	}
	if body, merr := json.Marshal(rec); merr == nil {
		_ = r.Store.SaveVDPRecord(domain, rec.Verdict(), rec.FetchedAt, body)
	}
	return rec
}

// publishedScopeNote is the audit line persisted with the scan.
func publishedScopeNote(scope vdp.HostScope, origin string, total, excluded int) string {
	in := patternPreview(scope.InPatterns, 3)
	switch {
	case excluded > 0 && in != "":
		return fmt.Sprintf("published scope (%s, %s): excluded %d of %d discovered host(s) outside the published in-scope set (%s) — no requests were sent to them",
			scope.Source, origin, excluded, total, in)
	case excluded > 0:
		return fmt.Sprintf("published scope (%s, %s): excluded %d of %d discovered host(s) named out of scope — no requests were sent to them",
			scope.Source, origin, excluded, total)
	case in != "":
		return fmt.Sprintf("published scope (%s, %s): all %d discovered host(s) fall inside the published in-scope set (%s)",
			scope.Source, origin, total, in)
	default:
		return fmt.Sprintf("published scope (%s, %s): only out-of-scope entries were found — nothing excluded", scope.Source, origin)
	}
}

// patternPreview joins the first n patterns for a note line.
func patternPreview(patterns []string, n int) string {
	if len(patterns) == 0 {
		return ""
	}
	if len(patterns) > n {
		return strings.Join(patterns[:n], ", ") + ", …"
	}
	return strings.Join(patterns, ", ")
}

// mergeUniqueHosts appends hosts not already present, normalised and in order.
func mergeUniqueHosts(existing, add []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(add))
	out := make([]string, 0, len(existing)+len(add))
	for _, list := range [][]string{existing, add} {
		for _, h := range list {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" {
				continue
			}
			if _, ok := seen[h]; ok {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	return out
}

// dedupeHosts normalises and dedupes a host list, preserving first-seen order.
func dedupeHosts(hosts []string) []string {
	return mergeUniqueHosts(nil, hosts)
}

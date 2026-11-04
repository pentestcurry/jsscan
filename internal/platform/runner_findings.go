package platform

import (
	"context"
	"fmt"
	"jsscan/internal/crawl"
	"jsscan/internal/secrets"
	"jsscan/internal/signals"
	"net/url"
	"strings"
	"time"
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

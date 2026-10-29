package platform

import (
	"fmt"
	"os"
	"strings"

	"jsscan/internal/harnesspolicy"
	"jsscan/internal/vdp"
)

// The harness policy auto-draft lives here rather than in the crawl: a fresh
// dashboard-started scan already performs the authorisation lookup for the
// published-scope exclusions, so the same record can seed the policy file
// before the first request. Pi does not have to be running for this — the
// scan is local and the draft is data until /jsscan-policy loads it.
//
// Safety:
//   - only a fresh live stage marked Options.AutoPolicy (the dashboard header,
//     never the Pi scan-start tool) calls the writer;
//   - the draft is read-only (allow_scan_start false);
//   - an existing policy for the same domain is never overwritten (operator
//     edits win); replacing a policy for another domain keeps it as .prev and
//     is recorded in the scan warnings;
//   - an unreadable/invalid existing file is never clobbered.

// autoDraftHarnessPolicy writes BuildAtStart for a fresh dashboard scan. It
// runs after the record lookup and before exclusions are classified, so the
// policy and the scan's exclusions share one boundary.
func (r *Runner) autoDraftHarnessPolicy(id, domain, origin string, rec *vdp.Record) {
	if r.PolicyPath == "" {
		return
	}
	r.policyMu.Lock()
	defer r.policyMu.Unlock()

	previous := ""
	if cur, err := os.ReadFile(r.PolicyPath); err == nil {
		p, perr := harnesspolicy.Parse(string(cur))
		if perr != nil {
			r.persistWarnings(id, fmt.Sprintf(
				"harness policy: existing %s is unreadable (%v) — not overwriting it; the scan continues",
				r.PolicyPath, perr))
			return
		}
		if strings.EqualFold(strings.TrimSpace(p.Domain), domain) {
			// Same target: the operator may have edited it, and an earlier
			// auto-draft already described this estate. Never overwrite it.
			return
		}
		previous = p.Domain
	} else if !os.IsNotExist(err) {
		r.persistWarnings(id, fmt.Sprintf(
			"harness policy: cannot read %s (%v) — no draft written", r.PolicyPath, err))
		return
	}

	prop := harnesspolicy.BuildAtStart(domain, rec)
	backup, err := harnesspolicy.Write(r.PolicyPath, prop.Text)
	if err != nil {
		r.persistWarnings(id, fmt.Sprintf(
			"harness policy: drafting %s failed (%v) — the scan continues", r.PolicyPath, err))
		return
	}
	out := 0
	for _, e := range prop.Entries {
		if e.Section == "out" {
			out++
		}
	}
	noun := "entry"
	if out != 1 {
		noun = "entries"
	}
	src := strings.TrimSpace(origin)
	if src == "" {
		if rec == nil {
			src = "estate defaults (no stored authorisation record)"
		} else {
			src = "the stored authorisation record"
		}
	}
	note := fmt.Sprintf(
		"harness policy: auto-drafted %s for %s from %s (%d out-of-scope %s); allow_scan_start stays false — review it, then /jsscan-policy in Pi loads it; the scan does not wait for Pi",
		r.PolicyPath, domain, src, out, noun)
	if previous != "" && backup != "" {
		note += fmt.Sprintf("; previous policy for %s kept at %s", previous, backup)
	}
	r.persistWarnings(id, note)
}

// applyHarnessPolicyOut adds a matching policy file's scope.out entries to the
// scan's exclusions. Only out entries are read: scope.in must never be used to
// keep a host the published record did not cover (the scan stays traffic-
// monotonic). A file for another domain, or one that does not validate, is not
// applied; the latter is recorded so an operator knows the boundary was skipped.
func (r *Runner) applyHarnessPolicyOut(scope *vdp.HostScope, id, domain string) (added int, source string) {
	if r.PolicyPath == "" {
		return 0, ""
	}
	b, err := os.ReadFile(r.PolicyPath)
	if os.IsNotExist(err) {
		return 0, ""
	}
	if err != nil {
		r.persistWarnings(id, fmt.Sprintf(
			"harness policy: cannot read %s (%v) — its scope.out was not applied", r.PolicyPath, err))
		return 0, ""
	}
	text := string(b)
	if err := harnesspolicy.Validate(text); err != nil {
		r.persistWarnings(id, fmt.Sprintf(
			"harness policy: %s does not validate (%v) — its scope.out was not applied", r.PolicyPath, err))
		return 0, ""
	}
	p, err := harnesspolicy.Parse(text)
	if err != nil {
		r.persistWarnings(id, fmt.Sprintf(
			"harness policy: %s could not be parsed (%v) — its scope.out was not applied", r.PolicyPath, err))
		return 0, ""
	}
	if !strings.EqualFold(strings.TrimSpace(p.Domain), domain) {
		return 0, ""
	}
	seen := make(map[string]struct{}, len(scope.OutPatterns)+len(p.Scope.Out))
	for _, v := range scope.OutPatterns {
		seen[strings.ToLower(strings.TrimSpace(v))] = struct{}{}
	}
	for _, raw := range p.Scope.Out {
		pat, ok := normalizePolicyOutPattern(raw)
		if !ok {
			continue
		}
		if _, dup := seen[pat]; dup {
			continue
		}
		seen[pat] = struct{}{}
		scope.OutPatterns = append(scope.OutPatterns, pat)
		added++
	}
	if added > 0 && scope.Source == "" {
		scope.Source = "harness policy"
	}
	return added, r.PolicyPath
}

// normalizePolicyOutPattern accepts only host-shaped exact/wildcard patterns;
// URLs, paths and list punctuation are ignored rather than guessed at.
func normalizePolicyOutPattern(raw string) (string, bool) {
	p := strings.ToLower(strings.TrimSpace(raw))
	p = strings.TrimSuffix(p, ".")
	if p == "" || strings.ContainsAny(p, ",;:()[]{}<>/\\ \t\"'") {
		return "", false
	}
	if strings.HasPrefix(p, "*.") {
		base := strings.TrimPrefix(p, "*.")
		if base == "" || strings.Contains(base, "*") || strings.ContainsAny(base, ",;:()[]{}<>/\\ \t\"'") {
			return "", false
		}
		return p, true
	}
	if strings.Contains(p, "*") {
		return "", false
	}
	return p, true
}

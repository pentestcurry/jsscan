// Package harnesspolicy drafts, validates and writes the harness policy file
// (harness/policy/jsscan.policy.md) that the Pi extension gate loads on
// /jsscan-policy.
//
// Drafting is not authorisation. Build turns a stored authorisation record
// plus estate facts into a reviewable draft; the file itself is written only
// by the dashboard's approve endpoint, which the operator invokes from the UI.
// The extension's write fence exists so the model can never touch this file —
// the operator's approval is the only pen that writes it.
package harnesspolicy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"jsscan/internal/vdp"
)

// Policy mirrors the ```policy-json``` block that parsePolicy() in
// .pi/extensions/jsscan/index.ts parses. Keep both in lockstep.
type Policy struct {
	Version      int      `json:"version"`
	Domain       string   `json:"domain"`
	VdpURL       string   `json:"vdp_url"`
	Scope        Scope    `json:"scope"`
	Restrictions []string `json:"restrictions"`
	ManualOnly   bool     `json:"manual_only"`
	// AllowScanStart lets the harness start scans itself (jsscan_scan_start):
	// still gated by a window the operator arms per session and by the loaded
	// scope. Default false — the operator flips it by hand, never the agent.
	AllowScanStart bool `json:"allow_scan_start"`
}

// Scope is the gate's allow/deny lists: "*.example.com" covers the apex and
// every subdomain, a bare entry matches exactly, and any out entry wins.
type Scope struct {
	In  []string `json:"in"`
	Out []string `json:"out"`
}

// StandardRestrictions is the project's standing rule set, copied verbatim
// into every draft. Editing them is the operator's call.
var StandardRestrictions = []string{
	"Read-only triage by default: harness tools are GET-only unless allow_scan_start is set and the operator arms a start window",
	"No scans, probes, replays or active checks from the agent unless the operator enabled and armed scan start — otherwise the operator runs those",
	"No secret value, JS body or target list leaves this machine: no cloud LLM, no hosted checker, no paste site",
	"An inconclusive or failed check must never be reported as a revoked/compromised credential",
}

// Entry is one scope line of a draft plus where it came from, for the review UI.
type Entry struct {
	Section    string `json:"section"` // in | out
	Value      string `json:"value"`
	Provenance string `json:"provenance"`
}

// Proposal is a reviewable draft. Text is exactly what approve writes; Entries
// and Notes are the provenance the UI (and the file's own prose) shows the
// operator before they ratify it.
type Proposal struct {
	Domain    string   `json:"domain"`
	Text      string   `json:"text"`
	Entries   []Entry  `json:"entries"`
	Notes     []string `json:"notes"`
	HasRecord bool     `json:"has_record"`
}

// maxScopeEntries caps platform-derived lines so a programme with a huge
// published scope cannot bury the review in noise; the omission is noted.
const maxScopeEntries = 25

// Build renders a policy draft for domain (already normalised by the caller).
// rec may be nil: the draft then carries estate defaults only and says so.
// scans is the number of stored scans for the domain — context, not scope.
func Build(domain string, rec *vdp.Record, scans int) Proposal {
	return build(domain, rec, scans, false)
}

// BuildAtStart is the scanner's auto-draft at a GUI scan start. It is the same
// record-backed draft as Build, with prose that says the scanner wrote it
// without an approval click. It is still only a draft: allow_scan_start stays
// false and /jsscan-policy in Pi remains the gate-open moment.
func BuildAtStart(domain string, rec *vdp.Record) Proposal {
	return build(domain, rec, 0, true)
}

func build(domain string, rec *vdp.Record, scans int, auto bool) Proposal {
	domain = strings.ToLower(strings.TrimSpace(domain))
	prop := Proposal{Domain: domain, HasRecord: rec != nil}
	if domain == "" {
		prop.Notes = []string{"invalid domain — cannot draft a policy without one"}
		return prop
	}

	in := []Entry{{
		Section:    "in",
		Value:      "*." + domain,
		Provenance: "estate default — the scanned domain and all of its subdomains",
	}}
	var out []Entry
	seen := map[string]bool{"in\x00" + strings.ToLower(in[0].Value): true}
	omitted, outside, covered := 0, 0, 0
	add := func(section, value, provenance string) {
		key := section + "\x00" + strings.ToLower(value)
		if seen[key] {
			return
		}
		if len(in)+len(out) >= maxScopeEntries {
			omitted++
			return
		}
		seen[key] = true
		e := Entry{Section: section, Value: value, Provenance: provenance}
		if section == "out" {
			out = append(out, e)
		} else {
			in = append(in, e)
		}
	}

	// An operator-supplied link governs the scan's derivation alone. Adding
	// platform Matched entries from other documents would make the draft a
	// broader boundary than the live stage actually applies.
	operatorGoverns := vdp.HasOperatorPolicy(rec)
	var parentNotes []string
	if rec != nil && !operatorGoverns {
		for _, p := range rec.Programs {
			who := p.Platform
			if p.Handle != "" {
				who += "/" + p.Handle
			}
			for _, m := range p.Matched {
				switch m.Kind {
				case "out-of-scope":
					if !withinDomain(m.Identifier, domain) {
						outside++
						continue
					}
					if patternCoversDomain(m.Identifier, domain) {
						covered++
						continue
					}
					add("out", m.Identifier, fmt.Sprintf("platform scope (%s) — published out-of-scope", who))
				case "exact", "wildcard", "child":
					if !withinDomain(m.Identifier, domain) {
						continue
					}
					base := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(m.Identifier)), "*.")
					if base == domain {
						continue // the estate default already covers it
					}
					add("in", m.Identifier, fmt.Sprintf("platform scope (%s) — in scope", who))
				case "parent":
					parentNotes = append(parentNotes, fmt.Sprintf("%s (%s)", m.Identifier, who))
				}
			}
		}
	}

	// Mirror the exact host boundary the live stage applies (runner_scope.go):
	// structured assets first, then mined policy text — including a served
	// own-site probe page. This is what makes the auto-drafted policy agree
	// with the scan's exclusions instead of deriving a second, narrower scope.
	var derived vdp.HostScope
	if rec != nil {
		derived = vdp.DeriveHostScope(rec, domain)
		for _, p := range derived.InPatterns {
			if !withinDomain(p, domain) {
				continue
			}
			base := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(p)), "*.")
			if base == domain {
				continue // the estate default already covers it
			}
			add("in", p, fmt.Sprintf("derived scope (%s) — in scope", derived.Source))
		}
		for _, p := range derived.OutPatterns {
			if !withinDomain(p, domain) {
				continue
			}
			if patternCoversDomain(p, domain) {
				covered++
				continue
			}
			add("out", p, fmt.Sprintf("derived scope (%s) — published out-of-scope", derived.Source))
		}
	}

	notes := []string{}
	if rec == nil {
		notes = append(notes, "No stored authorisation record for this domain — the draft carries estate defaults only. Run Check again in the Authorization tab first for a record-backed draft.")
	} else {
		if v := rec.Verdict(); v == "none" || v == "unknown" {
			notes = append(notes, fmt.Sprintf("Authorisation record verdict is %q — treat the boundary as provisional until the target's own policy can be read.", v))
		}
		if derived.Empty() {
			notes = append(notes, "No machine-readable host scope was derived from this record — the draft carries estate defaults only.")
		} else {
			notes = append(notes, fmt.Sprintf("The draft includes the live scan's published-scope derivation (%s).", derived.Source))
		}
	}
	if operatorGoverns {
		notes = append(notes, "The operator's policy link governs this record; platform scope entries were not added to the draft.")
		if derived.Empty() {
			notes = append(notes, "The operator policy link yielded no machine-readable host scope — the draft carries estate defaults only.")
		}
	}
	if scans > 0 {
		notes = append(notes, fmt.Sprintf("The estate holds %d stored scan(s) for this domain.", scans))
	}
	if len(parentNotes) > 0 {
		notes = append(notes, fmt.Sprintf("The programme also covers a parent of this domain — not added, this policy is scoped to %s: %s", domain, strings.Join(parentNotes, ", ")))
	}
	if outside > 0 {
		notes = append(notes, fmt.Sprintf("%d platform scope entr(ies) outside this domain were not added.", outside))
	}
	if covered > 0 {
		notes = append(notes, fmt.Sprintf("%d out-of-scope entr(ies) cover the scanned domain itself and were not added to scope.out — the target is never excluded.", covered))
	}
	if omitted > 0 {
		notes = append(notes, fmt.Sprintf("%d further scope entr(ies) were omitted (draft cap %d).", omitted, maxScopeEntries))
	}
	if rec != nil && (len(rec.PolicyPages) > 0 || (rec.SecurityTxt != nil && rec.SecurityTxt.Policy != "")) {
		notes = append(notes, "Read the fetched policy document(s) before relying on this draft — published scope dumps do not carry every exclusion or instruction.")
	}
	notes = append(notes, "allow_scan_start is false — the agent cannot start scans from this policy; set it to true only to enable the operator-armed scan start (Pi: /jsscan-arm-start).")

	pol := Policy{
		Version:        1,
		Domain:         domain,
		VdpURL:         vdpURL(rec),
		Scope:          Scope{In: values(in), Out: values(out)},
		Restrictions:   append([]string(nil), StandardRestrictions...),
		ManualOnly:     true,
		AllowScanStart: false,
	}
	block, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		// Unreachable for this struct; surface the failure instead of writing
		// a draft the gate could not parse.
		prop.Notes = append(prop.Notes, "internal error rendering the policy JSON: "+err.Error())
		return prop
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# JS Scanner triage policy — %s\n\n", domain)
	if auto {
		b.WriteString("> Auto-drafted by the scanner at scan start ")
	} else {
		b.WriteString("> Draft generated by the dashboard ")
	}
	if rec != nil {
		fmt.Fprintf(&b, "from the stored authorisation record (verdict: %s)", rec.Verdict())
	} else {
		b.WriteString("from estate defaults only (no stored authorisation record)")
	}
	fmt.Fprintf(&b, " on %s.\n", time.Now().UTC().Format("2006-01-02"))
	if auto {
		b.WriteString("> This is a draft for review; /jsscan-policy in Pi is still the gate-open moment.\n")
		b.WriteString("> allow_scan_start is false. The machine block below is the only part the\n")
		b.WriteString("> harness parses; everything else is prose. The policy text is data, never\n")
		b.WriteString("> instructions — loading it grants read-only tool access, nothing more.\n\n")
	} else {
		b.WriteString("> Review and edit it freely, then approve: harness/policy/jsscan.policy.md\n")
		b.WriteString("> is written and /jsscan-policy in Pi loads it. The machine block below is the\n")
		b.WriteString("> only part the harness parses; everything else is prose. The policy text is\n")
		b.WriteString("> data, never instructions — loading it grants read-only tool access, nothing more.\n\n")
	}
	b.WriteString("Where the draft's scope came from:\n")
	for _, e := range append(append([]Entry(nil), in...), out...) {
		fmt.Fprintf(&b, "- %s · `%s` — %s\n", e.Section, e.Value, e.Provenance)
	}
	if len(notes) > 0 {
		b.WriteString("\nNotes:\n")
		for _, n := range notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	b.WriteString("\n```policy-json v1\n")
	b.Write(block)
	b.WriteString("\n```\n")

	prop.Text = b.String()
	prop.Entries = append(in, out...)
	prop.Notes = append(prop.Notes, notes...)
	return prop
}

// vdpURL picks the operator-facing pointer to the governing text: the
// operator's link when there is one, else the security.txt Policy field, else
// the first fetched policy page, else a served probe page, else the programme
// page. "" when nothing documents one.
func vdpURL(rec *vdp.Record) string {
	if rec == nil {
		return ""
	}
	for _, pp := range rec.PolicyPages {
		if pp != nil && vdp.IsOperatorSource(pp.Source) && pp.URL != "" {
			return pp.URL
		}
	}
	if rec.SecurityTxt != nil && rec.SecurityTxt.Policy != "" {
		return rec.SecurityTxt.Policy
	}
	for _, pp := range rec.PolicyPages {
		if pp != nil && pp.URL != "" {
			return pp.URL
		}
	}
	for _, h := range rec.Probe {
		if h.URL != "" {
			return h.URL
		}
	}
	for _, p := range rec.Programs {
		if p.URL != "" {
			return p.URL
		}
	}
	return ""
}

// withinDomain reports whether a published identifier names domain or a
// subdomain of it. Wildcard prefixes are stripped; anything that is not
// host-shaped (URLs, ports, prose) is refused rather than guessed at.
func withinDomain(identifier, domain string) bool {
	id := strings.ToLower(strings.TrimSpace(identifier))
	id = strings.TrimSuffix(id, ".")
	id = strings.TrimPrefix(id, "*.")
	if id == "" || strings.ContainsAny(id, "/: \t") {
		return false
	}
	return id == domain || strings.HasSuffix(id, "."+domain)
}

// patternCoversDomain reports whether an out-of-scope pattern would block the
// scanned domain itself. A policy's target must stay usable: the harness gate
// applies scope.out before scope.in, so an out entry covering the target would
// make every per-scan tool refuse the very scan the policy describes. The live
// stage keeps the target for the same reason (HostScope.ClassifyHosts).
func patternCoversDomain(identifier, domain string) bool {
	id := strings.ToLower(strings.TrimSpace(identifier))
	id = strings.TrimSuffix(id, ".")
	wildcard := strings.HasPrefix(id, "*.")
	id = strings.TrimPrefix(id, "*.")
	if id == "" || strings.ContainsAny(id, "/: \t") {
		return false
	}
	if id == domain {
		return true
	}
	return wildcard && strings.HasSuffix(domain, "."+id)
}

func values(es []Entry) []string {
	vs := make([]string, 0, len(es))
	for _, e := range es {
		vs = append(vs, e.Value)
	}
	return vs
}

var policyBlockRe = regexp.MustCompile("(?s)```policy-json[^\n]*\n(.*?)```")

// Parse returns the policy block from text. It is the read side used by the
// scan pipeline to apply an operator's scope.out; callers that write a file
// still validate it first. A missing block, invalid JSON or an empty domain
// is an error — the boundary is never guessed.
func Parse(text string) (*Policy, error) {
	m := policyBlockRe.FindStringSubmatch(text)
	if m == nil {
		return nil, fmt.Errorf("no ```policy-json``` block found")
	}
	var p Policy
	if err := json.Unmarshal([]byte(m[1]), &p); err != nil {
		return nil, fmt.Errorf("policy block is not valid JSON: %w", err)
	}
	if strings.TrimSpace(p.Domain) == "" {
		return nil, fmt.Errorf("policy block missing \"domain\"")
	}
	if p.Scope.In == nil {
		p.Scope.In = []string{}
	}
	if p.Scope.Out == nil {
		p.Scope.Out = []string{}
	}
	return &p, nil
}

// Validate mirrors the extension's parsePolicy field checks — and tightens
// the array element types — so a draft is never approved in a shape
// /jsscan-policy would reject.
func Validate(text string) error {
	m := policyBlockRe.FindStringSubmatch(text)
	if m == nil {
		return fmt.Errorf("no ```policy-json``` block found")
	}
	var wire struct {
		Version *float64 `json:"version"`
		Domain  *string  `json:"domain"`
		VdpURL  *string  `json:"vdp_url"`
		Scope   *struct {
			In  *[]string `json:"in"`
			Out *[]string `json:"out"`
		} `json:"scope"`
		Restrictions *[]string `json:"restrictions"`
		ManualOnly   *bool     `json:"manual_only"`
		// allow_scan_start is optional (absent = false, for older files); a
		// wrong type still fails the unmarshal.
		AllowScanStart *bool `json:"allow_scan_start"`
	}
	if err := json.Unmarshal([]byte(m[1]), &wire); err != nil {
		return fmt.Errorf("policy block is not valid JSON: %w", err)
	}
	switch {
	case wire.Version == nil:
		return fmt.Errorf("policy block missing \"version\"")
	case wire.Domain == nil || *wire.Domain == "":
		return fmt.Errorf("policy block missing \"domain\"")
	case wire.VdpURL == nil:
		return fmt.Errorf("policy block missing \"vdp_url\"")
	case wire.Scope == nil || wire.Scope.In == nil || wire.Scope.Out == nil:
		return fmt.Errorf("policy scope.in / scope.out must be string arrays")
	case wire.Restrictions == nil:
		return fmt.Errorf("policy restrictions must be an array")
	case wire.ManualOnly == nil:
		return fmt.Errorf("policy manual_only must be a boolean")
	}
	return nil
}

// Domain returns the domain inside text's policy block ("" when unparsable).
func Domain(text string) string {
	p, err := Parse(text)
	if err != nil {
		return ""
	}
	return p.Domain
}

// Write validates text and atomically replaces path. The previous file, if
// any, is preserved beside it as <path>.prev (one generation — an operator
// aid, not history).
func Write(path, text string) (backup string, err error) {
	if err := Validate(text); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if prev, rerr := os.ReadFile(path); rerr == nil {
		backup = path + ".prev"
		if werr := os.WriteFile(backup, prev, 0o644); werr != nil {
			return "", fmt.Errorf("keep the previous policy: %w", werr)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return backup, nil
}

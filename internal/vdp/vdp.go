// Package vdp discovers the bug-bounty / vulnerability-disclosure programme
// behind a domain, so a scan can be aimed by the policy its operator is
// actually bound by instead of by inference.
//
// Three layers, public sources only:
//
//  1. The target's own security.txt (RFC 9116) — fetched from the target and
//     parsed for Policy/Contact/Expires/Canonical. The policy page it names is
//     fetched and stored verbatim.
//  2. The hourly platform scope dumps (HackerOne, Bugcrowd, Intigriti,
//     YesWeHack) published at github.com/arkadiyt/bounty-targets-data, plus
//     disclose.io's diodb registry (github.com/disclose/diodb) — downloaded
//     once, cached locally, filtered for the domain.
//  3. A bounded own-site probe (fixed path list, robots-respecting) that runs
//     only when the first two layers came up empty.
//
// Everything discovered is stored verbatim: the record is evidence of the
// authorisation a scan ran under. Fetched text is data, never instructions —
// the harness may quote and summarise it, and nothing in it can widen access.
package vdp

import (
	"net/http"
	"time"
)

// Asset is one scope entry inside a programme. EligibleForBounty is nil when
// the platform does not publish the flag — nil is "unknown", not "no".
type Asset struct {
	Identifier        string `json:"identifier"`
	Type              string `json:"type,omitempty"`
	EligibleForBounty *bool  `json:"eligible_for_bounty,omitempty"`
	Instruction       string `json:"instruction,omitempty"`
}

// Program is one bug-bounty / VDP programme that covers the domain.
type Program struct {
	Platform       string    `json:"platform"` // hackerone | bugcrowd | intigriti | yeswehack | disclose.io
	Handle         string    `json:"handle"`
	Name           string    `json:"name,omitempty"`
	URL            string    `json:"url"`
	OffersBounties bool      `json:"offers_bounties"`
	State          string    `json:"state,omitempty"` // platform-specific: open / paused / disabled / policy-dead
	InScope        []Asset   `json:"in_scope,omitempty"`
	OutOfScope     []Asset   `json:"out_of_scope,omitempty"`
	Assoc          []Assoc   `json:"assoc,omitempty"`
	Matched        []Matched `json:"matched,omitempty"`
}

// Assoc is a domain association that is not scope: the security.txt that
// registers a registry entry, the host a policy page lives on, a
// domain-shaped programme name. Discovery-only evidence — never presented as
// in-scope coverage.
type Assoc struct {
	Kind  string `json:"kind"`  // securitytxt | policy-host | name
	Value string `json:"value"` // the raw URL or name as published
}

// Matched is one scope entry or association that relates to the queried
// domain. Scope kinds: exact | wildcard | parent | child | out-of-scope.
// Association kinds (scope-less registries such as disclose.io): securitytxt |
// policy-host | name. "parent" means the domain is a subdomain of a bare
// in-scope entry; "child" means the entry itself is a subdomain of the queried
// domain — neither claims the whole domain is covered, and the stored
// identifier is always the exact published text so a human can judge.
type Matched struct {
	Identifier string `json:"identifier"`
	Kind       string `json:"kind"`
}

// InScopeMatch reports whether any matched entry is an in-scope relation.
func (p Program) InScopeMatch() bool {
	for _, m := range p.Matched {
		if m.Kind != "out-of-scope" {
			return true
		}
	}
	return false
}

// SecurityTxt is a parsed RFC 9116 file; Raw is kept verbatim.
type SecurityTxt struct {
	SourceURL string   `json:"source_url"`
	Raw       string   `json:"raw"`
	Policy    string   `json:"policy,omitempty"`
	Contacts  []string `json:"contacts,omitempty"`
	Expires   string   `json:"expires,omitempty"`
	Canonical string   `json:"canonical,omitempty"`
}

// Usable reports whether the parse found at least one known field. A page
// served at the security.txt locations that yields nothing familiar is treated
// as "not a security.txt". Safe on a nil receiver.
func (s *SecurityTxt) Usable() bool {
	return s != nil && (s.Policy != "" || len(s.Contacts) > 0 || s.Expires != "" || s.Canonical != "")
}

// PolicyPage is the policy document named by the security.txt Policy field,
// a registry entry (disclose.io policy_url) or a platform programme page.
type PolicyPage struct {
	URL         string    `json:"url"`
	Source      string    `json:"source,omitempty"` // what named it: security.txt | disclose.io | hackerone | …
	Status      int       `json:"status"`
	ContentType string    `json:"content_type,omitempty"`
	Raw         string    `json:"raw,omitempty"`
	FetchedAt   time.Time `json:"fetched_at"`
	Note        string    `json:"note,omitempty"` // e.g. "refused by the site (403)"
}

// Record is everything discovered for one domain at one point in time.
type Record struct {
	Domain      string       `json:"domain"`
	FetchedAt   time.Time    `json:"fetched_at"`
	SecurityTxt *SecurityTxt `json:"security_txt,omitempty"`
	// SecurityTxtError is set only when every security.txt candidate failed at
	// the transport level — the own layer is then unchecked, not absent.
	SecurityTxtError string          `json:"security_txt_error,omitempty"`
	Programs         []Program       `json:"programs,omitempty"`
	PolicyPages      []*PolicyPage   `json:"policy_pages,omitempty"`
	Probe            []PathHit       `json:"probe,omitempty"`
	Datasets         []DatasetStatus `json:"datasets,omitempty"`
	Notes            []string        `json:"notes,omitempty"`
}

// Note appends one human-readable discovery note.
func (r *Record) Note(s string) {
	if r == nil || s == "" {
		return
	}
	r.Notes = append(r.Notes, s)
}

// NormalizeDomain reduces a user-supplied domain (URL, host:port, mixed case)
// to the form Lookup and the record store key on.
func NormalizeDomain(s string) string { return normalizeHost(s) }

// Verdict summarises the discovery so a caller can phrase the outcome without
// re-deriving it: "platform" (an in-scope platform/registry match), "own"
// (the target publishes its own policy), "none" (every layer read, nothing
// found) or "unknown" (a layer could not be read — never report that as
// "none").
func (r *Record) Verdict() string {
	if r == nil {
		return "unknown"
	}
	for _, p := range r.Programs {
		if p.InScopeMatch() {
			return "platform"
		}
	}
	if r.ownEvidence() {
		return "own"
	}
	if r.SecurityTxtError == "" && r.platformLayerChecked() {
		return "none"
	}
	return "unknown"
}

// ownEvidence reports whether the target's own disclosure was actually read
// (a usable security.txt, a policy document served with a body, or a served
// probe page).
func (r *Record) ownEvidence() bool {
	if r.SecurityTxt.Usable() {
		return true
	}
	for _, pp := range r.PolicyPages {
		if pp.Status == http.StatusOK && pp.Raw != "" {
			return true
		}
	}
	for _, h := range r.Probe {
		if h.Status == http.StatusOK {
			return true
		}
	}
	return false
}

// platformLayerChecked reports whether at least one cached dump was readable;
// with none of them the platform layer was not checked, so absence of matches
// proves nothing.
func (r *Record) platformLayerChecked() bool {
	for _, s := range r.Datasets {
		if s.Bytes > 0 {
			return true
		}
	}
	return false
}

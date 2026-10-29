package vdp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Datasets are the hourly scope dumps the matcher reads (arkadiyt/bounty-
// targets-data — public dumps of platform scopes). File is the cache name
// inside the dumps directory; URL is the origin.
type Dataset struct {
	Platform string
	File     string
	URL      string
}

// Datasets is the fixed source list. Adding a platform means adding a parser
// in parsePlatform alongside its entry here. disclose.io's diodb is a registry
// of VDP/BBP policies (own-site programmes included) rather than a scope dump:
// it matches by association hosts, not by scope lists.
var Datasets = []Dataset{
	{"hackerone", "hackerone_data.json", "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json"},
	{"bugcrowd", "bugcrowd_data.json", "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json"},
	{"intigriti", "intigriti_data.json", "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/intigriti_data.json"},
	{"yeswehack", "yeswehack_data.json", "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/yeswehack_data.json"},
	{"disclose.io", "diodb_program_list.json", "https://raw.githubusercontent.com/disclose/diodb/master/program-list.json"},
}

// maxDumpBytes bounds one download; the largest dump (HackerOne) is ~19 MB.
const maxDumpBytes = 64 << 20

// DatasetStatus reports the age and health of one cached dump. It travels with
// the record so nobody mistakes a stale scope list for today's.
type DatasetStatus struct {
	Platform string    `json:"platform"`
	File     string    `json:"file"`
	ModTime  time.Time `json:"mod_time"`
	Bytes    int64     `json:"bytes"`
	Error    string    `json:"error,omitempty"`
}

// EnsureDumps downloads any dump that is missing or older than ttl into dir.
// Writes go through a temp file + rename so an interrupted refresh cannot
// leave a torn cache. A failed refresh falls back to the stale file and
// records the failure per platform; it never stops the other platforms.
func EnsureDumps(ctx context.Context, hc *http.Client, dir string, ttl time.Duration) ([]DatasetStatus, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var out []DatasetStatus
	for _, d := range Datasets {
		path := filepath.Join(dir, d.File)
		st := DatasetStatus{Platform: d.Platform, File: path}
		if fi, err := os.Stat(path); err == nil && time.Since(fi.ModTime()) < ttl {
			st.ModTime, st.Bytes = fi.ModTime(), fi.Size()
			out = append(out, st)
			continue
		}
		if err := downloadFile(ctx, hc, d.URL, path); err != nil {
			if fi, ferr := os.Stat(path); ferr == nil {
				st.ModTime, st.Bytes = fi.ModTime(), fi.Size()
				st.Error = "refresh failed, using cached copy: " + err.Error()
			} else {
				st.Error = err.Error()
			}
			out = append(out, st)
			continue
		}
		if fi, err := os.Stat(path); err == nil {
			st.ModTime, st.Bytes = fi.ModTime(), fi.Size()
		} else {
			st.Error = err.Error()
		}
		out = append(out, st)
	}
	return out, nil
}

func downloadFile(ctx context.Context, hc *http.Client, url, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(resp.Body, maxDumpBytes)); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// LoadMatches reads every cached dump in dir and returns the programmes whose
// scope relates to domain, together with each dump's age status. An unreadable
// or unparseable dump is reported per file, never fatally — partial discovery
// beats no discovery, and the status makes the gap visible.
func LoadMatches(dir, domain string) ([]Program, []DatasetStatus) {
	domain = normalizeHost(domain)
	var programs []Program
	status := make([]DatasetStatus, 0, len(Datasets))
	for _, d := range Datasets {
		path := filepath.Join(dir, d.File)
		st := DatasetStatus{Platform: d.Platform, File: path}
		fi, err := os.Stat(path)
		if err != nil {
			st.Error = "not downloaded"
			status = append(status, st)
			continue
		}
		st.ModTime, st.Bytes = fi.ModTime(), fi.Size()
		raw, err := os.ReadFile(path)
		if err != nil {
			st.Error = err.Error()
			status = append(status, st)
			continue
		}
		ps, err := parsePlatform(d.Platform, raw)
		if err != nil {
			st.Error = err.Error()
			status = append(status, st)
			continue
		}
		for _, p := range ps {
			if m := matchProgram(domain, p); len(m) > 0 {
				p.Matched = m
				programs = append(programs, p)
			}
		}
		status = append(status, st)
	}
	return programs, status
}

// matchProgram returns the scope entries of p that relate to domain, in-scope
// entries first with their relation kind and out-of-scope entries flagged.
// An out-of-scope match is deliberately kept — "explicitly excluded by this
// programme" is authorisation-relevant information.
func matchProgram(domain string, p Program) []Matched {
	if domain == "" {
		return nil
	}
	var out []Matched
	seen := map[string]bool{}
	add := func(ident, kind string) {
		key := ident + "\x00" + kind
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Matched{Identifier: ident, Kind: kind})
	}
	for _, a := range p.InScope {
		if kind := bestRelate(domain, assetHostTokens(a.Identifier)); kind != "" {
			add(a.Identifier, kind)
		}
	}
	for _, a := range p.OutOfScope {
		if kind := bestRelate(domain, assetHostTokens(a.Identifier)); kind != "" {
			add(a.Identifier, "out-of-scope")
		}
	}
	for _, a := range p.Assoc {
		if assocRelates(domain, a) {
			add(a.Value, a.Kind)
		}
	}
	return out
}

// assocRelates reports whether an association value (URL or name) points at
// the queried domain. Association kinds are leads, not scope claims — the UI
// and the agent must present them as "this looks like your programme", not as
// coverage.
func assocRelates(domain string, a Assoc) bool {
	host := normalizeHost(a.Value)
	if a.Kind == "name" {
		return host != "" && host == domain
	}
	return bestRelate(domain, []string{host}) != ""
}

// relateRank orders relation strength when an identifier yields several hosts.
var relateRank = map[string]int{"exact": 4, "wildcard": 3, "parent": 2, "child": 1}

// bestRelate returns the strongest relation across candidate hosts.
func bestRelate(domain string, hosts []string) string {
	best := ""
	for _, h := range hosts {
		if k := relate(domain, h); relateRank[k] > relateRank[best] {
			best = k
		}
	}
	return best
}

// assetHostTokens splits a scope identifier into comparable host tokens. Real
// dumps carry entries like "arlo.com (subdomains impacting …)",
// "intercomassets.com / *.intercomcdn.com" or "bugcrowd.com/auth/*", where the
// host is a substring — each token that looks like a host is a candidate. The
// stored identifier always stays intact; this is comparison-only.
func assetHostTokens(ident string) []string {
	s := strings.ToLower(ident)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	var out []string
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '/' || r == ' ' || r == '\t' || r == ',' || r == ';'
	}) {
		if h := trimHostToken(tok); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// trimHostToken normalises one candidate token, rejecting anything that is not
// host-shaped (prose, path segments, a bare "*").
func trimHostToken(tok string) string {
	tok = strings.Trim(tok, "()[]<>\"'")
	if i := strings.LastIndex(tok, ":"); i >= 0 && allDigits(tok[i+1:]) {
		tok = tok[:i]
	}
	tok = strings.TrimSuffix(tok, ".")
	if tok == "" || tok == "*" {
		return ""
	}
	if strings.HasPrefix(tok, "*.") {
		if !strings.Contains(tok[2:], ".") {
			return ""
		}
		return tok
	}
	if !strings.Contains(tok, ".") {
		return ""
	}
	return tok
}

// relate classifies how a normalised scope host relates to the queried domain.
// It never guesses: a prose entry or a bare label relates to nothing.
func relate(domain, host string) string {
	if domain == "" || host == "" {
		return ""
	}
	if strings.HasPrefix(host, "*.") {
		suffix := host[2:]
		if !strings.Contains(suffix, ".") {
			return ""
		}
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return "wildcard"
		}
		return ""
	}
	if host == domain {
		return "exact"
	}
	if !strings.Contains(host, ".") {
		return ""
	}
	if strings.HasSuffix(domain, "."+host) {
		return "parent"
	}
	if strings.HasSuffix(host, "."+domain) {
		return "child"
	}
	return ""
}

// normalizeHost reduces an asset identifier or domain to a comparable host
// pattern: lowercase, no scheme, no path/query/fragment, no port, no trailing
// dot. A leading "*." is preserved. The stored identifier is never rewritten —
// this is comparison-only.
func normalizeHost(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && allDigits(s[i+1:]) {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")
	return s
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ── platform parsers ─────────────────────────────────────────────────────────
// Shapes follow the real dumps (verified 2026-10-19 against the live files).

type h1Asset struct {
	AssetIdentifier       string `json:"asset_identifier"`
	AssetType             string `json:"asset_type"`
	EligibleForBounty     bool   `json:"eligible_for_bounty"`
	EligibleForSubmission bool   `json:"eligible_for_submission"`
	Instruction           string `json:"instruction"`
}

type h1Entry struct {
	Handle          string `json:"handle"`
	Name            string `json:"name"`
	URL             string `json:"url"`
	OffersBounties  bool   `json:"offers_bounties"`
	SubmissionState string `json:"submission_state"`
	Targets         struct {
		InScope    []h1Asset `json:"in_scope"`
		OutOfScope []h1Asset `json:"out_of_scope"`
	} `json:"targets"`
}

type bcAsset struct {
	Type   string `json:"type"`
	Target string `json:"target"`
	URI    string `json:"uri"`
	Name   string `json:"name"`
}

type bcEntry struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	MaxPayout any    `json:"max_payout"`
	Targets   struct {
		InScope    []bcAsset `json:"in_scope"`
		OutOfScope []bcAsset `json:"out_of_scope"`
	} `json:"targets"`
}

type inAsset struct {
	Type        string `json:"type"`
	Endpoint    string `json:"endpoint"`
	Description string `json:"description"`
}

type inEntry struct {
	Handle        string `json:"handle"`
	CompanyHandle string `json:"company_handle"`
	Name          string `json:"name"`
	URL           string `json:"url"`
	Status        string `json:"status"`
	MinBounty     any    `json:"min_bounty"`
	MaxBounty     any    `json:"max_bounty"`
	Targets       struct {
		InScope    []inAsset `json:"in_scope"`
		OutOfScope []inAsset `json:"out_of_scope"`
	} `json:"targets"`
}

type ywhAsset struct {
	Target string `json:"target"`
	Type   string `json:"type"`
}

type ywhEntry struct {
	ID        any    `json:"id"`
	Name      string `json:"name"`
	Disabled  bool   `json:"disabled"`
	MinBounty any    `json:"min_bounty"`
	MaxBounty any    `json:"max_bounty"`
	Targets   struct {
		InScope    []ywhAsset `json:"in_scope"`
		OutOfScope []ywhAsset `json:"out_of_scope"`
	} `json:"targets"`
}

type diodbEntry struct {
	ProgramName      string `json:"program_name"`
	PolicyURL        string `json:"policy_url"`
	PolicyURLStatus  string `json:"policy_url_status"`
	OffersBounty     string `json:"offers_bounty"`
	SecurityTxtURL   string `json:"securitytxt_url"`
	ContactEmail     string `json:"contact_email"`
	ContactURL       string `json:"contact_url"`
	SafeHarbor       string `json:"safe_harbor"`
	PublicDisclosure string `json:"public_disclosure"`
}

// parsePlatform converts one raw dump into normalised programmes.
func parsePlatform(platform string, raw []byte) ([]Program, error) {
	switch platform {
	case "hackerone":
		var entries []h1Entry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, err
		}
		out := make([]Program, 0, len(entries))
		for _, e := range entries {
			p := Program{
				Platform: "hackerone", Handle: e.Handle, Name: e.Name, URL: e.URL,
				OffersBounties: e.OffersBounties, State: e.SubmissionState,
			}
			for _, a := range e.Targets.InScope {
				elig := a.EligibleForBounty
				p.InScope = append(p.InScope, Asset{Identifier: a.AssetIdentifier, Type: a.AssetType, EligibleForBounty: &elig, Instruction: a.Instruction})
			}
			for _, a := range e.Targets.OutOfScope {
				elig := a.EligibleForBounty
				p.OutOfScope = append(p.OutOfScope, Asset{Identifier: a.AssetIdentifier, Type: a.AssetType, EligibleForBounty: &elig, Instruction: a.Instruction})
			}
			out = append(out, p)
		}
		return out, nil

	case "bugcrowd":
		var entries []bcEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, err
		}
		out := make([]Program, 0, len(entries))
		for _, e := range entries {
			p := Program{Platform: "bugcrowd", Name: e.Name, URL: e.URL, OffersBounties: bountiful(e.MaxPayout)}
			for _, a := range e.Targets.InScope {
				id := a.URI
				if id == "" {
					id = a.Target
				}
				p.InScope = append(p.InScope, Asset{Identifier: id, Type: a.Type, Instruction: a.Name})
			}
			for _, a := range e.Targets.OutOfScope {
				id := a.URI
				if id == "" {
					id = a.Target
				}
				p.OutOfScope = append(p.OutOfScope, Asset{Identifier: id, Type: a.Type, Instruction: a.Name})
			}
			out = append(out, p)
		}
		return out, nil

	case "intigriti":
		var entries []inEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, err
		}
		out := make([]Program, 0, len(entries))
		for _, e := range entries {
			handle := e.Handle
			if handle == "" {
				handle = e.CompanyHandle
			}
			p := Program{
				Platform: "intigriti", Handle: handle, Name: e.Name, URL: e.URL,
				OffersBounties: bountiful(e.MaxBounty), State: e.Status,
			}
			for _, a := range e.Targets.InScope {
				p.InScope = append(p.InScope, Asset{Identifier: a.Endpoint, Type: a.Type, Instruction: a.Description})
			}
			for _, a := range e.Targets.OutOfScope {
				p.OutOfScope = append(p.OutOfScope, Asset{Identifier: a.Endpoint, Type: a.Type, Instruction: a.Description})
			}
			out = append(out, p)
		}
		return out, nil

	case "yeswehack":
		var entries []ywhEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, err
		}
		out := make([]Program, 0, len(entries))
		for _, e := range entries {
			handle := anyID(e.ID)
			p := Program{
				Platform: "yeswehack", Handle: handle, Name: e.Name,
				URL:            "https://yeswehack.com/programs/" + handle,
				OffersBounties: bountiful(e.MaxBounty),
			}
			if e.Disabled {
				p.State = "disabled"
			}
			for _, a := range e.Targets.InScope {
				p.InScope = append(p.InScope, Asset{Identifier: a.Target, Type: a.Type})
			}
			for _, a := range e.Targets.OutOfScope {
				p.OutOfScope = append(p.OutOfScope, Asset{Identifier: a.Target, Type: a.Type})
			}
			out = append(out, p)
		}
		return out, nil

	case "disclose.io":
		// diodb is a registry of policies, not a scope dump: no in/out lists.
		// Matching is by association hosts, and the scope lives in the policy
		// document the entry points at.
		var entries []diodbEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, err
		}
		out := make([]Program, 0, len(entries))
		for _, e := range entries {
			p := Program{
				Platform:       "disclose.io",
				Name:           e.ProgramName,
				URL:            e.PolicyURL,
				OffersBounties: e.OffersBounty == "yes" || e.OffersBounty == "partial",
			}
			if e.PolicyURLStatus == "dead" {
				p.State = "policy-dead"
			}
			if e.SecurityTxtURL != "" {
				p.Assoc = append(p.Assoc, Assoc{Kind: "securitytxt", Value: e.SecurityTxtURL})
			}
			if e.PolicyURL != "" {
				p.Assoc = append(p.Assoc, Assoc{Kind: "policy-host", Value: e.PolicyURL})
			}
			if e.ProgramName != "" {
				p.Assoc = append(p.Assoc, Assoc{Kind: "name", Value: e.ProgramName})
			}
			out = append(out, p)
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown platform %q", platform)
}

// bountiful reports whether a platform bounty value (number or "$1,500" style
// string) is positive. Unknown shapes are not bounties.
func bountiful(v any) bool {
	switch t := v.(type) {
	case float64:
		return t > 0
	case json.Number:
		f, err := t.Float64()
		return err == nil && f > 0
	case string:
		s := strings.ToLower(t)
		s = strings.NewReplacer("$", "", ",", "", "usd", "", " ", "").Replace(s)
		f, err := strconv.ParseFloat(s, 64)
		return err == nil && f > 0
	}
	return false
}

func anyID(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}

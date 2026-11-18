// Package platform is the Stage-1 scan orchestrator: persist jobs, run enum→live, emit progress.
package platform

import (
	"encoding/json"
	"time"

	"jsscan/internal/auth"
	"jsscan/internal/enum"
	"jsscan/internal/nuclei"
	"jsscan/internal/tls"
)

type Status string

const (
	StatusQueued      Status = "queued"
	StatusEnumerating Status = "enumerating"
	StatusProbing     Status = "probing"
	StatusCrawling    Status = "crawling"
	StatusStopped     Status = "stopped"
	StatusDone        Status = "done"
	StatusError       Status = "error"
	StatusCancelled   Status = "cancelled" // legacy alias of stopped
)

// Stages used for stop/resume.
const (
	StageEnumerating = "enumerating"
	StageProbing     = "probing"
	StageCrawling    = "crawling"
)

// Options is what the UI/API posts to start a scan.
type Options struct {
	Domain string `json:"domain"`
	// PolicyURL is an operator-supplied link to the disclosure policy that
	// governs this scan — the "or here is the link" branch of a start. The live
	// stage fetches it once, stores the body verbatim on the domain's
	// authorisation record as the operator's page, and derives the scan's host
	// scope from that document ahead of auto-discovery (which is not consulted
	// in that case). Empty keeps the automatic record lookup.
	PolicyURL string `json:"policy_url,omitempty"`
	// AutoPolicy asks a fresh live stage to auto-draft the harness policy file
	// from the domain's authorisation record. Only the dashboard start handler
	// sets it (from the X-JSSCAN-Auto-Policy header); the Pi scan-start tool
	// never does, so a scan start cannot rewrite the agent's own policy. The
	// draft is read-only (allow_scan_start false) and /jsscan-policy in Pi is
	// still the gate-open moment. Scheduled children clear the flag.
	AutoPolicy bool `json:"auto_policy,omitempty"`
	// KnowledgeVersion pins the jsdetect pack this scan was created against, so a
	// finding can be re-derived after the corpus changes. Empty means unpinned.
	KnowledgeVersion string           `json:"knowledge_version,omitempty"`
	Sources          []string         `json:"sources"`
	Tools            []string         `json:"tools"`
	Live             bool             `json:"live"`
	AuthConfig       *auth.AuthConfig `json:"auth_config,omitempty"`
	Nuclei           *nuclei.Options  `json:"nuclei,omitempty"`
	// DNSResolvers are extra DNS servers (host:port) consulted before a name is
	// declared dead, so one resolver's bad minute cannot lose a live host. Empty
	// leaves the system resolver as the only opinion.
	DNSResolvers []string `json:"dns_resolvers,omitempty"`
	// ProbePorts are TCP ports swept when a host resolves but answers neither HTTP
	// nor HTTPS. Empty uses the built-in default set.
	ProbePorts []int `json:"probe_ports,omitempty"`
	// Deep widens that port sweep beyond the default set.
	Deep bool `json:"deep,omitempty"`
	// AutoCrawl starts the crawl stage straight after live probing. Nil or
	// true keeps that behaviour; false ends the scan after live so nothing
	// crawls without an explicit request.
	AutoCrawl *bool `json:"auto_crawl,omitempty"`
	// Unlimited lifts the remaining scan ceilings: the per-source enumeration
	// timeout, the nuclei target cap and the nuclei stage timeout. The crawl
	// itself is always unlimited — it has one mode — so the flag no longer
	// decides how hard the crawler works.
	Unlimited bool `json:"unlimited,omitempty"`
	// SkipNuclei opts this scan out of the post-crawl nuclei pass. The crawl
	// and its URLs, parameters and secrets are unaffected.
	SkipNuclei bool `json:"skip_nuclei,omitempty"`
	// ArchivedBundles opts into the Wayback JS/JSON archive pass. Off by
	// default. Today the evidence collector consumes it (the Collect action
	// adds the archived-bundles source); the crawl-side body scan is still
	// pending. The archive client is separate from the target/auth client.
	ArchivedBundles bool `json:"archived_bundles,omitempty"`
	// AllowedExternalHosts narrows the third-party script pass when it is non-empty:
	// only cross-host scripts served from these hostnames are fetched and analysed.
	// Empty keeps the default — everything recorded, up to the pass cap. Narrowing who
	// is contacted is a separate decision from enabling the pass at all.
	AllowedExternalHosts []string `json:"allowed_external_hosts,omitempty"`
	// IgnoreRobots ignores robots.txt Disallow rules during the crawl. Off by default, and
	// deliberately separate from Unlimited: lifting your own ceilings and ignoring the
	// target's stated crawl policy are different decisions. It affects fetching only —
	// sitemap locations from robots.txt are still read either way.
	IgnoreRobots bool `json:"ignore_robots,omitempty"`
	// FetchExternalScripts makes the crawl fetch and analyse cross-host <script src> URLs it
	// recorded as candidates. Off by default: fetching another origin's assets is a wider
	// blast radius than crawling the target, and those hosts land out of scope in the listing.
	FetchExternalScripts bool `json:"fetch_external_scripts,omitempty"`
	// AuthDiff turns on the crawl's differential replay after route verification: each
	// verified route is requested with the scan's auth config and unauthenticated, and
	// endpoints answering both contexts identically are flagged potential_bac. Off by
	// default — replaying requests at a target under two identities is an explicit,
	// per-crawl decision, never automatic recon.
	AuthDiff bool `json:"auth_diff,omitempty"`
	// StallPages stops the crawl after this many consecutive pages that added no
	// new secrets, routes or parameters — the automatic stop for a site whose
	// URL space never empties. 0 disables the gate.
	StallPages int `json:"stall_pages,omitempty"`
	// VerifySecrets runs the opt-in active verification pass after the crawl: high-signal
	// detector candidates (GitHub/Slack/Stripe/Google keys) get safe, read-only live checks
	// from a bounded pool, and confirmed-live values are promoted to critical + verified.
	// Off by default — deliberate outbound calls with a found key are an explicit decision.
	VerifySecrets bool `json:"verify_secrets,omitempty"`
	// ProbeWebsockets dials each source=ws-discovery endpoint after the crawl and records
	// the handshake verdict (connected/auth_required/refused/tls_error) on the URL row. Off
	// by default — opening a socket at a page-advertised endpoint is active probing, a
	// separate decision from merely listing it.
	ProbeWebsockets bool `json:"probe_websockets,omitempty"`
	// Brute adds DNS brute-force enumeration after the passive sources: the scanner
	// resolves ~400 common words plus every label that appears in the domain itself
	// (so "kavayahcybersecurity.kavayahcybersecurity.in" is found when scanning
	// "kavayahcybersecurity.in"). Off by default — active DNS probing is a separate
	// decision from passive collection.
	Brute bool `json:"brute,omitempty"`
	// ScheduleIntervalMin turns this scan into a monitor: the scheduler starts a fresh
	// child scan with the same options every N minutes (measured from the previous
	// scheduled run, so server restarts do not multiply runs). The child itself carries
	// no interval — the parent remains the only trigger. 0 disables.
	ScheduleIntervalMin int `json:"schedule_interval_min,omitempty"`
	// WebhookURL receives a compact JSON diff payload (domain, scan id, summary,
	// counts) after each scheduled child completes, when that child added hosts,
	// secrets, nuclei findings or changed JS content. Empty disables.
	WebhookURL string `json:"webhook_url,omitempty"`
	// SchedulePaused suspends a monitor without deleting it or losing its interval:
	// the scheduler skips the scan until the flag is cleared, which the dashboard does
	// through PATCH /api/scans/{id}/schedule.
	SchedulePaused bool `json:"schedule_paused,omitempty"`
	// SecondaryAuth is the second identity for auth-diff replay — a low-privilege
	// account replayed against the primary (admin) one. Nil keeps the original
	// comparison: the scan's auth_config against an unauthenticated client.
	SecondaryAuth *auth.AuthConfig `json:"secondary_auth,omitempty"`
	// ConfirmSignals runs the active confirmation pass after the crawl. The passive
	// findings are collected either way — they read responses the pipeline already
	// fetched. This flag adds the requests: each collected parameter and a sample of
	// the alive in-scope URLs are replayed once with a harmless canary to confirm
	// reflection, open redirect, CORS and cache behaviour. Off by default; a GET at an
	// un-fingerprinted endpoint is active probing, a separate decision from reading.
	ConfirmSignals bool `json:"confirm_signals,omitempty"`
}

// Event is one SSE progress frame.
type Event struct {
	Stage   string `json:"stage"`
	Pct     int    `json:"pct"`
	Message string `json:"message"`
	Done    bool   `json:"done,omitempty"`
	Error   string `json:"error,omitempty"`
}

// NameRow is one enumerated candidate.
type NameRow struct {
	Name    string   `json:"name"`
	Sources []string `json:"sources"`
}

// HostRow is one live-check result.
type HostRow struct {
	Host               string              `json:"host"`
	Status             string              `json:"status"`
	IPs                []string            `json:"ips,omitempty"`
	Code               int                 `json:"code,omitempty"`
	Location           string              `json:"location,omitempty"`
	TLSValid           *bool               `json:"tls_valid,omitempty"`
	Reason             string              `json:"reason,omitempty"`
	ElapsedMS          int64               `json:"elapsed_ms"`
	OutOfScope         bool                `json:"out_of_scope,omitempty"`
	Type               string              `json:"type,omitempty"`
	TLSInfo            *tls.TLSInfo        `json:"tls_info,omitempty"`
	CNAME              string              `json:"cname,omitempty"`
	DNSRecords         map[string][]string `json:"dns_records,omitempty"`
	OpenPorts          []int               `json:"open_ports,omitempty"`
	ResponseHash       string              `json:"response_hash,omitempty"`
	ContentLength      int64               `json:"content_length,omitempty"`
	TechHints          []string            `json:"tech_hints,omitempty"`
	ECHAdvertised      bool                `json:"ech_adserved,omitempty"`
	TakeoverProvider   string              `json:"takeover_provider,omitempty"`
	TakeoverClaimable  bool                `json:"takeover_claimable,omitempty"`
	TakeoverVulnerable bool                `json:"takeover_vulnerable,omitempty"`
}

// URLRow is one crawled URL.
type URLRow struct {
	Host        string `json:"host"`
	URL         string `json:"url"`
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type,omitempty"`
	Title       string `json:"title,omitempty"`
	Kind        string `json:"kind"`
	// Source is the row's provenance, kept for the readers that already
	// expect it. It held two vocabularies, so the split into the two columns
	// below is what the new code reads; Source stays the union of them.
	Source string `json:"source"`
	// DiscoveredFrom is how the URL was found: seed, script, link, sitemap,
	// robots, config-probe, external-script, ws-discovery, route-candidate.
	DiscoveredFrom string `json:"discovered_from,omitempty"`
	// FoundIn is the file a route candidate was read out of, for the rows
	// that have one. A crawled URL has no FoundIn — it was fetched, not
	// read.
	FoundIn       string `json:"found_in,omitempty"`
	Method        string `json:"method,omitempty"`
	CandidateType string `json:"candidate_type,omitempty"`
	Unverified    bool   `json:"unverified,omitempty"`
	OutOfScope    bool   `json:"out_of_scope,omitempty"`
	Type          string `json:"type,omitempty"`
	BodyHash      string `json:"body_hash,omitempty"`
	ParentURL     string `json:"parent_url,omitempty"`
	// WSStatus is the opt-in realtime probe's verdict for a source=ws-discovery row:
	// connected | auth_required | refused | tls_error. Empty when not probed.
	WSStatus string `json:"ws_status,omitempty"`
}

// SecretRow is one secret found in JS files.
type SecretRow struct {
	Type        string  `json:"type"`
	Value       string  `json:"value"`
	Context     string  `json:"context,omitempty"`
	SourceURL   string  `json:"source_url"`
	LineNumber  int     `json:"line_number,omitempty"`
	Severity    string  `json:"severity"`
	Description string  `json:"description"`
	TypeField   string  `json:"type_field,omitempty"`
	Entropy     float64 `json:"entropy,omitempty"`
	Confidence  string  `json:"confidence,omitempty"`
	// Note carries the advisory caveat for values that are meant to be public —
	// publishable and test keys. It never changes the stored severity.
	Note string `json:"note,omitempty"`
	// ASTSinkType is the call-site role (internal/astsink bucket) recorded at
	// ingest or by the enrichment pass; SymbolPath is the dotted config path
	// the literal sits in; ModuleID is the webpack module id when known.
	ASTSinkType string `json:"ast_sink_type,omitempty"`
	SymbolPath  string `json:"enclosing_symbol_path,omitempty"`
	ModuleID    string `json:"webpack_module_id,omitempty"`
	// TokenMeta is offline introspection metadata (JWT claims, AWS account id)
	// as a JSON object; Policy is the two-tier verdict from internal/policy.
	TokenMeta string `json:"token_meta_json,omitempty"`
	Policy    string `json:"policy_status,omitempty"`
	// Verified reports the opt-in active-verification verdict: true = the live check
	// confirmed the credential works. False = the check did not confirm it, which
	// covers both "the provider rejected it" and "the probe was inconclusive" —
	// VerifyDetail says which. Nil (absent from JSON) = never actively verified.
	Verified *bool `json:"verified,omitempty"`
	// Occurrences counts how many times the value was seen in the scan. The
	// stored table keeps one row per value — the same key in forty files is
	// one finding, not forty — and this is how many places it was.
	Occurrences int `json:"occurrences,omitempty"`
	// VerifyDetail is the verdict's reason, in words: the provider's status or
	// condition. It never contains the credential itself.
	VerifyDetail string `json:"verify_detail,omitempty"`
	// DomainCount is how many distinct scans hold this exact value — the
	// cross-domain repeat signal for the unnamed entropy family. It is ranking
	// metadata only: the stored value is never touched, and typed detectors
	// keep 0.
	DomainCount int `json:"domain_count,omitempty"`
}

// SecretEnrichment carries a triage backfill for one stored secret row
// (keyed by the scan_secrets PK triple). Fields left empty are not
// overwritten by EnrichSecrets.
type SecretEnrichment struct {
	Type, Value, SourceURL string
	Sink, SymbolPath, ModuleID,
	TokenMeta, Policy string
}

// FindingRow is one signals finding as stored. URL is the exact URL the evidence came
// from, and for an actively confirmed finding it is the exact request that was sent —
// which is what the report renders as its proof-of-concept line.
type FindingRow struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Score    int    `json:"score"`
	Host     string `json:"host"`
	URL      string `json:"url"`
	Param    string `json:"param,omitempty"`
	Evidence string `json:"evidence"`
	Detail   string `json:"detail"`
}

// EvidenceRow is one external evidence item stored for a scan: an OpenAPI
// document or operation, a Wayback historical URL, or a host/page from an
// optional public source. Detail is stored verbatim (the raw spec or the
// operation JSON) and is never masked. Verified is nil until the operator
// explicitly runs the gated verifier; VerifyStatus then carries the HTTP code.
type EvidenceRow struct {
	ID           int64     `json:"id"`
	ScanID       string    `json:"scan_id,omitempty"`
	Source       string    `json:"source"`
	Host         string    `json:"host,omitempty"`
	Kind         string    `json:"kind"`
	URL          string    `json:"url,omitempty"`
	Path         string    `json:"path,omitempty"`
	Method       string    `json:"method,omitempty"`
	StatusCode   int       `json:"status_code,omitempty"`
	Title        string    `json:"title,omitempty"`
	Detail       string    `json:"detail,omitempty"`
	Verified     *bool     `json:"verified,omitempty"`
	VerifyStatus int       `json:"verify_status,omitempty"`
	Note         string    `json:"note,omitempty"`
	FetchedAt    time.Time `json:"fetched_at"`
}

// EvidenceSummary is the read-side roll-up for the Evidence tab and tools.
type EvidenceSummary struct {
	Total      int            `json:"total"`
	BySource   map[string]int `json:"by_source,omitempty"`
	ByKind     map[string]int `json:"by_kind,omitempty"`
	Verified   int            `json:"verified"`
	Unverified int            `json:"unverified"`
	Pending    int            `json:"pending"`
	Specs      int            `json:"specs"`
	Paths      int            `json:"paths"`
	Historical int            `json:"historical"`
	// Unique counts keep a mirrored spec honest: two hosts can serve the same
	// 97-path document, producing 206 path rows but 103 operations.
	UniqueSpecs         int `json:"unique_specs"`
	UniquePaths         int `json:"unique_paths"`
	UniqueOperations    int `json:"unique_operations"`
	DuplicateOperations int `json:"duplicate_operations"`
	// CollectedAt is when the last collection ran. Without it a tab of
	// zeros is ambiguous: "nothing was collected" and "the collection found
	// nothing" look identical, and the first one is the operator's missing
	// click rather than a finding.
	CollectedAt string `json:"collected_at,omitempty"`
	// CollectionRuns counts how many collections have run for this scan.
	CollectionRuns int `json:"collection_runs,omitempty"`
	// LastRunRows is how many rows the last collection produced.
	LastRunRows int `json:"last_run_rows,omitempty"`
	// LastRunHosts is how many responding in-scope hosts the last collection
	// had to work with. Zero is the case where the sources had nothing to
	// look at, which is a different answer from "they looked and found none".
	LastRunHosts int `json:"last_run_hosts,omitempty"`
}

// EvidenceRun is one evidence collection attempt.
type EvidenceRun struct {
	CollectedAt string   `json:"collected_at"`
	Sources     []string `json:"sources,omitempty"`
	RowsFound   int      `json:"rows_found"`
	Hosts       int      `json:"hosts"`
}

// SecretValueRollup is the value-level view of a scan's secrets.
//
// The rows are the evidence: one value found in six bundles is six rows, and
// the file it came from is part of the finding. But 22,000 rows is not a
// report. This is what a reader needs — how many distinct values there are,
// how many of them are worth a look, and how the estate splits by type.
type SecretValueRollup struct {
	// Rows is the number of stored rows.
	Rows int `json:"rows"`
	// DistinctValues counts distinct (type, value) pairs.
	DistinctValues int `json:"distinct_values"`
	// SignalValues counts the distinct values that are not noise: a typed
	// provider finding whose policy verdict is not "public" or "invalid".
	SignalValues int `json:"signal_values"`
	// NoiseValues counts the distinct values in the unnamed high-entropy
	// family — the one that dominates a large crawl and rarely carries a
	// credential.
	NoiseValues int `json:"noise_values"`
	// ByType counts distinct values per type.
	ByType map[string]int `json:"by_type,omitempty"`
	// BySeverity counts stored rows per severity. The shell read (§3.66) keeps
	// the rollup in every payload so the Pi scan-detail tool reports severity
	// honestly without loading 22,000 rows.
	BySeverity map[string]int `json:"by_severity,omitempty"`
	// PolicyKnown counts rows whose triage policy_status is a classification
	// verdict — anything the policy pass actually decided, not the
	// UNCLASSIFIED default the ingest path stamps on every row.
	PolicyKnown int `json:"policy_known,omitempty"`
	// Places counts how many places the values were seen — a value in six
	// bundles is six places. The stored table keeps one row per value, so
	// this is the sum of the rows' occurrence counts.
	Places int `json:"places,omitempty"`
}

// EvidenceFilter bounds one evidence read. IncludeDetail is off by default so a
// list never ships a raw 300 KB spec; ?detail=1 turns it on.
type EvidenceFilter struct {
	Source         string
	Host           string
	Kind           string
	Query          string
	Limit          int
	Offset         int
	IncludeDetail  bool
	OnlyUnverified bool
}

// ParamRow is one extracted parameter from JS analysis. Method/Endpoint/BodyShape
// are the request-skeleton context captured at extraction time (fetch/axios calls,
// route templates) — empty when extraction could not know them.
type ParamRow struct {
	ScanID      string `json:"scan_id"`
	Host        string `json:"host"`
	ParamName   string `json:"param_name"`
	SourceURL   string `json:"source_url"`
	ParamType   string `json:"param_type"` // query | body_json | graphql | path
	HTTPMethod  string `json:"http_method,omitempty"`
	Endpoint    string `json:"endpoint,omitempty"`
	BodyShape   string `json:"body_shape,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	// Bound is true when extraction tied the name to a request target. An
	// unbound row is a name seen in the bundle, kept as evidence.
	Bound bool `json:"bound,omitempty"`
	// ValueKind is the placeholder kind the name implies (int, uuid, token…).
	ValueKind string `json:"value_kind,omitempty"`
	// Occurrences counts the call sites sharing (name, verb, endpoint).
	Occurrences int `json:"occurrences,omitempty"`
	// Skeleton is the read-side rendering of the stored context (SkeletonFor);
	// never stored — set by query paths that assemble rows for display.
	Skeleton string `json:"skeleton,omitempty"`
}

// ModuleExportRow is one one-hop binding: the module that defines a symbol and
// the module that imports it (ref_url).
type ModuleExportRow struct {
	Host           string `json:"host"`
	SourceURL      string `json:"source_url"`
	ModuleID       string `json:"module_id"`
	ExportedSymbol string `json:"exported_symbol"`
	RefURL         string `json:"ref_url"`
}

// CrawlSummary is persisted crawl metadata.
type CrawlSummary struct {
	Mode   string         `json:"mode"`
	Counts map[string]int `json:"counts,omitempty"`
}

// EnumSummary is persisted enum metadata for the detail view.
type EnumSummary struct {
	Wildcarded     bool           `json:"wildcarded"`
	Counts         map[string]int `json:"counts,omitempty"`
	SourceCounts   map[string]int `json:"source_counts,omitempty"`
	UpstreamCounts map[string]int `json:"upstream_counts,omitempty"`
	// SourceNameCounts and SourceSoleCounts are the quality view of the run:
	// how many final names each source contributed, and how many of those no
	// other source confirmed. The record counts above cannot say that.
	SourceNameCounts map[string]int `json:"source_name_counts,omitempty"`
	SourceSoleCounts map[string]int `json:"source_sole_counts,omitempty"`
	// SourceDurations records how long each source took, in milliseconds.
	SourceDurations map[string]int `json:"source_durations,omitempty"`
	// SourceResolves counts, per source, the names it reported that exist in
	// DNS; SourceTotals counts the names it reported in all. A source whose
	// names all resolve is a source to trust — and the corroboration counts
	// cannot say that, because a corroborated fabrication looks exactly like a
	// corroborated host.
	SourceResolves map[string]int `json:"source_resolves,omitempty"`
	SourceTotals   map[string]int `json:"source_totals,omitempty"`
	// SourceDrops names the sources that contributed far fewer names than
	// they did in the same target's earlier runs. A source that quietly stops
	// contributing is invisible otherwise: the run looks complete and the
	// names it used to corroborate are now single-sourced.
	SourceDrops []EnumSourceDrop `json:"source_drops,omitempty"`
	// Dropped records the candidates the DNS check removed, with the families
	// that made them up. Present only when something was dropped.
	Dropped        *enum.FilterReport `json:"dropped,omitempty"`
	SourceErrors   []any              `json:"source_errors,omitempty"`
	SkippedSources []any              `json:"skipped_sources,omitempty"`
}

// LiveSummary is persisted live metadata.
type LiveSummary struct {
	Counts map[string]int `json:"counts,omitempty"`
}

// Scan is the API-facing scan record.
type Scan struct {
	ID         string     `json:"id"`
	Domain     string     `json:"domain"`
	Status     Status     `json:"status"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	// ScheduledAt records when the scheduler started the most recent child from this
	// monitor scan; it paces recurring triggers. Hidden from JSON — internal pacing,
	// not scan state.
	ScheduledAt  *time.Time    `json:"-"`
	Options      Options       `json:"options"`
	Warnings     []string      `json:"warnings,omitempty"`
	Error        string        `json:"error,omitempty"`
	StoppedStage string        `json:"stopped_stage,omitempty"` // enumerating|probing|crawling
	Enum         *EnumSummary  `json:"enum,omitempty"`
	Live         *LiveSummary  `json:"live,omitempty"`
	Crawl        *CrawlSummary `json:"crawl,omitempty"`
	// SecretRollup is the value-level view of the secrets, so a scan with
	// 22,000 rows reports the handful of distinct values worth reading.
	SecretRollup *SecretValueRollup `json:"secret_rollup,omitempty"`
	Nuclei       *NucleiSummary     `json:"nuclei,omitempty"`
	// EvidenceCount is how many evidence rows the scan holds. The Evidence
	// tab's badge reads it, so the badge is right before anyone opens the
	// tab: a badge that says zero while the rows are there tells the reader
	// the opposite of the truth.
	EvidenceCount int `json:"evidence_count,omitempty"`
	// Names and Hosts are filled by the row-iterating reads (GetScan,
	// GetScanSummary — export, report, diff). The shell read (§3.106) drops both
	// arrays and carries NameCount + HostSummary instead: the shell is what every
	// scan-open and every SSE refresh reads, and on a 38k-name estate the two
	// arrays were 7.5 MB of it. The rows reach the UI through /names and /hosts.
	Names         []NameRow         `json:"names,omitempty"`
	Hosts         []HostRow         `json:"hosts,omitempty"`
	NameCount     int               `json:"name_count,omitempty"`
	HostSummary   *HostSummary      `json:"host_summary,omitempty"`
	URLs          []URLRow          `json:"urls,omitempty"`
	Secrets       []SecretRow       `json:"secrets,omitempty"`
	Params        []ParamRow        `json:"params,omitempty"`
	NucleiResults []NucleiResultRow `json:"nuclei_results,omitempty"`
	Excluded      []string          `json:"excluded,omitempty"`
	URLExcluded   []string          `json:"url_excluded,omitempty"`
	Scope         *ScopeStats       `json:"scope,omitempty"`
	URLScope      *URLScopeStats    `json:"url_scope,omitempty"`
	Progress      *Event            `json:"progress,omitempty"`
	// ProgressAt is when the last progress frame was written (RFC3339Nano).
	// A running scan that has not written one for a long time is stalled, not
	// busy: the dashboard says so instead of painting a live-looking bar
	// forever (a wedged crawl keeps its status field until something
	// transitions it).
	ProgressAt string `json:"progress_at,omitempty"`
}

type URLPage struct {
	Items  []URLRow `json:"items"`
	Offset int      `json:"offset"`
	Limit  int      `json:"limit"`
	// Total counts the paging unit: hosts when GroupBy is "host", otherwise URLs.
	Total     int    `json:"total"`
	TotalURLs int    `json:"total_urls,omitempty"`
	GroupBy   string `json:"group_by,omitempty"`
}

// ScopeStats summarises alive hosts after out-of-scope removal.
type ScopeStats struct {
	// ExcludedCount is the number of entries on the scan's exclusion list:
	// the hosts taken out of scope before any request went to them. Each
	// entry is one pattern, so a pattern covering a subtree counts once.
	//
	// It used to count the probed hosts that matched an exclusion instead,
	// which read 0 on a scan that had excluded 161 hosts before probing any
	// of them.
	ExcludedCount int `json:"excluded_count"`
	// ExcludedHosts counts the probed hosts that match an exclusion.
	ExcludedHosts   int `json:"excluded_hosts"`
	AliveTotal      int `json:"alive_total"`
	AliveInScope    int `json:"alive_in_scope"`
	AliveOutOfScope int `json:"alive_out_of_scope"`
}

// URLScopeStats summarises crawled URLs after out-of-scope removal.
type URLScopeStats struct {
	ExcludedCount int `json:"excluded_count"`
	Total         int `json:"total"`
	InScope       int `json:"in_scope"`
	JSInScope     int `json:"js_in_scope"`
	// RouteCandidates counts the *endpoints* — the distinct paths the crawl
	// found. The same path read out of three bundles is one endpoint.
	RouteCandidates int `json:"route_candidates"`
	// RouteCandidateRows counts the rows behind those endpoints: every
	// sighting of a path, which is the evidence for how widely it is used.
	RouteCandidateRows int `json:"route_candidate_rows"`
}

// ScanListItem is a compact history row.
type ScanListItem struct {
	ID         string     `json:"id"`
	Domain     string     `json:"domain"`
	Status     Status     `json:"status"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	NameCount  int        `json:"name_count"`
	AliveCount int        `json:"alive_count"`
	Error      string     `json:"error,omitempty"`
	// Schedule fields are lifted out of options_json so the history list can render a
	// monitor badge without loading every scan's full option set.
	ScheduleIntervalMin int  `json:"schedule_interval_min,omitempty"`
	SchedulePaused      bool `json:"schedule_paused,omitempty"`
	// Progress is the scan's last progress frame, so the history list can show what a
	// running scan is doing (stage, percent). Absent for scans that never started.
	Progress *Event `json:"progress,omitempty"`
	// ProgressAt is when that frame was written; the list renders "no progress
	// for Nm" when a running scan has gone quiet.
	ProgressAt string `json:"progress_at,omitempty"`
}

// StreamEvent represents a JSONL stream event.
type StreamEvent struct {
	Type      string      `json:"type"` // "scan_start", "enum_name", "host_live", "host_dead", "url_found", "secret_found", "crawl_route", "scan_progress", "scan_complete", "scan_error"
	Timestamp time.Time   `json:"timestamp"`
	ScanID    string      `json:"scan_id"`
	Domain    string      `json:"domain,omitempty"`
	Data      interface{} `json:"data,omitempty"`
}

// StreamEventData types for different event types.
type StreamScanStartData struct {
	Options Options `json:"options"`
}

type StreamEnumNameData struct {
	Name    string   `json:"name"`
	Sources []string `json:"sources"`
}

type StreamHostLiveData struct {
	HostRow
}

type StreamURLFoundData struct {
	URLRow
}

type StreamSecretFoundData struct {
	SecretRow
}

// StreamFindingData is one signals finding on the JSONL stream.
type StreamFindingData struct {
	FindingRow `json:"finding"`
}

type StreamCrawlRouteData struct {
	URLRow
}

// StreamAuthDiffData is one differential-replay finding on the JSONL stream.
type StreamAuthDiffData struct {
	AuthDiffRow `json:"authdiff"`
}

// StreamScanWarningData is a non-fatal warning surfaced on the JSONL stream — a stage
// that was skipped or degraded rather than a failure. The dashboard turns a nuclei
// "not found" warning into a persistent banner.
type StreamScanWarningData struct {
	Message string `json:"message"`
	Stage   string `json:"stage"`
}

type StreamProgressData struct {
	Stage   string `json:"stage"`
	Pct     int    `json:"pct"`
	Message string `json:"message"`
}

type StreamCompleteData struct {
	DurationMS int64 `json:"duration_ms"`
	Stats      struct {
		Names   int `json:"names"`
		Alive   int `json:"alive"`
		URLs    int `json:"urls"`
		Secrets int `json:"secrets"`
	} `json:"stats"`
}

type StreamErrorData struct {
	Error string `json:"error"`
	Stage string `json:"stage"`
}

// NucleiResultRow is one nuclei finding.
type NucleiResultRow struct {
	TemplateID       string              `json:"template_id"`
	Template         string              `json:"template"`
	Type             string              `json:"type"`
	Host             string              `json:"host"`
	MatchedAt        string              `json:"matched_at"`
	MatcherName      string              `json:"matcher_name"`
	ExtractorResults map[string][]string `json:"extractor_results,omitempty"`
	IP               string              `json:"ip,omitempty"`
	Timestamp        time.Time           `json:"timestamp"`
	CurlCommand      string              `json:"curl_command,omitempty"`
	Severity         string              `json:"severity,omitempty"`
	Tags             []string            `json:"tags,omitempty"`
	Reference        []string            `json:"reference,omitempty"`
	Description      string              `json:"description,omitempty"`
}

// NucleiSummary is persisted nuclei metadata.
type NucleiSummary struct {
	Count int `json:"count"`
	// Matches is the number of raw nuclei matches behind Count: one template
	// firing on many paths of one host is one finding, many matches.
	Matches    int            `json:"matches,omitempty"`
	Severities map[string]int `json:"severities,omitempty"`
	Tags       map[string]int `json:"tags,omitempty"`
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

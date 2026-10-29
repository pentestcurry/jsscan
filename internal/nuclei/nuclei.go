package nuclei

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// TechTemplateMap maps technology names to relevant Nuclei template tags/paths.
// This enables smart targeting: given detected tech, we pick the most relevant templates.
var TechTemplateMap = map[string][]string{
	// Web servers
	"nginx":   {"web-server", "nginx", "misconfiguration"},
	"apache":  {"web-server", "apache", "misconfiguration"},
	"iis":     {"web-server", "iis", "misconfiguration"},
	"caddy":   {"web-server", "caddy", "misconfiguration"},
	"traefik": {"web-server", "traefik", "misconfiguration"},
	"haproxy": {"web-server", "haproxy", "misconfiguration"},

	// Cloud/CDN
	"cloudflare":     {"cdn", "cloudflare", "waf", "misconfiguration"},
	"aws_cloudfront": {"cdn", "aws", "cloudfront", "misconfiguration"},
	"fastly":         {"cdn", "fastly", "misconfiguration"},
	"akamai":         {"cdn", "akamai", "misconfiguration"},
	"google_cloud":   {"cloud", "gcp", "misconfiguration"},
	"azure":          {"cloud", "azure", "misconfiguration"},

	// Platforms
	"vercel":  {"cloud", "vercel", "misconfiguration"},
	"netlify": {"cloud", "netlify", "misconfiguration"},
	"heroku":  {"cloud", "heroku", "misconfiguration"},

	// API Gateways
	"kong": {"api-gateway", "kong", "misconfiguration"},

	// Languages/Frameworks
	"php":     {"php", "webapp", "misconfiguration", "exposure"},
	"python":  {"python", "django", "flask", "fastapi", "webapp", "misconfiguration"},
	"nodejs":  {"nodejs", "express", "webapp", "misconfiguration"},
	"nextjs":  {"nextjs", "react", "webapp", "misconfiguration"},
	"react":   {"react", "webapp", "misconfiguration"},
	"vue":     {"vue", "webapp", "misconfiguration"},
	"angular": {"angular", "webapp", "misconfiguration"},
	"webpack": {"webpack", "misconfiguration", "exposure"},

	// Security
	"letsencrypt": {"ssl", "tls"},
	"digicert":    {"ssl", "tls"},

	// Proxy/WAF
	"proxy": {"proxy", "waf", "misconfiguration"},
	"waf":   {"waf", "misconfiguration"},
}

// SmartTarget represents a target with its technology hints and priority.
type SmartTarget struct {
	URL       string
	Host      string
	TechHints []string
	Priority  int // Higher = more important
}

// SelectTemplatesForTech returns a deduplicated list of template tags/paths
// relevant to the given technology hints.
func SelectTemplatesForTech(techHints []string) []string {
	seen := make(map[string]bool)
	var templates []string

	for _, tech := range techHints {
		techLower := strings.ToLower(tech)
		if tags, ok := TechTemplateMap[techLower]; ok {
			for _, tag := range tags {
				if !seen[tag] {
					seen[tag] = true
					templates = append(templates, tag)
				}
			}
		}
	}

	// The fallback tags are the checks every group runs, whatever the
	// target's stack.
	//
	// The set was measured, not guessed. Against a local HTTP server, with
	// the community template library (14,436 templates), one target costs:
	//
	//	cve                 6,682 requests
	//	exposure            3,526 requests
	//	tech                1,099 requests
	//	this set            1,366 requests
	//
	// The previous set (cve, vuln, misconfiguration, exposure, rce, sqli, xss,
	// lfi, rfi, ssrf, idor, auth-bypass, default-login) cost 12,978 requests
	// per target. At the scan's 50 requests per second, one target took four
	// minutes and a 500-target pass needed twelve hours against a
	// fifteen-minute stage: the pass could never finish, so its empty result
	// was never evidence of anything.
	//
	// What is left are the checks that find real bugs on a web target and
	// cost little: default credentials, auth bypass, IDOR, SSRF, RFI and
	// misconfiguration. The tech tags a group adds are nearly free (1,376
	// requests per target with cloudflare's tags). CVE matching is
	// deliberately not in the default — it is 6,682 requests for a single
	// target, so it is the operator's call. Adding the tag
	// (nuclei.Options.Tags) is supported and wants a smaller target set.
	fallbackTags := []string{"misconfiguration", "default-login", "auth-bypass", "idor", "rfi", "ssrf"}
	for _, tag := range fallbackTags {
		if !seen[tag] {
			seen[tag] = true
			templates = append(templates, tag)
		}
	}

	return templates
}

// PrioritizeTargets sorts targets by technology relevance and path importance,
// with structural path deduplication.
func PrioritizeTargets(targets []SmartTarget) []SmartTarget {
	// Calculate priority for each target
	for i := range targets {
		priority := 0
		for _, tech := range targets[i].TechHints {
			techLower := strings.ToLower(tech)
			// High-value tech gets more points
			switch techLower {
			case "nginx", "apache", "iis", "caddy":
				priority += 10 // Web servers - high attack surface
			case "cloudflare", "aws_cloudfront", "fastly", "akamai":
				priority += 8 // CDN/WAF - may need specific bypasses
			case "php", "python", "nodejs", "nextjs":
				priority += 15 // Application frameworks - most vulns
			case "react", "vue", "angular", "webpack":
				priority += 5 // Frontend - client-side issues
			case "kong", "traefik", "haproxy":
				priority += 12 // API gateways/proxies
			case "vercel", "netlify", "heroku":
				priority += 6 // Platforms - config issues
			case "letsencrypt", "digicert":
				priority += 3 // SSL - lower priority
			default:
				priority += 1
			}
		}

		// Path-based priority bonuses
		u, err := url.Parse(targets[i].URL)
		if err == nil {
			path := u.Path
			// Seed root (/) gets high priority
			if path == "/" || path == "" {
				priority += 20
			}
			// API/GraphQL/Admin paths get high priority
			lowerPath := strings.ToLower(path)
			if strings.Contains(lowerPath, "/api/") ||
				strings.Contains(lowerPath, "/v1/") ||
				strings.Contains(lowerPath, "/v2/") ||
				strings.Contains(lowerPath, "/v3/") ||
				strings.Contains(lowerPath, "/graphql") ||
				strings.Contains(lowerPath, "/admin") ||
				strings.Contains(lowerPath, "/internal") ||
				strings.Contains(lowerPath, "/auth") ||
				strings.Contains(lowerPath, "/webhook") {
				priority += 15
			}
			// Other interesting paths
			if strings.Contains(lowerPath, "/swagger") ||
				strings.Contains(lowerPath, "/openapi") ||
				strings.Contains(lowerPath, "/health") ||
				strings.Contains(lowerPath, "/metrics") ||
				strings.Contains(lowerPath, "/debug") ||
				strings.Contains(lowerPath, "/actuator") {
				priority += 10
			}
		}

		targets[i].Priority = priority
	}

	// Structural path deduplication: normalize paths and keep best per (host, pattern)
	type dedupKey struct {
		host    string
		pattern string
	}
	bestByPattern := make(map[dedupKey]*SmartTarget)

	for i := range targets {
		u, err := url.Parse(targets[i].URL)
		if err != nil {
			continue
		}
		normalizedPath := normalizePathPattern(u.Path)
		key := dedupKey{host: targets[i].Host, pattern: normalizedPath}
		if existing, ok := bestByPattern[key]; !ok || targets[i].Priority > existing.Priority {
			bestByPattern[key] = &targets[i]
		}
	}

	// Collect deduplicated targets
	deduped := make([]SmartTarget, 0, len(bestByPattern))
	for _, t := range bestByPattern {
		deduped = append(deduped, *t)
	}

	// Sort by priority descending
	sort.Slice(deduped, func(i, j int) bool {
		return deduped[i].Priority > deduped[j].Priority
	})

	return deduped
}

// normalizePathPattern normalizes a URL path by replacing dynamic segments
// with placeholders for structural deduplication.
// Examples:
//
//	/users/123 -> /users/{int}
//	/api/abc-def-1234 -> /api/{uuid}
//	/files/a1b2c3d4 -> /files/{hash}
//	/api/v1/users -> /api/v1/users (unchanged)
func normalizePathPattern(path string) string {
	if path == "" || path == "/" {
		return "/"
	}
	segments := strings.Split(path, "/")
	for i, seg := range segments {
		if seg == "" {
			continue
		}
		// UUID pattern (with or without hyphens)
		if uuidRe.MatchString(seg) {
			segments[i] = "{uuid}"
			continue
		}
		// Numeric ID (pure digits, at least 1 digit)
		if numericRe.MatchString(seg) {
			segments[i] = "{int}"
			continue
		}
		// Hex/hash tokens (32+ hex chars, or 40+ for SHA1, 64+ for SHA256)
		if hexHashRe.MatchString(seg) {
			segments[i] = "{hash}"
			continue
		}
		// Common hash-like patterns (alphanumeric, 20+ chars, mixed case suggests hash)
		if hashLikeRe.MatchString(seg) {
			segments[i] = "{hash}"
			continue
		}
	}
	return strings.Join(segments, "/")
}

var (
	// UUID pattern: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx (standard UUID v4)
	uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// Pure numeric (at least 1 digit)
	numericRe = regexp.MustCompile(`^\d+$`)
	// Long hex strings (32+ chars) - SHA256=64, SHA1=40, MD5=32
	hexHashRe = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)
	// Hash-like: alphanumeric, 20+ chars, but not matching UUID pattern
	hashLikeRe = regexp.MustCompile(`^[a-zA-Z0-9]{20,}$`)
)

// SmartOptions extends Options with smart targeting configuration.
type SmartOptions struct {
	Options
	EnableSmartTargeting bool     `json:"enable_smart_targeting"`
	TechHints            []string `json:"tech_hints"` // Override tech hints for all targets
}

// DefaultSmartOptions returns smart targeting options with defaults.
func DefaultSmartOptions() SmartOptions {
	o := DefaultOptions()
	o.MaxTargets = 500
	return SmartOptions{
		Options:              o,
		EnableSmartTargeting: true,
	}
}

// scanFromFileFn is indirected so the smart-targeting loop's partial-result
// behaviour can be exercised in tests without the nuclei binary on PATH.
var scanFromFileFn = ScanFromFile

// ScanSmart runs nuclei with smart template selection based on tech hints.
// It selects the most relevant templates for each target's technology stack.
func ScanSmart(ctx context.Context, targets []SmartTarget, opts SmartOptions) (*ScanResult, error) {
	if !opts.EnableSmartTargeting || len(targets) == 0 {
		// Fallback to regular scan
		regularTargets := make([]string, len(targets))
		for i, t := range targets {
			regularTargets[i] = t.URL
		}
		return Scan(ctx, regularTargets, opts.Options)
	}

	// Prioritize targets
	targets = PrioritizeTargets(targets)

	// Limit targets
	if opts.MaxTargets > 0 && len(targets) > opts.MaxTargets {
		targets = targets[:opts.MaxTargets]
	}

	// Group targets by their selected templates to minimize nuclei invocations
	// Each group shares the same template set
	templateGroups := make(map[string][]SmartTarget)
	for _, t := range targets {
		var templateTags []string
		if len(opts.TechHints) > 0 {
			// Use global tech hints override
			templateTags = SelectTemplatesForTech(opts.TechHints)
		} else {
			templateTags = SelectTemplatesForTech(t.TechHints)
		}
		// Honour user-specified tags alongside the tech-derived set instead of
		// discarding them.
		templateTags = mergeTags(templateTags, opts.Tags)
		key := strings.Join(templateTags, ",")
		templateGroups[key] = append(templateGroups[key], t)
	}

	// Deterministic, largest-group-first order so a shared stage timeout does
	// not arbitrarily starve whole groups.
	groupKeys := make([]string, 0, len(templateGroups))
	for k := range templateGroups {
		groupKeys = append(groupKeys, k)
	}
	sort.Slice(groupKeys, func(i, j int) bool {
		li, lj := len(templateGroups[groupKeys[i]]), len(templateGroups[groupKeys[j]])
		if li != lj {
			return li > lj
		}
		return groupKeys[i] < groupKeys[j]
	})

	// Run nuclei for each template group. A cancellation breaks the loop but keeps
	// whatever earlier groups already produced: returning nil here threw away every
	// result collected so far, which is why a timed-out pass persisted nothing.
	var allResults []Result
	var allErrors []string
	startedAt := time.Now()
	stopped := false
	// Coverage: how much of the stage actually ran. A pass that is cut short
	// has to say how much it covered, otherwise "no findings" and "never got
	// there" look the same.
	groupsTotal := len(groupKeys)
	groupsDone := 0
	groupsStarted := 0
	targetsTotal := len(targets)
	targetsDone := 0
	targetsStarted := 0

	for _, templateTagsStr := range groupKeys {
		groupTargets := templateGroups[templateTagsStr]
		select {
		case <-ctx.Done():
			stopped = true
		default:
		}
		if stopped {
			break
		}

		groupArgs := strings.Split(templateTagsStr, ",")
		groupTargetURLs := make([]string, len(groupTargets))
		for i, t := range groupTargets {
			groupTargetURLs[i] = t.URL
		}

		groupOpts := opts.Options
		groupOpts.Tags = groupArgs
		groupsStarted++
		targetsStarted += len(groupTargets)

		// Create temp file for targets
		tmpFile, err := os.CreateTemp("", "nuclei-smart-targets-*.txt")
		if err != nil {
			allErrors = append(allErrors, fmt.Sprintf("create temp file: %v", err))
			continue
		}
		for _, url := range groupTargetURLs {
			fmt.Fprintln(tmpFile, url)
		}
		tmpFile.Close()

		result, err := scanFromFileFn(ctx, tmpFile.Name(), groupOpts)
		os.Remove(tmpFile.Name())

		if err != nil {
			allErrors = append(allErrors, err.Error())
			continue
		}
		groupsDone++
		targetsDone += len(groupTargets)
		if result != nil {
			allResults = append(allResults, result.Results...)
			allErrors = append(allErrors, result.Errors...)
		}
	}

	finishedAt := time.Now()
	res := &ScanResult{
		ScanID:         fmt.Sprintf("nuclei-smart-%d", startedAt.UnixNano()),
		Domain:         extractDomain(smartTargetURLs(targets)),
		Results:        allResults,
		Errors:         allErrors,
		StartedAt:      startedAt,
		FinishedAt:     finishedAt,
		DurationMS:     finishedAt.Sub(startedAt).Milliseconds(),
		GroupsTotal:    groupsTotal,
		GroupsDone:     groupsDone,
		GroupsStarted:  groupsStarted,
		TargetsTotal:   targetsTotal,
		TargetsDone:    targetsDone,
		TargetsStarted: targetsStarted,
	}
	if stopped {
		// The partial result travels with the error so the caller can persist what the
		// completed groups produced before reporting the stage as cut short.
		return res, ctx.Err()
	}
	return res, nil
}

func smartTargetURLs(targets []SmartTarget) []string {
	urls := make([]string, len(targets))
	for i, t := range targets {
		urls[i] = t.URL
	}
	return urls
}

// mergeTags returns the union of two tag lists, lowercased, de-duplicated and
// sorted so group keys are deterministic.
func mergeTags(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, t := range list {
			t = strings.ToLower(strings.TrimSpace(t))
			if t == "" {
				continue
			}
			if _, ok := seen[t]; ok {
				continue
			}
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

type Result struct {
	TemplateID       string              `json:"template-id"`
	Template         string              `json:"template"`
	Type             string              `json:"type"`
	Host             string              `json:"host"`
	MatchedAt        string              `json:"matched-at"`
	MatcherName      string              `json:"matcher-name"`
	ExtractorResults map[string][]string `json:"extractor-results,omitempty"`
	IP               string              `json:"ip,omitempty"`
	Timestamp        time.Time           `json:"timestamp"`
	CurlCommand      string              `json:"curl-command,omitempty"`
	// Info carries the template's own metadata. nuclei v3 nests severity,
	// tags, reference and description here; v2 put them at the top level.
	// Reading only the top level meant every finding arrived with an empty
	// severity — so the severity filters and the severity summary never had
	// anything to work with.
	Info struct {
		Severity    string   `json:"severity"`
		Tags        []string `json:"tags"`
		Reference   []string `json:"reference"`
		Description string   `json:"description"`
	} `json:"info"`
	// The v2-shaped top-level fields, kept for older binaries.
	Severity    string   `json:"severity,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Reference   []string `json:"reference,omitempty"`
	Description string   `json:"description,omitempty"`
}

// normalise folds the nested info block into the flat fields, so the rest of
// the code has one shape to read. The nested block wins: it is what the
// running nuclei writes.
func (r *Result) normalise() {
	if r.Info.Severity != "" {
		r.Severity = r.Info.Severity
	}
	if len(r.Info.Tags) > 0 {
		r.Tags = r.Info.Tags
	}
	if len(r.Info.Reference) > 0 {
		r.Reference = r.Info.Reference
	}
	if r.Info.Description != "" {
		r.Description = r.Info.Description
	}
}

type ScanResult struct {
	ScanID     string    `json:"scan_id"`
	Domain     string    `json:"domain"`
	Results    []Result  `json:"results"`
	Errors     []string  `json:"errors,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	DurationMS int64     `json:"duration_ms"`
	// Coverage of the pass: the template groups it planned, the ones it
	// started, the ones it finished, and the URLs behind them. A stage cut
	// short by its timeout reports these, because "nothing found" and "never
	// got there" must not look the same.
	GroupsTotal    int `json:"groups_total"`
	GroupsDone     int `json:"groups_done"`
	GroupsStarted  int `json:"groups_started"`
	TargetsTotal   int `json:"targets_total"`
	TargetsDone    int `json:"targets_done"`
	TargetsStarted int `json:"targets_started"`
}

type Options struct {
	TemplatesDir string            `json:"templates_dir"`
	Severities   []string          `json:"severities"`
	Tags         []string          `json:"tags"`
	ExcludeTags  []string          `json:"exclude_tags"`
	Concurrency  int               `json:"concurrency"`
	RateLimit    int               `json:"rate_limit"`
	Timeout      int               `json:"timeout"`
	Retries      int               `json:"retries"`
	Silent       bool              `json:"silent"`
	JSONL        bool              `json:"jsonl"`
	ProxyURL     string            `json:"proxy_url"`
	Headers      []string          `json:"headers"`
	Variables    map[string]string `json:"variables"`
	// MaxTargets caps how many prioritized targets are scanned. Applied after
	// priority sorting, so only the lowest-priority targets are dropped.
	MaxTargets int `json:"max_targets"`
}

func DefaultOptions() Options {
	return Options{
		Concurrency: 25,
		RateLimit:   150,
		Timeout:     10,
		Retries:     1,
		Silent:      true,
		JSONL:       true,
	}
}

func IsAvailable() bool {
	_, err := exec.LookPath("nuclei")
	return err == nil
}

// NucleiToolStatus reports nuclei availability for the dashboard tools panel.
type NucleiToolStatus struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
	Version   string `json:"version,omitempty"`
	Install   string `json:"install_hint,omitempty"`
}

const nucleiInstallHint = "install with: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"

// ReportNucleiStatus checks whether the nuclei engine is on PATH and reports
// its version, so the dashboard can tell the operator whether the post-crawl
// vulnerability pass will actually run.
func ReportNucleiStatus() NucleiToolStatus {
	st := NucleiToolStatus{Name: "nuclei", Install: nucleiInstallHint}
	p, err := exec.LookPath("nuclei")
	if err != nil {
		return st
	}
	st.Available, st.Path = true, p
	st.Version = nucleiVersion()
	return st
}

func nucleiVersion() string {
	out, err := exec.Command("nuclei", "-version").CombinedOutput()
	if err != nil {
		return ""
	}
	return parseNucleiVersion(string(out))
}

// parseNucleiVersion extracts the engine version from `nuclei -version` output,
// which mixes ANSI color codes with several informational lines.
func parseNucleiVersion(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = ansiRe.ReplaceAllString(line, "")
		line = strings.TrimSpace(line)
		idx := strings.Index(line, "Version:")
		if idx < 0 {
			continue
		}
		if v := strings.TrimSpace(line[idx+len("Version:"):]); v != "" {
			return v
		}
	}
	return ""
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func GetVersion() (string, error) {
	cmd := exec.Command("nuclei", "-version")
	// nuclei writes its version banner to stderr, not stdout.
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(output)), nil
}

func GetTemplatesDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "nuclei-templates"), nil
}

func Scan(ctx context.Context, targets []string, opts Options) (*ScanResult, error) {
	startedAt := time.Now()

	if !IsAvailable() {
		return nil, fmt.Errorf("nuclei not found in PATH")
	}

	args := []string{
		"-silent",
		"-jsonl",
		"-no-color",
		"-timeout", fmt.Sprintf("%d", opts.Timeout),
		"-retries", fmt.Sprintf("%d", opts.Retries),
		"-concurrency", fmt.Sprintf("%d", opts.Concurrency),
		"-rate-limit", fmt.Sprintf("%d", opts.RateLimit),
	}

	if opts.TemplatesDir != "" {
		args = append(args, "-t", opts.TemplatesDir)
	}

	if len(opts.Severities) > 0 {
		args = append(args, "-severity", strings.Join(opts.Severities, ","))
	}

	if len(opts.Tags) > 0 {
		args = append(args, "-tags", strings.Join(opts.Tags, ","))
	}

	if len(opts.ExcludeTags) > 0 {
		args = append(args, "-exclude-tags", strings.Join(opts.ExcludeTags, ","))
	}

	if opts.ProxyURL != "" {
		args = append(args, "-proxy", opts.ProxyURL)
	}

	for _, h := range opts.Headers {
		args = append(args, "-H", h)
	}

	for k, v := range opts.Variables {
		args = append(args, "-var", fmt.Sprintf("%s=%s", k, v))
	}

	for _, target := range targets {
		args = append(args, "-u", target)
	}

	cmd := exec.CommandContext(ctx, "nuclei", args...)
	configureExecProcGroup(cmd) // group kill: no orphaned template children on stop or timeout
	cmd.Env = append(os.Environ(), "NUCLEI_UPDATE_DISABLE=true")

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start nuclei: %w", err)
	}

	var results []Result
	var errors []string

	decoder := json.NewDecoder(stdout)
	for decoder.More() {
		var result Result
		if err := decoder.Decode(&result); err != nil {
			// A failed decode means the stream is no longer valid
			// JSONL (partial line when the process was killed, or
			// garbage on stdout). Retrying would spin forever on
			// the same broken stream, so stop reading it.
			errors = append(errors, fmt.Sprintf("decode error: %v", err))
			break
		}
		if result.Timestamp.IsZero() {
			result.Timestamp = time.Now()
		}
		result.normalise()
		results = append(results, result)
	}

	stderrBytes, _ := io.ReadAll(stderr)
	if len(stderrBytes) > 0 {
		errors = append(errors, strings.TrimSpace(string(stderrBytes)))
	}

	if err := cmd.Wait(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if exitErr.ExitCode() != 0 {
				errors = append(errors, fmt.Sprintf("nuclei exited with code %d: %v", exitErr.ExitCode(), err))
			}
		} else {
			errors = append(errors, fmt.Sprintf("nuclei wait error: %v", err))
		}
	}

	finishedAt := time.Now()
	return &ScanResult{
		ScanID:     fmt.Sprintf("nuclei-%d", startedAt.UnixNano()),
		Domain:     extractDomain(targets),
		Results:    results,
		Errors:     errors,
		StartedAt:  startedAt,
		FinishedAt: finishedAt,
		DurationMS: finishedAt.Sub(startedAt).Milliseconds(),
	}, nil
}

func extractDomain(targets []string) string {
	for _, t := range targets {
		if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
			u, err := url.Parse(t)
			if err == nil && u.Host != "" {
				return u.Host
			}
		}
	}
	if len(targets) > 0 {
		return targets[0]
	}
	return ""
}

func ScanFromFile(ctx context.Context, targetFile string, opts Options) (*ScanResult, error) {
	if !IsAvailable() {
		return nil, fmt.Errorf("nuclei not found in PATH")
	}

	args := []string{
		"-silent",
		"-jsonl",
		"-no-color",
		"-l", targetFile,
		"-timeout", fmt.Sprintf("%d", opts.Timeout),
		"-retries", fmt.Sprintf("%d", opts.Retries),
		"-concurrency", fmt.Sprintf("%d", opts.Concurrency),
		"-rate-limit", fmt.Sprintf("%d", opts.RateLimit),
	}

	if opts.TemplatesDir != "" {
		args = append(args, "-t", opts.TemplatesDir)
	}

	if len(opts.Severities) > 0 {
		args = append(args, "-severity", strings.Join(opts.Severities, ","))
	}

	if len(opts.Tags) > 0 {
		args = append(args, "-tags", strings.Join(opts.Tags, ","))
	}

	if len(opts.ExcludeTags) > 0 {
		args = append(args, "-exclude-tags", strings.Join(opts.ExcludeTags, ","))
	}

	if opts.ProxyURL != "" {
		args = append(args, "-proxy", opts.ProxyURL)
	}

	for _, h := range opts.Headers {
		args = append(args, "-H", h)
	}

	for k, v := range opts.Variables {
		args = append(args, "-var", fmt.Sprintf("%s=%s", k, v))
	}

	cmd := exec.CommandContext(ctx, "nuclei", args...)
	configureExecProcGroup(cmd) // group kill: no orphaned template children on stop or timeout
	cmd.Env = append(os.Environ(), "NUCLEI_UPDATE_DISABLE=true")

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start nuclei: %w", err)
	}

	var results []Result
	var errors []string

	decoder := json.NewDecoder(stdout)
	for decoder.More() {
		var result Result
		if err := decoder.Decode(&result); err != nil {
			// A failed decode means the stream is no longer valid
			// JSONL (partial line when the process was killed, or
			// garbage on stdout). Retrying would spin forever on
			// the same broken stream, so stop reading it.
			errors = append(errors, fmt.Sprintf("decode error: %v", err))
			break
		}
		if result.Timestamp.IsZero() {
			result.Timestamp = time.Now()
		}
		result.normalise()
		results = append(results, result)
	}

	stderrBytes, _ := io.ReadAll(stderr)
	if len(stderrBytes) > 0 {
		errors = append(errors, strings.TrimSpace(string(stderrBytes)))
	}

	if err := cmd.Wait(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if exitErr.ExitCode() != 0 {
				errors = append(errors, fmt.Sprintf("nuclei exited with code %d: %v", exitErr.ExitCode(), err))
			}
		} else {
			errors = append(errors, fmt.Sprintf("nuclei wait error: %v", err))
		}
	}

	finishedAt := time.Now()
	startedAt := time.Now()
	return &ScanResult{
		ScanID:     fmt.Sprintf("nuclei-%d", startedAt.UnixNano()),
		Domain:     "file",
		Results:    results,
		Errors:     errors,
		StartedAt:  startedAt,
		FinishedAt: finishedAt,
		DurationMS: finishedAt.Sub(startedAt).Milliseconds(),
	}, nil
}

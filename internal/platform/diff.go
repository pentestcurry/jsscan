package platform

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ScanDiff represents the difference between two scans
type ScanDiff struct {
	HostsAdded       []HostRow         `json:"hosts_added"`
	HostsRemoved     []HostRow         `json:"hosts_removed"`
	HostsChanged     []HostChange      `json:"hosts_changed"`
	URLsAdded        []URLRow          `json:"urls_added"`
	URLsRemoved      []URLRow          `json:"urls_removed"`
	ParamsAdded      []ParamRow        `json:"params_added"`
	ParamsRemoved    []ParamRow        `json:"params_removed"`
	SecretsAdded     []SecretRow       `json:"secrets_added"`
	SecretsRemoved   []SecretRow       `json:"secrets_removed"`
	NucleiAdded      []NucleiResultRow `json:"nuclei_added"`
	NucleiRemoved    []NucleiResultRow `json:"nuclei_removed"`
	JSContentChanged []JSContentChange `json:"js_content_changed"`
	TechHintsChanged []TechHintChange  `json:"tech_hints_changed"`
}

// HostChange represents a change in a host's properties
type HostChange struct {
	Host      string `json:"host"`
	OldStatus string `json:"old_status"`
	NewStatus string `json:"new_status"`
	OldTLS    string `json:"old_tls"`
	NewTLS    string `json:"new_tls"`
}

// JSContentChange represents a change in JavaScript content
type JSContentChange struct {
	URL        string  `json:"url"`
	OldHash    string  `json:"old_hash"`
	NewHash    string  `json:"new_hash"`
	Similarity float64 `json:"similarity"`  // 1.0 = identical bytes, 0 = different or unknown
	ChangeType string  `json:"change_type"` // "changed" or "unknown" (a hash is missing)
}

// TechHintChange represents a change in technology fingerprint
type TechHintChange struct {
	Host     string   `json:"host"`
	OldHints []string `json:"old_hints"`
	NewHints []string `json:"new_hints"`
	Added    []string `json:"added"`
	Removed  []string `json:"removed"`
}

// ComputeDiff computes the difference between two scans
func ComputeDiff(oldScan, newScan *Scan) *ScanDiff {
	diff := &ScanDiff{}

	// Create maps for efficient lookup
	oldHosts := make(map[string]HostRow)
	for _, h := range oldScan.Hosts {
		oldHosts[h.Host] = h
	}
	newHosts := make(map[string]HostRow)
	for _, h := range newScan.Hosts {
		newHosts[h.Host] = h
	}

	// Find added/removed/changed hosts
	for host, newH := range newHosts {
		if oldH, exists := oldHosts[host]; !exists {
			diff.HostsAdded = append(diff.HostsAdded, newH)
		} else {
			// Check for changes
			if oldH.Status != newH.Status ||
				(oldH.TLSValid != nil && newH.TLSValid != nil && *oldH.TLSValid != *newH.TLSValid) ||
				(oldH.TLSValid == nil && newH.TLSValid != nil) ||
				(oldH.TLSValid != nil && newH.TLSValid == nil) {
				oldTLS := "unknown"
				newTLS := "unknown"
				if oldH.TLSValid != nil {
					if *oldH.TLSValid {
						oldTLS = "valid"
					} else {
						oldTLS = "invalid"
					}
				}
				if newH.TLSValid != nil {
					if *newH.TLSValid {
						newTLS = "valid"
					} else {
						newTLS = "invalid"
					}
				}
				diff.HostsChanged = append(diff.HostsChanged, HostChange{
					Host:      host,
					OldStatus: oldH.Status,
					NewStatus: newH.Status,
					OldTLS:    oldTLS,
					NewTLS:    newTLS,
				})
			}
			// Check for tech hints changes
			oldHints := oldH.TechHints
			newHints := newH.TechHints
			if !slicesEqual(oldHints, newHints) {
				added, removed := diffSlice(oldHints, newHints)
				diff.TechHintsChanged = append(diff.TechHintsChanged, TechHintChange{
					Host:     host,
					OldHints: oldHints,
					NewHints: newHints,
					Added:    added,
					Removed:  removed,
				})
			}
		}
	}
	for host, oldH := range oldHosts {
		if _, exists := newHosts[host]; !exists {
			diff.HostsRemoved = append(diff.HostsRemoved, oldH)
		}
	}

	// URLs diff
	oldURLs := make(map[string]URLRow)
	for _, u := range oldScan.URLs {
		key := u.Host + "|" + u.URL + "|" + u.Kind
		oldURLs[key] = u
	}
	newURLs := make(map[string]URLRow)
	for _, u := range newScan.URLs {
		key := u.Host + "|" + u.URL + "|" + u.Kind
		newURLs[key] = u
	}
	for key, u := range newURLs {
		if _, exists := oldURLs[key]; !exists {
			diff.URLsAdded = append(diff.URLsAdded, u)
		}
	}
	for key, u := range oldURLs {
		if _, exists := newURLs[key]; !exists {
			diff.URLsRemoved = append(diff.URLsRemoved, u)
		}
	}

	// Params diff
	oldParams := make(map[string]ParamRow)
	for _, p := range oldScan.Params {
		key := p.Host + "|" + p.ParamName + "|" + p.SourceURL + "|" + p.ParamType
		oldParams[key] = p
	}
	newParams := make(map[string]ParamRow)
	for _, p := range newScan.Params {
		key := p.Host + "|" + p.ParamName + "|" + p.SourceURL + "|" + p.ParamType
		newParams[key] = p
	}
	for key, p := range newParams {
		if _, exists := oldParams[key]; !exists {
			diff.ParamsAdded = append(diff.ParamsAdded, p)
		}
	}
	for key, p := range oldParams {
		if _, exists := newParams[key]; !exists {
			diff.ParamsRemoved = append(diff.ParamsRemoved, p)
		}
	}

	// Secrets diff
	oldSecrets := make(map[string]SecretRow)
	for _, s := range oldScan.Secrets {
		key := s.Type + "|" + s.Value + "|" + s.SourceURL
		oldSecrets[key] = s
	}
	newSecrets := make(map[string]SecretRow)
	for _, s := range newScan.Secrets {
		key := s.Type + "|" + s.Value + "|" + s.SourceURL
		newSecrets[key] = s
	}
	for key, s := range newSecrets {
		if _, exists := oldSecrets[key]; !exists {
			diff.SecretsAdded = append(diff.SecretsAdded, s)
		}
	}
	for key, s := range oldSecrets {
		if _, exists := newSecrets[key]; !exists {
			diff.SecretsRemoved = append(diff.SecretsRemoved, s)
		}
	}

	// Nuclei diff
	oldNuclei := make(map[string]NucleiResultRow)
	for _, n := range oldScan.NucleiResults {
		key := n.TemplateID + "|" + n.Host + "|" + n.MatchedAt
		oldNuclei[key] = n
	}
	newNuclei := make(map[string]NucleiResultRow)
	for _, n := range newScan.NucleiResults {
		key := n.TemplateID + "|" + n.Host + "|" + n.MatchedAt
		newNuclei[key] = n
	}
	for key, n := range newNuclei {
		if _, exists := oldNuclei[key]; !exists {
			diff.NucleiAdded = append(diff.NucleiAdded, n)
		}
	}
	for key, n := range oldNuclei {
		if _, exists := newNuclei[key]; !exists {
			diff.NucleiRemoved = append(diff.NucleiRemoved, n)
		}
	}

	// JS Content diff (for JS files)
	oldJS := make(map[string]URLRow)
	for _, u := range oldScan.URLs {
		if u.Kind == "js" || u.Kind == "javascript" || strings.HasSuffix(u.URL, ".js") {
			oldJS[u.URL] = u
		}
	}
	newJS := make(map[string]URLRow)
	for _, u := range newScan.URLs {
		if u.Kind == "js" || u.Kind == "javascript" || strings.HasSuffix(u.URL, ".js") {
			newJS[u.URL] = u
		}
	}
	for url, newU := range newJS {
		if oldU, exists := oldJS[url]; exists {
			changeType := classifyJSChange(oldU.BodyHash, newU.BodyHash)
			if changeType == "unchanged" {
				continue
			}
			diff.JSContentChanged = append(diff.JSContentChanged, JSContentChange{
				URL:        url,
				OldHash:    oldU.BodyHash,
				NewHash:    newU.BodyHash,
				Similarity: calculateSimilarity(oldU.BodyHash, newU.BodyHash),
				ChangeType: changeType,
			})
		}
	}

	return diff
}

// MarshalJSON implements custom JSON marshaling for ScanDiff
func (d *ScanDiff) MarshalJSON() ([]byte, error) {
	type Alias ScanDiff
	return json.Marshal((*Alias)(d))
}

// GetDiffSummary returns a summary of the diff
func (d *ScanDiff) GetDiffSummary() map[string]int {
	return map[string]int{
		"hosts_added":     len(d.HostsAdded),
		"hosts_removed":   len(d.HostsRemoved),
		"hosts_changed":   len(d.HostsChanged),
		"urls_added":      len(d.URLsAdded),
		"urls_removed":    len(d.URLsRemoved),
		"secrets_added":   len(d.SecretsAdded),
		"secrets_removed": len(d.SecretsRemoved),
		"nuclei_added":    len(d.NucleiAdded),
		"nuclei_removed":  len(d.NucleiRemoved),
	}
}

// FormatDiffSummary returns a human-readable summary
func (d *ScanDiff) FormatDiffSummary() string {
	var parts []string
	if len(d.HostsAdded) > 0 {
		parts = append(parts, "+"+strings.Repeat("H", len(d.HostsAdded)))
	}
	if len(d.HostsRemoved) > 0 {
		parts = append(parts, "-"+strings.Repeat("H", len(d.HostsRemoved)))
	}
	if len(d.URLsAdded) > 0 {
		parts = append(parts, "+"+strings.Repeat("U", len(d.URLsAdded)))
	}
	if len(d.URLsRemoved) > 0 {
		parts = append(parts, "-"+strings.Repeat("U", len(d.URLsRemoved)))
	}
	if len(d.ParamsAdded) > 0 {
		parts = append(parts, "+"+strings.Repeat("P", len(d.ParamsAdded)))
	}
	if len(d.ParamsRemoved) > 0 {
		parts = append(parts, "-"+strings.Repeat("P", len(d.ParamsRemoved)))
	}
	if len(d.SecretsAdded) > 0 {
		parts = append(parts, "+"+strings.Repeat("S", len(d.SecretsAdded)))
	}
	if len(d.SecretsRemoved) > 0 {
		parts = append(parts, "-"+strings.Repeat("S", len(d.SecretsRemoved)))
	}
	if len(d.NucleiAdded) > 0 {
		parts = append(parts, "+"+strings.Repeat("N", len(d.NucleiAdded)))
	}
	if len(d.NucleiRemoved) > 0 {
		parts = append(parts, "-"+strings.Repeat("N", len(d.NucleiRemoved)))
	}
	if len(d.JSContentChanged) > 0 {
		parts = append(parts, "~"+strings.Repeat("J", len(d.JSContentChanged)))
	}
	if len(d.TechHintsChanged) > 0 {
		parts = append(parts, "~"+strings.Repeat("T", len(d.TechHintsChanged)))
	}
	if len(parts) == 0 {
		return "No changes"
	}
	return strings.Join(parts, " ")
}

// slicesEqual checks if two string slices are equal
func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// diffSlice returns added and removed elements between two slices
func diffSlice(old, new []string) (added, removed []string) {
	oldSet := make(map[string]bool)
	for _, v := range old {
		oldSet[v] = true
	}
	newSet := make(map[string]bool)
	for _, v := range new {
		newSet[v] = true
	}
	for v := range newSet {
		if !oldSet[v] {
			added = append(added, v)
		}
	}
	for v := range oldSet {
		if !newSet[v] {
			removed = append(removed, v)
		}
	}
	return added, removed
}

// calculateSimilarity reports how alike two recorded body hashes are. The diff runs
// over stored hashes, not bodies, so a pair can only be equal or not: 1.0 means the
// bytes are identical, 0 means they differ or one side has no hash. Comparing the two
// hex strings character-by-character — the previous approach — measured the hash text,
// which says nothing about the files behind it.
func calculateSimilarity(oldHash, newHash string) float64 {
	if oldHash != "" && oldHash == newHash {
		return 1.0
	}
	return 0.0
}

// classifyJSChange labels the relationship between two body hashes: "unchanged",
// "unknown" when either side has no hash, otherwise "changed". With no bodies at diff
// time there is nothing to measure, so no finer classification is honest.
func classifyJSChange(oldHash, newHash string) string {
	switch {
	case oldHash == "" || newHash == "":
		return "unknown"
	case oldHash == newHash:
		return "unchanged"
	default:
		return "changed"
	}
}

// WebhookConfig represents configuration for webhook notifications
type WebhookConfig struct {
	URL           string            `json:"url"`
	Headers       map[string]string `json:"headers,omitempty"`
	Secret        string            `json:"secret,omitempty"` // HMAC secret for signature
	Events        []string          `json:"events,omitempty"` // Filter events: "diff", "secrets", "nuclei", "all"
	Timeout       int               `json:"timeout"`          // seconds
	RetryAttempts int               `json:"retry_attempts"`
	RetryDelay    int               `json:"retry_delay"` // seconds
}

// DefaultWebhookConfig returns default webhook configuration
func DefaultWebhookConfig() WebhookConfig {
	return WebhookConfig{
		Timeout:       30,
		RetryAttempts: 3,
		RetryDelay:    5,
		Events:        []string{"all"},
	}
}

// WebhookPayload represents the payload sent to webhooks
type WebhookPayload struct {
	EventType      string            `json:"event_type"` // "scan_diff", "new_secrets", "new_vulns"
	ScanID         string            `json:"scan_id"`
	Domain         string            `json:"domain"`
	Timestamp      time.Time         `json:"timestamp"`
	Diff           *ScanDiff         `json:"diff,omitempty"`
	Secrets        []SecretRow       `json:"secrets,omitempty"`
	NucleiFindings []NucleiResultRow `json:"nuclei_findings,omitempty"`
	Summary        map[string]int    `json:"summary"`
}

// SendWebhook sends a webhook notification with the diff payload
func (d *ScanDiff) SendWebhook(ctx context.Context, cfg WebhookConfig, scanID, domain string) error {
	payload := WebhookPayload{
		EventType: "scan_diff",
		ScanID:    scanID,
		Domain:    domain,
		Timestamp: time.Now(),
		Diff:      d,
		Summary:   d.GetDiffSummary(),
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	client := &http.Client{
		Timeout: time.Duration(cfg.Timeout) * time.Second,
	}

	var lastErr error
	for attempt := 0; attempt <= cfg.RetryAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(cfg.RetryDelay) * time.Second):
			}
		}

		req, err := http.NewRequestWithContext(ctx, "POST", cfg.URL, bytes.NewReader(body))
		if err != nil {
			lastErr = fmt.Errorf("create request: %w", err)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "JS-Scanner/1.0")
		for k, v := range cfg.Headers {
			req.Header.Set(k, v)
		}

		// Add HMAC signature if secret provided
		if cfg.Secret != "" {
			sig := computeHMAC(cfg.Secret, body)
			req.Header.Set("X-JS-Scanner-Signature", sig)
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("send request: %w", err)
			continue
		}
		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return fmt.Errorf("webhook failed after %d attempts: %w", cfg.RetryAttempts+1, lastErr)
}

// computeHMAC returns the HMAC-SHA256 of data keyed with secret, formatted as
// "sha256=<hex>" — the same convention GitHub and Stripe use for webhook signatures.
func computeHMAC(secret string, data []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(data)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

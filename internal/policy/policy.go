// Package policy is the deterministic two-tier public-by-design engine that
// fills scan_secrets.policy_status. Tier 0 strips bundled UI constants (SVG
// path data, CSS-module class names, webpack map keys, third-party bootstrap
// config). Tier A demotes values public by design: Stripe publishable keys,
// reCAPTCHA site keys, Mapbox pk. keys, Algolia search keys paired with their
// app id, GA4 Measurement Protocol secrets paired with a measurement id. Tier
// B reads decoded structure: privileged JWT roles escalate, anon roles wait
// for a scope bind, AWS presigned URLs split by lifetime.
package policy

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"jsscan/internal/introspect"
)

// Status values stored in scan_secrets.policy_status.
const (
	StatusUnclassified = "UNCLASSIFIED"
	StatusDemoted      = "DEMOTED_PUBLIC"
	StatusNeedsBind    = "NEEDS_SCOPE_BIND"
	StatusEscalated    = "ESCALATED_CRITICAL"
	StatusInvalid      = "INVALID_CHECKSUM"
)

// Peer is a companion finding from the same body — Type+Value of a different
// detector row — used to bind composite credentials such as
// measurement_id ↔ api_secret or AKIA ↔ secret access key.
type Peer struct {
	Type, Value string
}

// Finding is one stored secret row reduced to what policy reads.
type Finding struct {
	Type      string
	Value     string
	Context   string
	SourceURL string
	Peers     []Peer
}

// Meta is the introspection result for the same row.
type Meta struct {
	Claims     introspect.Claims
	AWSAccount string
	GHChecksum string
}

type Result struct {
	Status string
	Reason string
}

var (
	cssModuleRe  = regexp.MustCompile(`^[A-Za-z][\w$-]*__(?:[\w$-]+)(?:__[\w$-]+)*$`)
	moduleKeyRe  = regexp.MustCompile(`^m\d+_[\w$.]{4,}$`)
	recaptchaRe  = regexp.MustCompile(`^6L[0-9A-Za-z_-]{34,}$`)
	hex32Re      = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	secretWordRe = regexp.MustCompile(`(?i)secret|token|password|passwd|credential|api[-_]?key|bearer|session`)
	uuidRe       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Classify runs Tier 0 → checksum → Tier A → Tier B; first match wins.
func Classify(f Finding, m Meta) Result {
	if r := tier0Noise(f); r.Status != "" {
		return r
	}
	if m.GHChecksum == "invalid" {
		return Result{StatusInvalid, "github classic token CRC32 mismatch — provably fake"}
	}
	if r := tierAPublic(f); r.Status != "" {
		return r
	}
	out := tierBScoped(f, m)
	if out.Status == "" {
		out.Status = StatusUnclassified
	}
	return out
}

// tier0Noise drops bundled UI constants. Only the unnamed high-entropy family
// is in scope; typed provider findings are never touched.
func tier0Noise(f Finding) Result {
	if f.Type != "high_entropy_string" {
		return Result{}
	}
	if strings.HasPrefix(f.Context, "<path") {
		return Result{StatusDemoted, "svg path constant"}
	}
	if strings.Contains(f.Context, "go-mpulse.net/boomerang") ||
		strings.HasPrefix(f.Context, "NPRL.registerInlineScript") ||
		strings.HasPrefix(f.Context, "HelpCenter.internal") {
		return Result{StatusDemoted, "third-party bootstrap config constant"}
	}
	v := f.Value
	if secretWordRe.MatchString(v) {
		return Result{} // never argue with a value whose own name speaks of a credential
	}
	switch {
	case strings.HasPrefix(v, "uuid-") && uuidRe.MatchString(strings.TrimPrefix(v, "uuid-")):
		return Result{StatusDemoted, "svg/uuid asset constant"}
	case strings.HasPrefix(v, "hc-") && len(v) >= 41:
		return Result{StatusDemoted, "cdn blob hash constant"}
	case cssModuleRe.MatchString(v) && len(v) >= 20:
		return Result{StatusDemoted, "bundled CSS-module class name"}
	case moduleKeyRe.MatchString(v):
		return Result{StatusDemoted, "bundled module map key"}
	case len(v) >= 26 && alphabetConstant(v):
		return Result{StatusDemoted, "alphabet constant table"}
	}
	return Result{}
}

// alphabetConstant reports whether a high-entropy value is one of the lookup
// alphabets that bundlers ship with crypto libraries. Three shapes, each seen
// in the 2026-10 corpus ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij…", the nanoid
// table "useandom-26T198340PX75pxJACKVERYMINDB…", "ModuleSymbhasOwnPr-0123456789…"):
// a non-decreasing character run of 10+ chars, an identical substring repeated
// three consecutive times, or a 10+ char ladder of consecutive digits. All are
// astronomically unlikely inside a genuinely random token.
func alphabetConstant(v string) bool {
	// sorted non-decreasing run of 10+
	var run int
	for i := 1; i < len(v); i++ {
		if v[i] >= v[i-1] {
			run++
			if run >= 9 {
				return true
			}
			continue
		}
		run = 0
	}
	// identical substring repeated three consecutive times
	for w := 2; w <= 12; w++ {
		for i := 0; i+3*w <= len(v); i++ {
			if v[i:i+w] == v[i+w:i+2*w] && v[i:i+w] == v[i+2*w:i+3*w] {
				return true
			}
		}
	}
	// digit/letter ladder: a run of 10 consecutive code points
	for i := 0; i+10 <= len(v); i++ {
		ok := true
		for j := 1; j < 10; j++ {
			if int(v[i+j])-int(v[i+j-1]) != 1 {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// tierAPublic flags values public by design — they cannot authenticate a
// principal regardless of scope.
func tierAPublic(f Finding) Result {
	switch f.Type {
	case "stripe_publishable_key", "stripe_publishable_key_test":
		return Result{StatusDemoted, "publishable Stripe key — designed for the browser"}
	case "ga4_api_secret":
		// This type only ever exists for paired measurement_id + api_secret
		// bodies, which the ingest-side detector guarantees.
		return Result{StatusDemoted, "GA4 Measurement Protocol secret — public by design"}
	}
	v := f.Value
	switch {
	case strings.HasPrefix(v, "pk.") && len(v) > 30 && !strings.Contains(v, " "):
		return Result{StatusDemoted, "publishable Mapbox key"}
	case f.Type == "access_token" && uuidRe.MatchString(v) &&
		strings.Contains(f.Context, "/web/image/") && strings.Contains(f.Context, "access_token="):
		// Per-attachment capability tokens (odoo-style): they arrive embedded in
		// the public HTML of the very asset they unlock, so every browser that
		// already received the page already received the token.
		return Result{StatusDemoted, "media capability token shipped in public markup"}
	case f.Type == "high_entropy_string" && recaptchaRe.MatchString(v):
		return Result{StatusDemoted, "reCAPTCHA site key"}
	case f.Type == "high_entropy_string" && hex32Re.MatchString(v):
		for _, p := range f.Peers {
			if p.Type == "algolia_app_id" || strings.Contains(strings.ToLower(p.Value), "algolia") {
				return Result{StatusDemoted, "Algolia search-only key (paired app id)"}
			}
		}
	}
	return Result{}
}

// tierBScoped reads decoded structure: privileged roles escalate, anon waits
// for scope evidence, AWS pairs surface their own facts.
func tierBScoped(f Finding, m Meta) Result {
	switch f.Type {
	case "supabase_service_role_jwt":
		return Result{StatusEscalated, "service_role JWT — bypasses row-level security"}
	case "jwt", "high_entropy_string":
		// The typed row and the unnamed eyJ-shaped bucket share the same checks:
		// role escalation reads actual decoded claims (Meta.Claims.Valid gates
		// the path), never a shape guess.
		if !m.Claims.Valid {
			break
		}
		switch m.Claims.Role {
		case "service_role", "admin", "service-account", "service_account":
			return Result{StatusEscalated, "JWT carries privileged role '" + m.Claims.Role + "'"}
		case "anon":
			return Result{StatusNeedsBind, "anon role — wait for privileged-endpoint bind"}
		}
	case "aws_access_key_id":
		if containsPeer(f.Peers, "aws_secret_access_key") && m.AWSAccount != "" {
			return Result{StatusNeedsBind, "long-term key pair (account " + m.AWSAccount + ") — bind to scope"}
		}
	case "credential_in_url":
		return presigned(f)
	}
	return Result{}
}

// presigned splits AWS SIGv4 query credentials by lifetime: a short-lived GET
// asset URL is public by design, a long-lived signature is not.
func presigned(f Finding) Result {
	s := f.Value + " " + f.Context
	if !strings.Contains(s, "X-Amz") {
		return Result{}
	}
	switch e := presignExpires(s); {
	case e > 24*time.Hour:
		return Result{StatusEscalated, "presigned URL lives " + e.String()}
	case e > 0 && e <= time.Hour:
		return Result{StatusDemoted, "short-lived presigned asset URL"}
	default:
		return Result{StatusNeedsBind, "presigned URL — lifetime unknown"}
	}
}

var expiresRe = regexp.MustCompile(`X-Amz-Expires[="%&]+([0-9]+)`)

func presignExpires(s string) time.Duration {
	m := expiresRe.FindStringSubmatch(s)
	if m == nil {
		return 0
	}
	sec, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return time.Duration(sec) * time.Second
}

func containsPeer(peers []Peer, t string) bool {
	for _, p := range peers {
		if p.Type == t {
			return true
		}
	}
	return false
}

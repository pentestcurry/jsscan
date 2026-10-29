package enum

import (
	"net/url"
	"strings"
)

// Normalization lives here, in one place, so every source is held to the same standard.
//
// Six tools return six shapes of the same host: bare names, names with ports, URLs, names
// with trailing dots, uppercase from a cert's SAN field, and occasionally a wildcard
// pattern that is not a host at all. Dedupe across unnormalised records reports a merge
// that never happened — 259 real names become 4,000 apparent duplicates.

// NormalizeDomain canonicalises a root domain, returning "" if it cannot be one.
func NormalizeDomain(raw string) string {
	s := trimToHost(raw)
	if s == "" {
		return ""
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if !validHostname(s) {
		return ""
	}
	return s
}

// NormalizeSubdomain canonicalises one candidate name.
//
// It returns the name, the wildcard pattern it was expanded from if any, and whether the
// record survived at all. Records that are not hostnames are rejected rather than coerced:
// a tool printing "api.example.com:443/health?x=1" should not yield a candidate called that.
func NormalizeSubdomain(raw string) (name, wildcardParent string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", false
	}

	var parent string
	if IsWildcardRecord(s) {
		s = strings.TrimSpace(strings.TrimPrefix(s, "*."))
		if p := NormalizeDomain(s); p != "" {
			parent = "*." + p
		}
	}

	s = trimToHost(s)
	if s == "" {
		return "", "", false
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if !validHostname(s) {
		return "", "", false
	}
	return s, parent, true
}

// IsWildcardRecord reports whether a record is a pattern like "*.example.com".
//
// A pattern is not a host. It can never be connected to, so it must never reach the output
// as a candidate — a stage downstream would try to resolve it and either fail confusingly
// or, worse, record the failure as "this host is dead".
func IsWildcardRecord(r string) bool {
	return strings.HasPrefix(strings.TrimSpace(r), "*.")
}

// trimToHost reduces a record to its host component.
func trimToHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return ""
		}
		return strings.TrimSuffix(u.Hostname(), ".")
	}
	// A bare record may still carry a port, path, query or userinfo. Take the authority.
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(s, ".")
}

// validHostname applies the structural rules that matter: no empty labels, no label over
// 63 bytes, nothing a resolver will reject.
//
// This is deliberately not a full RFC 1123 validator. The goal is to reject records that
// clearly are not hostnames, not to reimplement a resolver — and an over-strict validator
// here would silently drop real findings, which is the worse failure.
func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	dot := strings.LastIndexByte(h, '.')
	if dot < 0 {
		// A bare label is a hostname fragment, not a domain we enumerated.
		return false
	}
	// The rightmost label must be alphabetic: TLDs are. This is what rejects a stray
	// "1.2.3.4" address or a sentence fragment that happened to look dotted.
	tld := h[dot+1:]
	if len(tld) < 2 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if c := tld[i]; !isAlpha(c) {
			return false
		}
	}
	// Walk the labels in place rather than splitting: Split allocates a slice per hostname,
	// and this runs once per record across every source — 20k allocations on a typical run.
	labelLen := 0
	for i := 0; i <= len(h); i++ {
		if i < len(h) && h[i] != '.' {
			if !isLabelByte(h[i]) {
				return false
			}
			labelLen++
			continue
		}
		if labelLen == 0 || labelLen > 63 {
			return false
		}
		labelLen = 0
	}
	return true
}

func isAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isLabelByte(c byte) bool {
	return isAlpha(c) || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

func underDomain(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

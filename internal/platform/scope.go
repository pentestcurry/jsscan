package platform

import (
	"regexp"
	"strings"
)

var (
	// numberedPrefix matches "1.", "12)", "3 -", "4:" at the start of a line.
	numberedPrefix = regexp.MustCompile(`(?i)^\s*(?:\d+[.)\-:\]]\s*|\d+\s+)`)
	bulletPrefix   = regexp.MustCompile(`(?i)^\s*[-*•]\s+`)
)

// ParseExcludeText turns a pasted out-of-scope list into normalized hostnames.
//
// Accepts forms like:
//
//  1. staging.example.com
//  2. old.example.com
//     - vendor.example.com
//     plain.example.com
//
// Bare numbers / empty lines are ignored.
func ParseExcludeText(text string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		h := normalizeExcludeLine(line)
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out
}

func normalizeExcludeLine(line string) string {
	s := strings.TrimSpace(line)
	if s == "" {
		return ""
	}
	s = numberedPrefix.ReplaceAllString(s, "")
	s = bulletPrefix.ReplaceAllString(s, "")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Lone integers left after stripping ("3", "4") are not hosts.
	if isAllDigits(s) {
		return ""
	}
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".")
	// Drop scheme/path if someone pastes a URL.
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if s == "" || !strings.Contains(s, ".") {
		return ""
	}
	return s
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ApplyHostExclusions marks hosts that appear in the exclude set.
// Matching is case-insensitive exact hostname equality.
func ApplyHostExclusions(hosts []HostRow, exclude []string) (marked []HostRow, removed, stillAlive int) {
	ex := map[string]struct{}{}
	for _, h := range exclude {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			ex[h] = struct{}{}
		}
	}
	marked = make([]HostRow, len(hosts))
	for i, h := range hosts {
		hh := h
		if _, ok := ex[strings.ToLower(h.Host)]; ok {
			hh.OutOfScope = true
			removed++
		} else if h.Status == "alive" {
			stillAlive++
		}
		marked[i] = hh
	}
	return marked, removed, stillAlive
}

// ParseURLExcludeText accepts hosts and full URLs (with optional numbering).
func ParseURLExcludeText(text string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		p := normalizeURLExcludeLine(line)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func normalizeURLExcludeLine(line string) string {
	s := strings.TrimSpace(line)
	if s == "" {
		return ""
	}
	s = numberedPrefix.ReplaceAllString(s, "")
	s = bulletPrefix.ReplaceAllString(s, "")
	s = strings.TrimSpace(s)
	if s == "" || isAllDigits(s) {
		return ""
	}
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".")
	// Keep path if present (full URL exclude); otherwise treat as host.
	if strings.Contains(s, "://") {
		if i := strings.Index(s, "://"); i >= 0 {
			rest := s[i+3:]
			if j := strings.IndexAny(rest, "?#"); j >= 0 {
				rest = rest[:j]
			}
			return strings.TrimSuffix(s[:i+3]+rest, "/")
		}
	}
	// Host-only (may have been pasted as URL without scheme).
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		hostPart := s[:i]
		pathPart := s[i:]
		if strings.Contains(hostPart, ".") {
			return hostPart + strings.TrimSuffix(pathPart, "/")
		}
	}
	return normalizeExcludeLine(line)
}

// ApplyURLExclusions marks URLs whose host or URL matches an exclude entry.
// Host exclusions from the alive stage are also applied.
func ApplyURLExclusions(urls []URLRow, urlExclude, hostExclude []string) (marked []URLRow, removed int) {
	hosts := map[string]struct{}{}
	exact := map[string]struct{}{}
	add := func(raw string) {
		raw = strings.ToLower(strings.TrimSpace(raw))
		if raw == "" {
			return
		}
		if strings.Contains(raw, "://") || strings.Contains(raw, "/") {
			exact[strings.TrimSuffix(raw, "/")] = struct{}{}
			// Also exclude by host of a full URL entry.
			rest := raw
			if i := strings.Index(rest, "://"); i >= 0 {
				rest = rest[i+3:]
			}
			if j := strings.IndexAny(rest, "/?#"); j >= 0 {
				hosts[rest[:j]] = struct{}{}
			} else {
				hosts[rest] = struct{}{}
			}
			return
		}
		hosts[raw] = struct{}{}
	}
	for _, e := range urlExclude {
		add(e)
	}
	for _, e := range hostExclude {
		add(e)
	}
	marked = make([]URLRow, len(urls))
	for i, u := range urls {
		uu := u
		key := strings.ToLower(strings.TrimSuffix(u.URL, "/"))
		host := strings.ToLower(u.Host)
		if host == "" {
			host = hostFromURL(u.URL)
		}
		if _, ok := exact[key]; ok {
			uu.OutOfScope = true
			removed++
		} else if _, ok := hosts[host]; ok {
			uu.OutOfScope = true
			removed++
		}
		marked[i] = uu
	}
	return marked, removed
}

func hostFromURL(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if j := strings.IndexAny(s, "/?#:"); j >= 0 {
		s = s[:j]
	}
	return s
}

func urlScopeStats(urls []URLRow) *URLScopeStats {
	st := &URLScopeStats{Total: len(urls)}
	for _, u := range urls {
		if u.OutOfScope {
			st.ExcludedCount++
			continue
		}
		st.InScope++
		if u.Kind == "js" {
			st.JSInScope++
		}
		if u.Kind == "route" {
			st.RouteCandidates++
		}
	}
	return st
}

func markUnscannedURLs(urls []URLRow, hosts []HostRow) []URLRow {
	allowed := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		if h.Status == "alive" && !h.OutOfScope {
			allowed[strings.ToLower(h.Host)] = struct{}{}
		}
	}
	for i := range urls {
		if _, ok := allowed[strings.ToLower(urls[i].Host)]; !ok {
			urls[i].OutOfScope = true
		}
	}
	return urls
}

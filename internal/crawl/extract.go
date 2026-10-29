package crawl

import (
	"encoding/xml"
	"net/url"
	"regexp"
	"strings"
)

var (
	reHref   = regexp.MustCompile(`(?i)<(?:a|area|link)\b[^>]*\bhref\s*=\s*["']([^"']+)["']`)
	reAction = regexp.MustCompile(`(?i)<form\b[^>]*\baction\s*=\s*["']([^"']+)["']`)
	reScript = regexp.MustCompile(`(?i)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']`)
	reTitle  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reAbsURL = regexp.MustCompile(`https?://[^\s"'<>]+`)

	reScriptTag     = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	reScriptSrcAttr = regexp.MustCompile(`(?i)\bsrc\s*=`)
)

type extracted struct {
	Links   []string // same-host follow candidates
	Scripts []string // script src (may be external)
	Title   string
}

// extractInlineScripts returns the bodies of inline <script> blocks (those
// without a src attribute), which commonly hold API keys and runtime config.
func extractInlineScripts(body string) []string {
	var out []string
	for _, m := range reScriptTag.FindAllStringSubmatch(body, -1) {
		if reScriptSrcAttr.MatchString(m[1]) {
			continue
		}
		if js := strings.TrimSpace(m[2]); js != "" {
			out = append(out, js)
		}
	}
	return out
}

func extractHTML(base *url.URL, body string) extracted {
	var out extracted
	if m := reTitle.FindStringSubmatch(body); len(m) == 2 {
		out.Title = strings.TrimSpace(stripTags(m[1]))
	}
	seen := map[string]struct{}{}
	addLink := func(raw string) {
		abs := resolveRef(base, raw)
		if abs == "" {
			return
		}
		if _, ok := seen[abs]; ok {
			return
		}
		seen[abs] = struct{}{}
		out.Links = append(out.Links, abs)
	}
	addScript := func(raw string) {
		abs := resolveRef(base, raw)
		if abs == "" {
			return
		}
		if _, ok := seen["s:"+abs]; ok {
			return
		}
		seen["s:"+abs] = struct{}{}
		out.Scripts = append(out.Scripts, abs)
	}
	for _, m := range reHref.FindAllStringSubmatch(body, -1) {
		addLink(m[1])
	}
	for _, m := range reAction.FindAllStringSubmatch(body, -1) {
		addLink(m[1])
	}
	for _, m := range reScript.FindAllStringSubmatch(body, -1) {
		addScript(m[1])
	}
	// Bare .js URLs in page text / inline config.
	for _, m := range reAbsURL.FindAllString(body, -1) {
		if isJSURL(m) {
			addScript(m)
		}
	}
	return out
}

func resolveRef(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "#") || strings.HasPrefix(strings.ToLower(ref), "javascript:") ||
		strings.HasPrefix(strings.ToLower(ref), "mailto:") || strings.HasPrefix(strings.ToLower(ref), "tel:") ||
		strings.HasPrefix(strings.ToLower(ref), "data:") {
		return ""
	}
	u, err := base.Parse(ref)
	if err != nil {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	u.Fragment = ""
	return u.String()
}

func stripTags(s string) string {
	var b strings.Builder
	in := false
	for _, r := range s {
		switch {
		case r == '<':
			in = true
		case r == '>':
			in = false
		case !in:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

type robotsRule struct {
	allow       bool
	pattern     string
	matcher     *regexp.Regexp
	specificity int
}

func parseRobotsPolicy(body string) []robotsRule {
	var rules []robotsRule
	var agents []string
	var group []robotsRule
	active, hadDirective := false, false
	flush := func() { rules = append(rules, group...); group = nil }
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		switch key {
		case "user-agent":
			if hadDirective {
				flush()
				agents = nil
				active, hadDirective = false, false
			}
			agents = append(agents, strings.ToLower(value))
			active = active || value == "*" || strings.Contains(strings.ToLower(userAgent), strings.ToLower(value))
		case "allow", "disallow":
			if len(agents) == 0 {
				continue
			}
			hadDirective = true
			if !active || value == "" || len(rules)+len(group) >= 1000 {
				continue
			}
			matcher, specificity := compileRobotsPattern(value)
			group = append(group, robotsRule{allow: key == "allow", pattern: value, matcher: matcher, specificity: specificity})
		}
	}
	flush()
	return rules
}

func compileRobotsPattern(pattern string) (*regexp.Regexp, int) {
	anchored := strings.HasSuffix(pattern, "$")
	if anchored {
		pattern = strings.TrimSuffix(pattern, "$")
	}
	var re strings.Builder
	re.WriteByte('^')
	for _, r := range pattern {
		if r == '*' {
			re.WriteString(".*")
		} else {
			re.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	if anchored {
		re.WriteByte('$')
	}
	return regexp.MustCompile(re.String()), len(strings.ReplaceAll(pattern, "*", ""))
}

func parseRobots(base *url.URL, body string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if !strings.HasPrefix(lower, "sitemap:") {
			continue
		}
		raw := strings.TrimSpace(line[len("Sitemap:"):])
		if i := strings.Index(lower, "sitemap:"); i >= 0 {
			raw = strings.TrimSpace(line[i+len("sitemap:"):])
		}
		abs := resolveRef(base, raw)
		if abs == "" {
			continue
		}
		if _, ok := seen[abs]; ok {
			continue
		}
		seen[abs] = struct{}{}
		out = append(out, abs)
	}
	return out
}

type sitemapURLSet struct {
	XMLName xml.Name `xml:"urlset"`
	URLs    []struct {
		Loc string `xml:"loc"`
	} `xml:"url"`
}

type sitemapIndex struct {
	XMLName  xml.Name `xml:"sitemapindex"`
	Sitemaps []struct {
		Loc string `xml:"loc"`
	} `xml:"sitemap"`
}

func parseSitemap(base *url.URL, body string) []string {
	body = strings.TrimSpace(body)
	var out []string
	seen := map[string]struct{}{}
	add := func(raw string) {
		abs := resolveRef(base, raw)
		if abs == "" {
			return
		}
		if _, ok := seen[abs]; ok {
			return
		}
		seen[abs] = struct{}{}
		out = append(out, abs)
	}
	var idx sitemapIndex
	if err := xml.NewDecoder(strings.NewReader(body)).Decode(&idx); err == nil && len(idx.Sitemaps) > 0 {
		for _, s := range idx.Sitemaps {
			add(s.Loc)
		}
		return out
	}
	var set sitemapURLSet
	if err := xml.NewDecoder(strings.NewReader(body)).Decode(&set); err == nil {
		for _, u := range set.URLs {
			add(u.Loc)
		}
		return out
	}
	// Fallback: scrape locs loosely.
	reLoc := regexp.MustCompile(`(?i)<loc>\s*([^<]+)\s*</loc>`)
	for _, m := range reLoc.FindAllStringSubmatch(body, -1) {
		add(m[1])
	}
	return out
}

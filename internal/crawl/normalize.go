package crawl

import (
	"net/url"
	"path"
	"strings"
)

var junkExt = map[string]struct{}{
	".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".webp": {}, ".svg": {}, ".ico": {},
	".css": {}, ".woff": {}, ".woff2": {}, ".ttf": {}, ".eot": {}, ".otf": {},
	".zip": {}, ".gz": {}, ".tgz": {}, ".rar": {}, ".7z": {}, ".tar": {},
	".pdf": {}, ".doc": {}, ".docx": {}, ".xls": {}, ".xlsx": {}, ".ppt": {}, ".pptx": {},
	".mp3": {}, ".mp4": {}, ".avi": {}, ".mov": {}, ".webm": {}, ".mkv": {},
	".exe": {}, ".dmg": {}, ".iso": {}, ".bin": {},
}

var trackingParams = map[string]struct{}{
	"fbclid": {}, "gclid": {}, "gclsrc": {}, "dclid": {}, "msclkid": {},
	"mc_cid": {}, "mc_eid": {}, "_ga": {}, "_gl": {}, "yclid": {},
}

var logoutHints = []string{
	"/logout", "/signout", "/sign-out", "/log-out", "/sign_out", "/log_out",
}

// NormalizeURL cleans a URL for crawl dedupe: lowercase host, drop fragment,
// strip tracking query params. Returns empty string if unusable.
func NormalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	// Prefer https key for same-host dedupe across schemes.
	keyScheme := "https"
	port := u.Port()
	hostPort := host
	if port != "" && port != "80" && port != "443" {
		hostPort = host + ":" + port
		keyScheme = scheme
	}
	u.Scheme = keyScheme
	u.Host = hostPort
	u.Fragment = ""
	u.RawFragment = ""
	q := u.Query()
	for k := range q {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "utm_") {
			q.Del(k)
			continue
		}
		if _, ok := trackingParams[lk]; ok {
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	// Collapse empty path to /
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}

// DisplayURL restores a fetchable URL using the preferred scheme for the host.
func DisplayURL(normalized, preferredScheme string) string {
	u, err := url.Parse(normalized)
	if err != nil {
		return normalized
	}
	if preferredScheme == "http" || preferredScheme == "https" {
		u.Scheme = preferredScheme
	}
	return u.String()
}

func isJunkPath(p string) bool {
	p = strings.ToLower(p)
	ext := path.Ext(strings.Split(p, "?")[0])
	if _, ok := junkExt[ext]; ok {
		return true
	}
	for _, h := range logoutHints {
		if strings.Contains(p, h) {
			return true
		}
	}
	return false
}

func isJSURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	return strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs") || strings.Contains(p, ".js?")
}

// isTextContent reports whether a response content type is textual, i.e. worth
// scanning for secrets. An empty type is treated as text.
func isTextContent(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "" {
		return true
	}
	if strings.HasPrefix(ct, "text/") {
		return true
	}
	for _, sub := range []string{"json", "xml", "javascript", "yaml", "csv", "x-www-form-urlencoded"} {
		if strings.Contains(ct, sub) {
			return true
		}
	}
	return false
}

// looksLikeText reports whether a body is plausibly textual, so a script or config
// file served as application/octet-stream is still scanned for secrets. Judged on the
// first 512 bytes; binary content fails this comfortably.
func looksLikeText(body string) bool {
	if body == "" {
		return false
	}
	sample := body
	if len(sample) > 512 {
		sample = sample[:512]
	}
	printable := 0
	for i := 0; i < len(sample); i++ {
		if c := sample[i]; c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c < 0x7f) {
			printable++
		}
	}
	return printable*100/len(sample) >= 85
}

func priorityOf(raw string) int {
	// Lower number = higher priority.
	u, err := url.Parse(raw)
	if err != nil {
		return 50
	}
	p := strings.ToLower(u.Path)
	base := path.Base(p)
	if base == "robots.txt" {
		return 0
	}
	if base == "sitemap.xml" || strings.Contains(p, "sitemap") {
		return 1
	}
	if isJSURL(raw) {
		return 2
	}
	if strings.Contains(p, "/api/") || strings.HasPrefix(p, "/api") {
		return 3
	}
	if strings.Contains(p, "swagger") || strings.Contains(p, "openapi") || strings.Contains(p, "graphql") {
		return 4
	}
	return 20
}

func sameHost(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	ha := strings.ToLower(ua.Hostname())
	hb := strings.ToLower(ub.Hostname())
	return ha != "" && ha == hb
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

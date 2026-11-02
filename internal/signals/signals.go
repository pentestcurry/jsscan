// Package signals turns bytes the pipeline already holds into labelled findings.
//
// It is a leaf: it imports the standard library and nothing else. Both internal/crawl
// and internal/live import it, and it imports neither, so there is no cycle.
//
// Two kinds of analyzer live here. The passive ones take something the pipeline has
// already fetched — response headers, a body, a URL — and say what is notable about it
// without issuing a single request. The confirmers at the bottom of the file do make
// requests, but only GET, only one canary per request, and only when the scan
// explicitly asked for confirmation; the caller enforces the caps.
//
// Nothing here exploits anything. A finding is a fact plus one sentence. The sharpest
// thing the file does is send the canary "jsscan<8 hex>" as a parameter and observe
// whether it comes back — no script, SQL, or template payload is ever sent.
package signals

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Finding kinds.
const (
	KindHeader      = "header"
	KindCookie      = "cookie"
	KindJWT         = "jwt"
	KindDOMSink     = "dom_sink"
	KindPostMessage = "postmessage"
	KindProto       = "proto"
	KindReflect     = "reflect"
	KindRedirect    = "redirect"
	KindCORS        = "cors"
	KindCache       = "cache"
	KindMiddleware  = "middleware_bypass"
	KindLeak        = "leak"
	KindOpenAPI     = "openapi"
	KindGraphQL     = "graphql"
	KindWAF         = "waf"
	KindDelta       = "delta"
	KindBlast       = "blast"
)

// Severities.
const (
	SevInfo   = "info"
	SevLow    = "low"
	SevMedium = "medium"
	SevHigh   = "high"
)

// Finding is one observation. Score is filled in by Score; everything else is set by
// the analyzer that produced it. URL is the exact URL the evidence came from, and for
// an active finding it is the exact request that was sent — which is what the report
// renders as the proof-of-concept line.
type Finding struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Score    int    `json:"score"`
	Host     string `json:"host"`
	URL      string `json:"url"`
	Param    string `json:"param,omitempty"`
	Evidence string `json:"evidence"`
	Detail   string `json:"detail"`
}

// DedupeHostFindings collapses host-level findings (kind "header") to one row
// per (kind, host, evidence). A missing CSP is a fact about the host, not about
// every URL it serves: the crawl sees it on each page, and the estate recorded
// 122,795 rows for 10,743 facts (91% repetition). The first occurrence is kept
// and its URL is the evidence. seen is caller-owned and shared across a run's
// callbacks (they run concurrently).
func DedupeHostFindings(found []Finding, seen map[string]struct{}) []Finding {
	out := found[:0]
	for _, f := range found {
		if f.Kind == KindHeader {
			key := f.Kind + "\x00" + strings.ToLower(f.Host) + "\x00" + f.Evidence
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
		}
		out = append(out, f)
	}
	return out
}

// baseScore maps a severity to the scorer's starting value.
func baseScore(sev string) int {
	switch sev {
	case SevHigh:
		return 80
	case SevMedium:
		return 50
	case SevLow:
		return 20
	default:
		return 5
	}
}

// Score fills in the Score field of every finding, in place.
//
// The base is the severity; a finding that is both confirmed and directly exploitable
// earns +15 more. The strongest reflect is the one that comes back unencoded in an HTML
// body, the strongest CORS is the one that reflects an origin *and* allows credentials,
// and an open redirect or an exposed leak file is confirmed by definition. Capped at 100.
func Score(f []Finding) {
	for i := range f {
		s := baseScore(f[i].Severity)
		switch f[i].Kind {
		case KindRedirect, KindLeak, KindMiddleware:
			s += 15
		case KindReflect:
			// B.1 rates an HTML-context reflection high; that is the confirmable one.
			if f[i].Severity == SevHigh {
				s += 15
			}
		case KindCORS:
			// High means the origin was reflected with credentials.
			if f[i].Severity == SevHigh {
				s += 15
			}
		}
		if s > 100 {
			s = 100
		}
		f[i].Score = s
	}
}

// SortFindings orders findings strongest first, which is the order the API and the
// Signals tab present them in.
func SortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Score != f[j].Score {
			return f[i].Score > f[j].Score
		}
		if f[i].Severity != f[j].Severity {
			return baseScore(f[i].Severity) > baseScore(f[j].Severity)
		}
		return f[i].Kind < f[j].Kind
	})
}

// hostOf extracts the host from a URL, tolerating a raw hostname or an empty string.
func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	if u.Host != "" {
		return u.Hostname()
	}
	return strings.TrimPrefix(strings.TrimPrefix(rawURL, "//"), "/")
}

// --- Passive: headers ----------------------------------------------------------

// AnalyzeHeaders flags the security headers a response is missing. It reads the
// response the pipeline already fetched, so it costs nothing.
func AnalyzeHeaders(h http.Header, rawURL string) []Finding {
	if h == nil {
		return nil
	}
	host := hostOf(rawURL)
	var out []Finding

	csp := h.Get("Content-Security-Policy")
	if csp == "" {
		out = append(out, Finding{
			Kind: KindHeader, Severity: SevLow, Host: host, URL: rawURL,
			Evidence: "Content-Security-Policy: (absent)",
			Detail:   "No CSP: any script the app reflects or injects is free to run.",
		})
	}
	if u, err := url.Parse(rawURL); err == nil && u.Scheme == "https" && h.Get("Strict-Transport-Security") == "" {
		out = append(out, Finding{
			Kind: KindHeader, Severity: SevLow, Host: host, URL: rawURL,
			Evidence: "Strict-Transport-Security: (absent)",
			Detail:   "No HSTS: a downgrade to plain HTTP is not prevented.",
		})
	}
	if h.Get("X-Content-Type-Options") == "" {
		out = append(out, Finding{
			Kind: KindHeader, Severity: SevInfo, Host: host, URL: rawURL,
			Evidence: "X-Content-Type-Options: (absent)",
			Detail:   "MIME sniffing is not disabled; a text response may be treated as script.",
		})
	}
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		out = append(out, Finding{
			Kind: KindHeader, Severity: SevLow, Host: host, URL: rawURL,
			Evidence: "X-Frame-Options: (absent) and CSP has no frame-ancestors",
			Detail:   "The page can be framed, which enables clickjacking.",
		})
	}
	return out
}

// --- Passive: cookies ---------------------------------------------------------

// sessionLike reports whether a cookie name looks like it carries a session or token.
func sessionLike(name string) bool {
	switch name {
	case "sid", "jsessionid", "phpsessid", "asp.net_sessionid", "connect.sid",
		"session", "auth", "token", "jwt", "access_token", "refresh_token", "auth_token":
		return true
	}
	for _, frag := range []string{"session", "auth", "token", "jwt"} {
		if strings.Contains(name, frag) {
			return true
		}
	}
	return false
}

// AnalyzeCookies flags session-looking cookies that are missing Secure, HttpOnly or
// SameSite, from the Set-Cookie headers already in hand.
func AnalyzeCookies(h http.Header, rawURL string) []Finding {
	if h == nil {
		return nil
	}
	host := hostOf(rawURL)
	resp := &http.Response{Header: h}
	var out []Finding
	for _, c := range resp.Cookies() {
		if !sessionLike(strings.ToLower(c.Name)) {
			continue
		}
		var weak []string
		if !c.Secure {
			weak = append(weak, "Secure")
		}
		if !c.HttpOnly {
			weak = append(weak, "HttpOnly")
		}
		if len(weak) > 0 {
			out = append(out, Finding{
				Kind: KindCookie, Severity: SevMedium, Host: host, URL: rawURL, Param: c.Name,
				Evidence: fmt.Sprintf("Set-Cookie: %s=… (%s missing)", c.Name, strings.Join(weak, ", ")),
				Detail:   "Session-looking cookie without " + strings.Join(weak, " and ") + ".",
			})
		}
		if c.SameSite == http.SameSiteDefaultMode || c.SameSite == 0 {
			out = append(out, Finding{
				Kind: KindCookie, Severity: SevLow, Host: host, URL: rawURL, Param: c.Name,
				Evidence: fmt.Sprintf("Set-Cookie: %s=… (SameSite unset)", c.Name),
				Detail:   "No SameSite attribute: the cookie is attached to cross-site requests.",
			})
		}
	}
	return out
}

// --- Passive: JWT -------------------------------------------------------------

var jwtRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

// sensitiveClaimRe matches claim names that should not be carried in a token.
var sensitiveClaimRe = regexp.MustCompile(`(?i)password|secret|ssn|card`)

// AnalyzeJWT decodes a JWT's header and payload without verifying the signature and
// reports the structural weaknesses worth knowing: an unsigned token, no expiry, an
// implausibly long expiry, and claims that should not be in a token at all. It never
// attempts to crack the signing secret.
func AnalyzeJWT(value, sourceURL string) []Finding {
	v := strings.TrimSpace(value)
	if !jwtRe.MatchString(v) {
		if m := jwtRe.FindString(v); m != "" {
			v = m
		} else {
			return nil
		}
	}
	parts := strings.SplitN(v, ".", 3)
	if len(parts) != 3 {
		return nil
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return nil
	}
	host := hostOf(sourceURL)
	var out []Finding

	alg := strings.ToLower(hdr.Alg)
	switch {
	case alg == "none" || (alg == "" && parts[2] == ""):
		out = append(out, Finding{
			Kind: KindJWT, Severity: SevHigh, Host: host, URL: sourceURL,
			Evidence: "alg=" + hdr.Alg,
			Detail:   "JWT is unsigned (alg none): the claims are not authenticated and can be rewritten by anyone.",
		})
	case parts[2] == "":
		out = append(out, Finding{
			Kind: KindJWT, Severity: SevHigh, Host: host, URL: sourceURL,
			Evidence: "alg=" + hdr.Alg + ", signature: (empty)",
			Detail:   "JWT carries no signature despite declaring an algorithm.",
		})
	case alg == "hs256":
		out = append(out, Finding{
			Kind: KindJWT, Severity: SevLow, Host: host, URL: sourceURL,
			Evidence: "alg=HS256",
			Detail:   "HS256 JWT: forgeable if the signing secret is guessable. The secret is not cracked here.",
		})
	}

	if pay, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
		var claims map[string]any
		if json.Unmarshal(pay, &claims) == nil {
			if raw, ok := claims["exp"]; !ok || raw == nil {
				out = append(out, Finding{
					Kind: KindJWT, Severity: SevMedium, Host: host, URL: sourceURL,
					Evidence: "exp: (absent)",
					Detail:   "Token carries no expiry, so it stays valid until the signing key rotates.",
				})
			} else if exp, ok := numericClaim(raw); ok {
				if time.Until(time.Unix(exp, 0)) > 30*24*time.Hour {
					out = append(out, Finding{
						Kind: KindJWT, Severity: SevMedium, Host: host, URL: sourceURL,
						Evidence: "exp=" + time.Unix(exp, 0).UTC().Format(time.RFC3339),
						Detail:   "Token expires more than 30 days out.",
					})
				}
			}
			for k := range claims {
				if sensitiveClaimRe.MatchString(k) {
					out = append(out, Finding{
						Kind: KindJWT, Severity: SevMedium, Host: host, URL: sourceURL,
						Evidence: "claim: " + k,
						Detail:   "JWT payload carries a sensitive-looking claim; a token is readable by anyone who holds it.",
					})
				}
			}
		}
	}
	return out
}

// numericClaim reads an exp claim, which may arrive as a JSON number or a string.
func numericClaim(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case string:
		var out int64
		if _, err := fmt.Sscanf(n, "%d", &out); err == nil {
			return out, true
		}
	}
	return 0, false
}

// --- Passive: JavaScript ------------------------------------------------------

var (
	domSinkRe = regexp.MustCompile(`(?i)(innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML|insertAdjacentHTML|eval\s*\(|new\s+Function)`)
	// The three classes below close the static gaps the first detector had:
	// jQuery's markup inserters (a string argument is parsed as HTML), attribute
	// writers (a dynamic value can become an event handler or URL), and
	// navigation sinks (a dynamic value can become javascript:/data:). Each is
	// its own pattern so one noisy class cannot spend the primary sink cap.
	jquerySinkRe  = regexp.MustCompile(`(?i)\.(html|append|prepend|after|before|replaceWith|wrap)\s*\(`)
	attrSinkRe    = regexp.MustCompile(`(?i)(setAttribute|setAttributeNS|\.attr)\s*\(`)
	navSinkRe     = regexp.MustCompile(`(?i)(location\s*\.\s*(href|assign|replace)\s*[=(]|window\s*\.\s*location\s*=|document\s*\.\s*location\s*=|window\s*\.\s*open\s*\(|srcdoc\s*=)`)
	postMessageRe = regexp.MustCompile(`addEventListener\s*\(\s*["']message["']`)
	mergeCallRe   = regexp.MustCompile(`(?i)\b(merge|extend|defaults|assign)[A-Za-z]*\s*\(`)
	// runtimeContextRe matches bundler runtime/HMR plumbing — webpack's hot-update
	// callback and its dev-server/hot clients — as opposed to application code. A hit
	// inside this plumbing is the loader's behaviour, not the app's: webpack's HMR
	// client attaches message listeners of its own. URL-based classification cannot do
	// this job — runtime code is bundled into app chunks, so filenames say nothing.
	runtimeContextRe = regexp.MustCompile(`(?i)(webpackHotUpdate|webpack-dev-server|webpack/hot|hot-update|__webpack_require__\.hmr)`)
)

// runtimeContextAt reports whether offset idx sits inside bundler runtime/HMR
// plumbing: a runtime marker within 500 bytes on either side.
func runtimeContextAt(body string, idx int) bool {
	start := idx - 500
	if start < 0 {
		start = 0
	}
	end := idx + 500
	if end > len(body) {
		end = len(body)
	}
	return runtimeContextRe.MatchString(body[start:end])
}

// runtimeContextNote is appended to a finding whose severity the runtime-context check
// demoted, so the reason is visible in the dashboard and in the report.
const runtimeContextNote = " (webpack runtime/HMR context — demoted)"

// lineAt returns the trimmed source line containing byte offset idx.
func lineAt(body string, idx int) string {
	start := strings.LastIndexByte(body[:idx], '\n') + 1
	end := strings.IndexByte(body[idx:], '\n')
	if end < 0 {
		end = len(body)
	} else {
		end += idx
	}
	line := strings.TrimSpace(body[start:end])
	if len(line) > 200 {
		line = line[:200]
	}
	return line
}

// maxDOMSinksPerBody bounds how many sink hits one script contributes, so a bundled
// library cannot bury the rest of the report.
const maxDOMSinksPerBody = 30

// AnalyzeJS reads a JS body already in hand and reports DOM sinks, a postMessage
// listener that does not check its origin, and prototype-pollution source shapes. It
// is a source scan: nothing is executed, and a hit means the pattern exists, not that
// it is reachable. Hits that sit in bundler runtime/HMR plumbing (webpack's
// hot-update and dev-server code) are demoted one tier — that is the loader's
// behaviour, not the application's — but stay visible with a context note.
func AnalyzeJS(sourceURL, body string) []Finding {
	if body == "" {
		return nil
	}
	host := hostOf(sourceURL)
	var out []Finding

	addSink := func(loc []int, detail string) {
		f := Finding{
			Kind: KindDOMSink, Severity: SevLow, Host: host, URL: sourceURL,
			Evidence: lineAt(body, loc[0]),
			Detail:   detail,
		}
		if runtimeContextAt(body, loc[0]) {
			f.Severity = SevInfo
			f.Detail += runtimeContextNote
		}
		out = append(out, f)
	}
	for _, loc := range domSinkRe.FindAllStringIndex(body, maxDOMSinksPerBody) {
		addSink(loc, "Sink that turns data into markup or code; whether it is reachable is not established here.")
	}
	for _, loc := range jquerySinkRe.FindAllStringIndex(body, 10) {
		addSink(loc, "jQuery markup sink: a string argument is parsed as HTML or inserted into the DOM.")
	}
	for _, loc := range attrSinkRe.FindAllStringIndex(body, 10) {
		addSink(loc, "Attribute sink: a dynamic value can become an event handler or a URL attribute.")
	}
	for _, loc := range navSinkRe.FindAllStringIndex(body, 10) {
		addSink(loc, "Navigation sink: a dynamic value can send the browser to a javascript:/data: URL.")
	}

	for _, loc := range postMessageRe.FindAllStringIndex(body, 8) {
		window := body[loc[1]:]
		if len(window) > 400 {
			window = window[:400]
		}
		if !strings.Contains(window, "origin") {
			f := Finding{
				Kind: KindPostMessage, Severity: SevMedium, Host: host, URL: sourceURL,
				Evidence: lineAt(body, loc[0]),
				Detail:   "message listener with no origin check in the following 400 bytes: any window can post to it.",
			}
			if runtimeContextAt(body, loc[0]) {
				f.Severity = SevLow
				f.Detail += runtimeContextNote
			}
			out = append(out, f)
		}
	}

	for _, loc := range mergeCallRe.FindAllStringIndex(body, 8) {
		window := body[loc[0]:]
		if len(window) > 240 {
			window = window[:240]
		}
		if strings.Contains(window, "__proto__") || strings.Contains(window, "constructor") {
			f := Finding{
				Kind: KindProto, Severity: SevLow, Host: host, URL: sourceURL,
				Evidence: lineAt(body, loc[0]),
				Detail:   "Deep-merge call near a __proto__ or constructor walk: classic prototype-pollution shape.",
			}
			if runtimeContextAt(body, loc[0]) {
				f.Severity = SevInfo
				f.Detail += runtimeContextNote
			}
			out = append(out, f)
		}
	}
	return out
}

// --- Passive: leak files ------------------------------------------------------

// leakPaths are paths whose presence is itself the finding: they are not meant to be
// served. Only URLs the crawl already stored are classified — no new probe path.
var leakPaths = []string{
	"/.env", "/.git/head", "/.git/config", "/.ds_store", "/server-status", "/server-info",
}

// ClassifyLeak reports URLs whose path is a well-known exposed file, and source maps
// that carry embedded sources, from a body already fetched.
func ClassifyLeak(rawURL, body string) []Finding {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	path := strings.ToLower(u.Path)
	host := hostOf(rawURL)

	for _, p := range leakPaths {
		if strings.HasSuffix(path, p) {
			return []Finding{{
				Kind: KindLeak, Severity: SevHigh, Host: host, URL: rawURL,
				Evidence: firstLine(body, 160),
				Detail:   "Well-known sensitive file served over HTTP: " + p + ".",
			}}
		}
	}
	if strings.HasSuffix(path, ".map") && strings.Contains(body, "sourcesContent") {
		return []Finding{{
			Kind: KindLeak, Severity: SevHigh, Host: host, URL: rawURL,
			Evidence: "sourcesContent present in source map",
			Detail:   "Source map ships original sources, so unminified code and its comments are public.",
		}}
	}
	return nil
}

// firstLine returns the first non-empty line, trimmed and bounded.
func firstLine(body string, max int) string {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > max {
			line = line[:max]
		}
		return line
	}
	return ""
}

// --- Passive: OpenAPI ---------------------------------------------------------

// maxOpenAPIFindings bounds one document's inventory.
const maxOpenAPIFindings = 200

type openAPIParam struct {
	Name string `json:"name"`
}

// ParseOpenAPI reads a document already fetched and, when it declares itself OpenAPI
// or Swagger and carries paths, emits one finding per path + method + parameter name.
// It is an inventory: no endpoint is called, and the document is parsed as JSON only
// (a YAML document does not parse and is skipped).
func ParseOpenAPI(rawURL string, body []byte) []Finding {
	// Cheap pre-filter: this runs against every fetched body, and the vast majority
	// are neither JSON nor a specification. Two byte scans beat a full parse per body,
	// and reading the slice directly avoids copying a multi-megabyte bundle twice.
	if !bytes.Contains(body, []byte("openapi")) && !bytes.Contains(body, []byte("swagger")) {
		return nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	if _, ok := doc["openapi"]; !ok {
		if _, ok := doc["swagger"]; !ok {
			return nil
		}
	}
	rawPaths, ok := doc["paths"]
	if !ok {
		return nil
	}
	var paths map[string]json.RawMessage
	if err := json.Unmarshal(rawPaths, &paths); err != nil {
		return nil
	}

	host := hostOf(rawURL)
	var shared []openAPIParam
	if raw, ok := doc["parameters"]; ok {
		_ = json.Unmarshal(raw, &shared)
	}

	out := make([]Finding, 0, 32)
	for p, item := range paths {
		var ops map[string]json.RawMessage
		if err := json.Unmarshal(item, &ops); err != nil {
			continue
		}
		for method, opRaw := range ops {
			switch strings.ToLower(method) {
			case "get", "post", "put", "patch", "delete", "head", "options":
			default:
				continue
			}
			var op struct {
				Parameters []openAPIParam `json:"parameters"`
			}
			_ = json.Unmarshal(opRaw, &op)
			names := make([]string, 0, len(op.Parameters))
			for _, prm := range op.Parameters {
				if prm.Name != "" {
					names = append(names, prm.Name)
				}
			}
			for _, prm := range shared {
				if prm.Name != "" {
					names = append(names, prm.Name)
				}
			}
			if len(names) == 0 {
				out = append(out, openAPIFinding(host, rawURL, method, p, ""))
			}
			for _, n := range names {
				out = append(out, openAPIFinding(host, rawURL, method, p, n))
			}
			if len(out) >= maxOpenAPIFindings {
				return out[:maxOpenAPIFindings]
			}
		}
	}
	return out
}

func openAPIFinding(host, rawURL, method, path, param string) Finding {
	ev := strings.ToUpper(method) + " " + path
	if param != "" {
		ev += " (" + param + ")"
	}
	return Finding{
		Kind: KindOpenAPI, Severity: SevInfo, Host: host, URL: rawURL, Param: param,
		Evidence: ev,
		Detail:   "Declared API surface from a live specification document.",
	}
}

// --- Passive: GraphQL ---------------------------------------------------------

var sensitiveFieldRe = regexp.MustCompile(`(?i)user|admin|password|token|email`)

// maxGraphQLFindings bounds one introspection result.
const maxGraphQLFindings = 100

// AnalyzeGraphQL reads an introspection result already in hand and reports sensitive-
// sounding types and fields. It asks nothing new: no query, no depth, no batching.
func AnalyzeGraphQL(sourceURL string, introspection []byte) []Finding {
	if len(introspection) == 0 {
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(introspection, &doc); err != nil {
		return nil
	}
	schema := findSchema(doc)
	if schema == nil {
		return nil
	}
	types, _ := schema["types"].([]any)
	host := hostOf(sourceURL)
	var out []Finding

	for _, t := range types {
		tn, _ := t.(map[string]any)
		if tn == nil {
			continue
		}
		typeName, _ := tn["name"].(string)
		if typeName != "" && sensitiveFieldRe.MatchString(typeName) {
			out = append(out, Finding{
				Kind: KindGraphQL, Severity: SevInfo, Host: host, URL: sourceURL,
				Evidence: "type " + typeName,
				Detail:   "Introspected type with a sensitive-sounding name.",
			})
			if len(out) >= maxGraphQLFindings {
				return out[:maxGraphQLFindings]
			}
		}
		fields, _ := tn["fields"].([]any)
		for _, f := range fields {
			fn, _ := f.(map[string]any)
			if fn == nil {
				continue
			}
			fieldName, _ := fn["name"].(string)
			if fieldName == "" || !sensitiveFieldRe.MatchString(fieldName) {
				continue
			}
			out = append(out, Finding{
				Kind: KindGraphQL, Severity: SevInfo, Host: host, URL: sourceURL,
				Evidence: typeName + "." + fieldName,
				Detail:   "Introspected field with a sensitive-sounding name.",
			})
			if len(out) >= maxGraphQLFindings {
				return out[:maxGraphQLFindings]
			}
		}
	}
	return out
}

// findSchema locates the __schema object, which sits under data on a standard
// response but is top-level in a raw introspection document.
func findSchema(doc map[string]any) map[string]any {
	if s, ok := doc["__schema"].(map[string]any); ok {
		return s
	}
	if data, ok := doc["data"].(map[string]any); ok {
		if s, ok := data["__schema"].(map[string]any); ok {
			return s
		}
	}
	return nil
}

// --- Passive: WAF fingerprint ------------------------------------------------

// FingerprintWAF names the edge vendor from headers already present. It reports what
// is in front of the host; it does not attempt to slip past it.
func FingerprintWAF(h http.Header, host string) []Finding {
	if h == nil {
		return nil
	}
	vendor := ""
	switch {
	case h.Get("CF-Ray") != "" || strings.Contains(strings.ToLower(h.Get("Server")), "cloudflare"):
		vendor = "Cloudflare"
	case h.Get("X-Sucuri-ID") != "":
		vendor = "Sucuri"
	case headerPrefix(h, "X-Akamai-") || strings.Contains(h.Get("Server"), "Akamai"):
		vendor = "Akamai"
	case h.Get("X-Amz-Cf-Id") != "":
		vendor = "AWS CloudFront"
	case headerPrefix(h, "X-Cdn") || h.Get("X-Cache") != "":
		vendor = "generic CDN"
	case strings.Contains(strings.ToLower(h.Get("Server")), "cloudfront"):
		vendor = "AWS CloudFront"
	}
	if vendor == "" {
		return nil
	}
	return []Finding{{
		Kind: KindWAF, Severity: SevInfo, Host: host,
		Evidence: "server: " + h.Get("Server"),
		Detail:   vendor + " is in front of this host; its rate-limiting rules will shape the scan.",
	}}
}

// headerPrefix reports whether any header name starts with prefix.
func headerPrefix(h http.Header, prefix string) bool {
	for name := range h {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// --- Passive: blast radius ----------------------------------------------------

// blastNotes states, per credential class, what a working key reaches. These are
// static capability notes, not live checks: the only calls made to a provider remain
// the ones the opt-in verify pass already makes.
var blastNotes = map[string]string{
	"github_token":           "GitHub API: repositories the token's owner can read, and organisation membership depending on scope.",
	"github_oauth":           "GitHub OAuth: acts as the authorising user within the granted scopes.",
	"gitlab_token":           "GitLab API: projects and groups within the token's scopes.",
	"aws_access_key_id":      "AWS: IAM-dependent. Enumerate the identity's permissions with STS GetCallerIdentity.",
	"aws_secret_access_key":  "AWS: half of an access pair; alone it authenticates nothing.",
	"stripe_secret_key":      "Stripe: full account API, including charges and payouts.",
	"stripe_publishable_key": "Stripe publishable key: intended for the browser, no privileged API access.",
	"slack_token":            "Slack: workspace API within the granted scopes, including channels and users.",
	"slack_webhook":          "Slack: can post into the bound channel.",
	"google_api_key":         "Google Cloud: whichever APIs the key is enabled for.",
	"openai_api_key":         "OpenAI: account API, including usage and billing visibility.",
	"anthropic_api_key":      "Anthropic: account API within the key's workspace.",
	"twilio_api_key":         "Twilio: account-scoped API for the SID the key belongs to.",
	"sendgrid_api_key":       "SendGrid: mail send and account API within the key's permissions.",
	"npm_token":              "npm: registry identity, including publish rights to packages the user owns.",
	"shopify_access_token":   "Shopify: Admin API for the shop the token is scoped to.",
	"database_url":           "Database: a reachable connection string is only reachability until credentials are tried.",
}

// BlastRadius returns one static note describing what a credential class can reach.
// It makes no network call.
func BlastRadius(secretType, value, sourceURL string) []Finding {
	note, ok := blastNotes[secretType]
	if !ok {
		return nil
	}
	return []Finding{{
		Kind: KindBlast, Severity: SevLow, Host: hostOf(sourceURL), URL: sourceURL,
		Evidence: value,
		Detail:   note,
	}}
}

// --- Robustness: User-Agent rotation ------------------------------------------

// userAgents is a small pool of realistic browsers. One host always sees the same
// agent, so a WAF's per-agent tuning stays stable across requests, while different
// hosts do not all arrive behind one string.
var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
}

// UserAgentForHost picks an agent deterministically from the host, so the same host
// always gets the same one.
func UserAgentForHost(host string) string {
	if host == "" {
		return userAgents[0]
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(host)))
	return userAgents[int(h.Sum32())%len(userAgents)]
}

// --- Active: canary -----------------------------------------------------------

// NewCanary returns a harmless marker, "jsscan" plus 8 hex characters, unique per
// request. It is a string, never a script, SQL or template payload.
func NewCanary() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "jsscan00000000"
	}
	return "jsscan" + hex.EncodeToString(b)
}

// withParam returns rawURL with param set to value.
func withParam(rawURL, param, value string) (string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", false
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String(), true
}

// getCanary performs one GET carrying the canary, with a single retry when the host
// asks us to slow down. A 429 is an instruction, not a failure: the server's own
// Retry-After is honoured when it gives one, bounded so a hostile header cannot stall
// the pass, and after one retry the request is simply abandoned — which is how a
// throttling host gets skipped.
func getCanary(c *http.Client, rawURL string, extra http.Header, canary string) (*http.Response, string, bool) {
	resp, body, ok := doCanary(c, rawURL, extra, canary)
	if ok && resp != nil && resp.StatusCode == http.StatusTooManyRequests {
		delay := retryAfterDelay(resp.Header)
		_ = resp.Body.Close()
		time.Sleep(delay)
		return doCanary(c, rawURL, extra, canary)
	}
	return resp, body, ok
}

// retryAfterDelay reads a Retry-After header, falling back to two seconds and capping
// the wait at ten.
func retryAfterDelay(h http.Header) time.Duration {
	const fallback = 2 * time.Second
	const ceiling = 10 * time.Second
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			if d := time.Duration(secs) * time.Second; d < ceiling {
				return d
			}
			return ceiling
		}
	}
	return fallback
}

// doCanary issues the one GET. The client must already be netguard-pinned and must not
// follow cross-host redirects; that is the caller's contract, and the crawler's client
// already meets it.
func doCanary(c *http.Client, rawURL string, extra http.Header, canary string) (*http.Response, string, bool) {
	if c == nil || rawURL == "" {
		return nil, "", false
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", false
	}
	req.Header.Set("User-Agent", UserAgentForHost(hostOf(rawURL)))
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
	if canary != "" {
		req.Header.Set("X-Jsscan-Canary", canary)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, "", false
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return resp, string(body), true
}

// ReflectSeverity rates a reflection by the context it lands in.
func reflectSeverity(context string) string {
	switch context {
	case "html", "js_string":
		return SevHigh
	case "attr":
		return SevMedium
	default:
		return SevLow
	}
}

// reflectContext classifies where the canary landed. The distinction that matters is
// whether the bytes are interpreted as markup: a value reflected into an HTML document
// outside any attribute can become a tag, which is the high-severity case. A value that
// comes back from a plain-text response is inert, so it is rated low.
func reflectContext(body string, idx int, isHTML bool) string {
	if li := strings.LastIndex(body[:idx], "<script"); li >= 0 {
		if strings.LastIndex(body[:idx], "</script>") < li {
			return "js_string"
		}
	}
	if !isHTML {
		return "text"
	}
	start := strings.LastIndex(body[:idx], "<")
	lastGT := strings.LastIndex(body[:idx], ">")
	if start >= 0 && start > lastGT {
		// Inside a tag's markup. A quote before the canary means it is inside an
		// attribute value, which needs the quote broken before any tag can be built.
		seg := body[start:]
		if gt := strings.IndexByte(seg, '>'); gt >= 0 && strings.ContainsAny(seg[:gt], "\"'") {
			return "attr"
		}
		return "html"
	}
	return "html"
}

// isHTMLResponse reports whether a response's Content-Type says the body is markup.
func isHTMLResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "html") || strings.Contains(ct, "xml")
}

// ConfirmReflection sends one GET with the parameter set to the canary and reports a
// finding only if the canary comes back, rated by the context it lands in.
func ConfirmReflection(c *http.Client, rawURL, param, canary string) []Finding {
	target, ok := withParam(rawURL, param, canary)
	if !ok {
		return nil
	}
	resp, body, ok := getCanary(c, target, nil, canary)
	if !ok {
		return nil
	}
	idx := strings.Index(body, canary)
	if idx < 0 {
		return nil
	}
	context := reflectContext(body, idx, isHTMLResponse(resp))
	return []Finding{{
		Kind: KindReflect, Severity: reflectSeverity(context), Host: hostOf(target),
		URL: target, Param: param,
		Evidence: snippetAround(body, idx, canary),
		Detail:   "Parameter value is reflected back unencoded in the " + context + " context.",
	}}
}

// snippetAround returns a short verbatim window around the canary for the evidence.
func snippetAround(body string, idx int, canary string) string {
	start := idx - 40
	if start < 0 {
		start = 0
	}
	end := idx + len(canary) + 40
	if end > len(body) {
		end = len(body)
	}
	return strings.TrimSpace(body[start:end])
}

// redirectParams are the parameter names whose value is a destination URL, and so the
// only ones worth testing for an open redirect.
var redirectParams = map[string]bool{
	"url": true, "redirect": true, "next": true, "return": true, "returnurl": true,
	"continue": true, "dest": true, "destination": true, "goto": true, "rurl": true,
}

// RedirectParam reports whether a parameter name is a redirect-style destination.
func RedirectParam(name string) bool {
	return redirectParams[strings.ToLower(strings.TrimSpace(name))]
}

// openRedirectProbe is the host the redirect must land on to count. Nothing is fetched
// from it: the Location header is evidence, and following it is what the spec forbids.
const openRedirectProbe = "example.invalid"

// ConfirmRedirect sends one GET with a redirect-style parameter pointed at a host that
// is not the target, and reports a finding when the response Location points there. It
// never follows the redirect.
func ConfirmRedirect(c *http.Client, rawURL, param, canary string) []Finding {
	if !RedirectParam(param) {
		return nil
	}
	target, ok := withParam(rawURL, param, "https://"+openRedirectProbe+"/jsscan")
	if !ok {
		return nil
	}
	resp, _, ok := getCanary(c, target, nil, canary)
	if !ok || resp == nil {
		return nil
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return nil
	}
	lu, err := url.Parse(loc)
	if err != nil || !strings.EqualFold(lu.Hostname(), openRedirectProbe) {
		return nil
	}
	return []Finding{{
		Kind: KindRedirect, Severity: SevHigh, Host: hostOf(target), URL: target, Param: param,
		Evidence: "Location: " + loc,
		Detail:   "Destination parameter redirects to an arbitrary host; not followed.",
	}}
}

// ConfirmMiddlewareBypass probes one stored route twice with GET: first as the
// route answers normally, then with the CVE-2025-29927 internal header. A route
// that is walled (401/403) without the header and answers 2xx with it is the
// bypass shape. A route that is already 2xx proves nothing, and a header that
// changes nothing is not reported. The header value is the documented default;
// the version-specific longer forms are not guessed at.
func ConfirmMiddlewareBypass(c *http.Client, rawURL string) []Finding {
	base, ok := middlewareStatus(c, rawURL, "")
	if !ok || (base != http.StatusUnauthorized && base != http.StatusForbidden) {
		return nil
	}
	withHeader, ok := middlewareStatus(c, rawURL, "middleware")
	if !ok || withHeader < 200 || withHeader >= 300 {
		return nil
	}
	return []Finding{{
		Kind: KindMiddleware, Severity: SevHigh, Host: hostOf(rawURL), URL: rawURL,
		Evidence: fmt.Sprintf("x-middleware-subrequest: middleware changed %d to %d", base, withHeader),
		Detail:   "The Next.js middleware header turned a refused route into a success; middleware authorization does not cover this route. GET only, no payload.",
	}}
}

func middlewareStatus(c *http.Client, rawURL, headerValue string) (int, bool) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("User-Agent", UserAgentForHost(hostOf(rawURL)))
	if headerValue != "" {
		req.Header.Set("x-middleware-subrequest", headerValue)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, true
}

// ConfirmCORS sends one GET with a foreign Origin and reads what the server says about
// it. Exactly one check per host, as the caps require.
func ConfirmCORS(c *http.Client, hostURL string) []Finding {
	if c == nil || hostURL == "" {
		return nil
	}
	const evilOrigin = "https://evil.example"
	h := http.Header{}
	h.Set("Origin", evilOrigin)
	resp, _, ok := getCanary(c, hostURL, h, "")
	if !ok || resp == nil {
		return nil
	}
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	creds := strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
	if acao == "" {
		return nil
	}
	switch {
	case (acao == evilOrigin || acao == "*") && creds:
		return []Finding{{
			Kind: KindCORS, Severity: SevHigh, Host: hostOf(hostURL), URL: hostURL,
			Evidence: "Access-Control-Allow-Origin: " + acao + ", Access-Control-Allow-Credentials: true",
			Detail:   "Chosen origin is allowed with credentials: a browser on that origin can read authenticated responses.",
		}}
	case acao == evilOrigin:
		return []Finding{{
			Kind: KindCORS, Severity: SevMedium, Host: hostOf(hostURL), URL: hostURL,
			Evidence: "Access-Control-Allow-Origin: " + acao,
			Detail:   "Origin is reflected, so any site can read responses that do not require credentials.",
		}}
	case acao == "*":
		return []Finding{{
			Kind: KindCORS, Severity: SevInfo, Host: hostOf(hostURL), URL: hostURL,
			Evidence: "Access-Control-Allow-Origin: *",
			Detail:   "Wildcard origin without credentials: intentional for public data.",
		}}
	}
	return nil
}

// ConfirmCache checks whether a response reflects a request header into a cacheable
// body — the detect-only half of cache deception. It sends the canary in a header plus
// a cache-buster query, and reports only if the canary returns in the body. It never
// sends a second request that could store a poisoned response for another user.
func ConfirmCache(c *http.Client, rawURL, canary string) []Finding {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil
	}
	q := u.Query()
	q.Set("jsscan_cb", randomHex(8))
	u.RawQuery = q.Encode()
	target := u.String()

	h := http.Header{}
	h.Set("X-Jsscan-Canary", canary)
	_, body, ok := getCanary(c, target, h, canary)
	if !ok {
		return nil
	}
	if !strings.Contains(body, canary) {
		return nil
	}
	return []Finding{{
		Kind: KindCache, Severity: SevLow, Host: hostOf(target), URL: target,
		Evidence: "response body contains the X-Jsscan-Canary value",
		Detail:   "A request header is reflected into the body; with a caching layer this shape can be used to store attacker-chosen content. Only detection was performed.",
	}}
}

// randomHex returns n random hex characters.
func randomHex(n int) string {
	b := make([]byte, (n+1)/2)
	if _, err := rand.Read(b); err != nil {
		return strings.Repeat("0", n)
	}
	return hex.EncodeToString(b)[:n]
}

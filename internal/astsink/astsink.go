// Package astsink classifies the syntactic job a matched string literal
// performs in the JS around it — the five deterministic buckets the triage
// pipeline's policy engine consumes:
//
//	HEADER_AUTH   value assigned into Authorization / X-Api-Key / x-amz-* or
//	              handed to .setRequestHeader() — the value IS a credential.
//	SDK_INIT      argument inside a client constructor (new AWS.*(),
//	              initializeApp(), createClient(), axios.create(), Stripe()…).
//	URL_PARAM     inside a URL query (?key=, &access_token=) or its template
//	              segment.
//	OBJECT_PROP   value of a config key ({ apiKey: "…" }) — the dotted path is
//	              recorded so cross-chunk joins can follow it.
//	BARE_LITERAL  standalone string in an array / UI map / switch — readonly
//	              lowest signal.
//
// The v1 engine is pure stdlib over the (line-shaped) window the caller
// supplies, so the CGO_ENABLED=0 build classifies identically to the cgo
// build; a jluice-based refinement of the same buckets can later slot in
// without changing the API.
package astsink

import (
	"regexp"
	"strings"
)

// Bucket names, exactly the strings the policy columns store.
const (
	HeaderAuth = "HEADER_AUTH"
	SDKInit    = "SDK_INIT"
	URLParam   = "URL_PARAM"
	ObjectProp = "OBJECT_PROP"
	Bare       = "BARE_LITERAL"
)

// Site is the classified role of one literal occurrence.
type Site struct {
	Sink     string
	PropPath string // dotted config path for OBJECT_PROP, else ""
}

var (
	headerRe = regexp.MustCompile(`(?i)(?:authorization|x-api-key|x-amz-|setrequestheader|bearer)`)
	sdkRe    = regexp.MustCompile(`(?i)(?:new\s+[\w$.]+\s*\(|initializeapp\s*\(|createclient\s*\(|getstorage\s*\(|axios\.create\s*\(|firebase|stripe\s*\()`)
	paramRe  = regexp.MustCompile(`(?i)(?:[?&][a-z0-9_=]*(?:key|token|secret|credential|access)[a-z0-9_]*=)`)
	propRe   = regexp.MustCompile(`([A-Za-z_$][\w$.]{0,80})$`)
)

// Classify decides the sink bucket for a literal at [start,end) inside line —
// the caller passes the JS line (or a window centred on the match wide enough
// to show the keying context) plus the value's own offset.
func Classify(line string, start, end int) Site {
	if start < 0 || end > len(line) || start > end {
		return Site{Sink: Bare}
	}
	before := strings.ToLower(line[:start])
	switch {
	case headerRe.MatchString(before):
		return Site{Sink: HeaderAuth}
	case sdkRe.MatchString(before):
		return Site{Sink: SDKInit}
	case paramRe.MatchString(before):
		return Site{Sink: URLParam}
	}
	if path, ok := propPath(line[:start]); ok {
		return Site{Sink: ObjectProp, PropPath: path}
	}
	return Site{Sink: Bare}
}

// AnalyzeWindow locates the first occurrence of value inside the window and
// classifies it. Windows that do not contain the value classify as bare.
func AnalyzeWindow(win, val string) Site {
	if i := strings.Index(win, val); i >= 0 {
		return Classify(win, i, i+len(val))
	}
	return Site{Sink: Bare}
}

func propPath(before string) (string, bool) {
	tail := strings.TrimRight(before, " \t=\"',:\x60")
	m := propRe.FindStringSubmatch(tail)
	if m == nil {
		return "", false
	}
	if len(tail) > len(m[1]) {
		prev := tail[len(tail)-len(m[1])-1]
		// A leading '"' in the trimmed tail is the opening quote of a quoted
		// key name (`,"apiSecret":"` trims to `..."apiSecret`) — JSON-style
		// config props must classify as OBJECT_PROP like bare keys do. But a
		// bare prev=='"' is ambiguous with the PREVIOUS value in an array
		// (`["one","VAL"` trims to `["one`), so require the key-then-colon
		// shape: the value's opening quote must follow a ':' or itself close a
		// quoted key.
		quotedKey := strings.HasSuffix(before, `:"`) || strings.HasSuffix(before, `:'`)
		ok := prev == ':' || prev == '=' || prev == '.' || prev == ',' || prev == '{' || prev == '(' ||
			((prev == '"' || prev == '\'') && quotedKey)
		if !ok {
			return "", false
		}
	}
	return m[1], len(m[1]) > 0
}

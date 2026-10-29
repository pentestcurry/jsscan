package crawl

import (
	"regexp"
	"strings"
)

// collectJSConstants reads the endpoint-shaped string constants a module
// declares at top level. Deliberately narrow: a plain `const/let/var` string, a
// `window.CONFIG.x = "..."` assignment, or an object-literal property whose
// value starts with "/" or an http(s) scheme. Random prose strings in function
// bodies are not constants this is looking for.
func collectJSConstants(js string) map[string]string {
	out := make(map[string]string, 8)
	declRe := regexp.MustCompile(`(?m)(?:^|[;,{(\s])(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*["'` + "`" + `]([^"'` + "`" + `\n]{1,200})["'` + "`" + `]`)
	windowAssignRe := regexp.MustCompile(`window\.([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,5})\s*=\s*["'` + "`" + `]([^"'` + "`" + `\n]{1,200})["'` + "`" + `]`)
	objPropRe := regexp.MustCompile(`([A-Za-z_$][\w$]{0,60})\s*:\s*["'](/[^"'\n]{1,200}|https?://[^"'\n]{1,200})["']`)
	add := func(name, value string) {
		if name == "" || value == "" || len(value) > 200 {
			return
		}
		// Endpoint-shaped values only: relative paths or absolute http(s) URLs,
		// the two forms a template literal can sensibly be joined to.
		lower := strings.ToLower(value)
		if !strings.HasPrefix(value, "/") &&
			!strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			return
		}
		if _, ok := out[name]; !ok {
			out[name] = value
		}
	}
	for _, m := range declRe.FindAllStringSubmatch(js, 128) {
		add(m[1], m[2])
	}
	for _, m := range windowAssignRe.FindAllStringSubmatch(js, 128) {
		add(m[1], m[2])
		add(lastDottedSegment(m[1]), m[2])
	}
	for _, m := range objPropRe.FindAllStringSubmatch(js, 128) {
		add(m[1], m[2])
	}
	return out
}

func lastDottedSegment(name string) string {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return name
}

var constPropRe = regexp.MustCompile(`\$\{\s*([A-Za-z_$][\w$]*(?:\.[\w$]+){0,5})\s*\}`)

// propagateConstants substitutes module constants into template literals
// (`${API_BASE}/v1/users` → `/v1/users` or `https://…/v1/users`), so route
// candidates and params extraction see the concrete endpoint a runtime would
// build. One pass, bounded: unknown identifiers stay as ${...}, which the
// template handling already renders as a placeholder. Input untouched when no
// constants collect.
func propagateConstants(js []byte) []byte {
	s := string(js)
	consts := collectJSConstants(s)
	if len(consts) == 0 {
		return js
	}
	replacements := constPropRe.ReplaceAllStringFunc(s, func(expr string) string {
		name := constPropRe.FindStringSubmatch(expr)[1]
		value, ok := consts[name]
		if !ok {
			value, ok = consts[lastDottedSegment(name)]
		}
		if !ok {
			return expr
		}
		return value
	})
	if replacements == s {
		return js
	}
	return []byte(replacements)
}

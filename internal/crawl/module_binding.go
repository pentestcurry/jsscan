package crawl

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// A one-hop module binding: a symbol a module exports and the module that
// imports it. It is a binding, not taint analysis — the question is "which
// original symbol does this importer use", and the answer is a fact the bundle
// itself states.
//
// The binding is read from the code the crawl already analyses, including the
// original sources a source map carries: those are unminified, so `import` and
// `export` are visible there where the bundle has `a`, `b`, `c`.
type ModuleExport struct {
	Name  string
	Value string
}

type ModuleImport struct {
	From     string
	Imported []string // exported names requested; "default" for a default import
	Star     bool     // import * as ns from "…"
	Whole    bool     // const ns = require("…")
}

type ModuleBinding struct {
	SourceURL      string `json:"source_url"`
	ModuleID       string `json:"module_id"`
	ExportedSymbol string `json:"exported_symbol"`
	RefURL         string `json:"ref_url"`
}

const (
	maxModuleSymbols = 500
	maxModuleList    = 800 // the inside of a {…} list we will read
)

var (
	exportVarRe   = regexp.MustCompile(`(?m)export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)`)
	exportFuncRe  = regexp.MustCompile(`(?m)export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)`)
	exportClassRe = regexp.MustCompile(`(?m)export\s+class\s+([A-Za-z_$][\w$]*)`)
	exportListRe  = regexp.MustCompile(`(?m)export\s*\{([^}]{0,800})\}`)
	exportDefRe   = regexp.MustCompile(`(?m)\bexport\s+default\b`)
	exportLitRe   = regexp.MustCompile(`(?m)export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*["']([^"'\n]{0,300})["']`)

	moduleExportsObjRe = regexp.MustCompile(`(?m)module\s*\.\s*exports\s*=\s*\{([^}]{0,800})\}`)
	exportsMemberRe    = regexp.MustCompile(`(?m)(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=`)
	definePropertyRe   = regexp.MustCompile(`(?m)Object\s*\.\s*defineProperty\s*\(\s*exports\s*,\s*["']([^"']+)["']`)
	webpackDefineRe    = regexp.MustCompile(`(?m)__webpack_require__\s*\.\s*d\s*\(\s*[^,]{1,200},\s*\{([^}]{0,800})\}`)

	importNamedRe   = regexp.MustCompile(`(?m)import\s*\{([^}]{0,800})\}\s*from\s*["']([^"']+)["']`)
	importDefaultRe = regexp.MustCompile(`(?m)import\s+([A-Za-z_$][\w$]*)\s*(?:,\s*\{[^}]{0,800}\})?\s*from\s*["']([^"']+)["']`)
	importStarRe    = regexp.MustCompile(`(?m)import\s*\*\s*as\s+[A-Za-z_$][\w$]*\s*from\s*["']([^"']+)["']`)
	requireNamedRe  = regexp.MustCompile(`(?m)(?:const|let|var)\s*\{([^}]{0,800})\}\s*=\s*require\s*\(\s*["']([^"']+)["']\s*\)`)
	requireWholeRe  = regexp.MustCompile(`(?m)(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*require\s*\(\s*["']([^"']+)["']\s*\)`)
	requireMemberRe = regexp.MustCompile(`(?m)require\s*\(\s*["']([^"']+)["']\s*\)\s*\.\s*([A-Za-z_$][\w$]*)`)
)

// ExtractModuleBindings reads the exports and imports a module states.
func ExtractModuleBindings(body []byte) ([]ModuleExport, []ModuleImport) {
	text := string(body)
	exports := make([]ModuleExport, 0, 16)
	exportSeen := make(map[string]bool, 16)
	addExport := func(name, value string) {
		name = strings.TrimSpace(name)
		if name == "" || !isIdentName(name) || exportSeen[name] || len(exports) >= maxModuleSymbols {
			return
		}
		exportSeen[name] = true
		exports = append(exports, ModuleExport{Name: name, Value: value})
	}
	for _, m := range exportVarRe.FindAllStringSubmatch(text, -1) {
		addExport(m[1], "")
	}
	for _, m := range exportFuncRe.FindAllStringSubmatch(text, -1) {
		addExport(m[1], "")
	}
	for _, m := range exportClassRe.FindAllStringSubmatch(text, -1) {
		addExport(m[1], "")
	}
	for _, m := range exportListRe.FindAllStringSubmatch(text, -1) {
		for _, n := range parseExportList(m[1]) {
			addExport(n, "")
		}
	}
	if exportDefRe.MatchString(text) {
		addExport("default", "")
	}
	for _, m := range moduleExportsObjRe.FindAllStringSubmatch(text, -1) {
		for _, n := range parseObjectKeys(m[1]) {
			addExport(n, "")
		}
	}
	for _, m := range exportsMemberRe.FindAllStringSubmatch(text, -1) {
		addExport(m[1], "")
	}
	for _, m := range definePropertyRe.FindAllStringSubmatch(text, -1) {
		addExport(m[1], "")
	}
	for _, m := range webpackDefineRe.FindAllStringSubmatch(text, -1) {
		for _, n := range parseObjectKeys(m[1]) {
			addExport(n, "")
		}
	}
	for _, m := range exportLitRe.FindAllStringSubmatch(text, -1) {
		for i := range exports {
			if exports[i].Name == m[1] {
				exports[i].Value = m[2]
				break
			}
		}
	}

	imports := make([]ModuleImport, 0, 8)
	addImport := func(from string, names []string, star, whole bool) {
		from = strings.TrimSpace(from)
		if from == "" || len(imports) >= maxModuleSymbols {
			return
		}
		imports = append(imports, ModuleImport{From: from, Imported: names, Star: star, Whole: whole})
	}
	for _, m := range importNamedRe.FindAllStringSubmatch(text, -1) {
		addImport(m[2], parseImportList(m[1]), false, false)
	}
	for _, m := range importDefaultRe.FindAllStringSubmatch(text, -1) {
		addImport(m[2], []string{"default"}, false, false)
	}
	for _, m := range importStarRe.FindAllStringSubmatch(text, -1) {
		addImport(m[1], nil, true, false)
	}
	for _, m := range requireNamedRe.FindAllStringSubmatch(text, -1) {
		addImport(m[2], parseImportList(m[1]), false, false)
	}
	for _, m := range requireWholeRe.FindAllStringSubmatch(text, -1) {
		addImport(m[1], nil, false, true)
	}
	for _, m := range requireMemberRe.FindAllStringSubmatch(text, -1) {
		addImport(m[1], []string{m[2]}, false, false)
	}

	sort.Slice(exports, func(i, j int) bool { return exports[i].Name < exports[j].Name })
	return exports, imports
}

func isIdentName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if !(r == '_' || r == '$' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
				return false
			}
			continue
		}
		if !(r == '_' || r == '$' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// parseExportList reads `a, b as c, default as d` → a, c, d (the name the
// module exports, which is the part after `as`).
func parseExportList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		part = strings.TrimPrefix(part, "type ")
		if i := strings.Index(part, " as "); i >= 0 {
			part = strings.TrimSpace(part[i+4:])
		}
		part = strings.Trim(part, `"'`)
		if isIdentName(part) {
			out = append(out, part)
		}
	}
	return out
}

// parseImportList reads `a, b as c, default as d` → a, b, default (the name
// the target module exports; the local alias is not a target symbol).
func parseImportList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		part = strings.TrimPrefix(part, "type ")
		if i := strings.Index(part, ":"); i >= 0 {
			part = part[:i]
		}
		if i := strings.Index(part, " as "); i >= 0 {
			part = part[:i]
		}
		part = strings.Trim(part, `"'`)
		if isIdentName(part) {
			out = append(out, part)
		}
	}
	return out
}

// parseObjectKeys reads `{a: 1, "b": 2, c}` → a, b, c.
func parseObjectKeys(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if i := strings.IndexByte(part, ':'); i >= 0 {
			part = part[:i]
		}
		part = strings.Trim(strings.TrimSpace(part), `"'`)
		if isIdentName(part) {
			out = append(out, part)
		}
	}
	return out
}

// ResolveModuleBindings joins the exports and imports of the modules a crawl
// saw. Only same-host, relative (or same-host absolute) imports are resolved: a
// package name is not a module the crawl fetched. A source's extension is not
// stated by the import, so `.js/.ts/.tsx/.jsx/.mjs/.cjs` and an `/index.*` are
// tried after the literal path.
func ResolveModuleBindings(exports map[string][]ModuleExport, imports map[string][]ModuleImport) []ModuleBinding {
	namesByKey := make(map[string]map[string]bool, len(exports))
	urlByKey := make(map[string]string, len(exports))
	for sourceURL, exps := range exports {
		k := moduleKey(sourceURL)
		if _, ok := urlByKey[k]; !ok {
			urlByKey[k] = sourceURL
		}
		set := namesByKey[k]
		if set == nil {
			set = make(map[string]bool, len(exps))
			namesByKey[k] = set
		}
		for _, e := range exps {
			if e.Name != "" {
				set[e.Name] = true
			}
		}
	}
	seen := make(map[string]struct{})
	var out []ModuleBinding
	for refURL, imps := range imports {
		for _, imp := range imps {
			target := resolveImportURL(refURL, imp.From)
			if target == "" {
				continue
			}
			modURL, names := lookupModule(namesByKey, urlByKey, target)
			if names == nil {
				continue
			}
			add := func(sym string) {
				key := moduleKey(modURL) + "\x00" + sym + "\x00" + refURL
				if _, ok := seen[key]; ok {
					return
				}
				seen[key] = struct{}{}
				out = append(out, ModuleBinding{
					SourceURL:      modURL,
					ModuleID:       moduleKey(modURL),
					ExportedSymbol: sym,
					RefURL:         refURL,
				})
			}
			if imp.Star || imp.Whole {
				syms := make([]string, 0, len(names))
				for n := range names {
					syms = append(syms, n)
				}
				sort.Strings(syms)
				for _, n := range syms {
					add(n)
				}
				continue
			}
			for _, n := range imp.Imported {
				if names[n] {
					add(n)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceURL != out[j].SourceURL {
			return out[i].SourceURL < out[j].SourceURL
		}
		if out[i].ExportedSymbol != out[j].ExportedSymbol {
			return out[i].ExportedSymbol < out[j].ExportedSymbol
		}
		return out[i].RefURL < out[j].RefURL
	})
	return out
}

func lookupModule(namesByKey map[string]map[string]bool, urlByKey map[string]string, target string) (string, map[string]bool) {
	for _, cand := range importCandidates(moduleKey(target)) {
		if set := namesByKey[cand]; len(set) > 0 {
			return urlByKey[cand], set
		}
	}
	return "", nil
}

func importCandidates(key string) []string {
	out := []string{key}
	for _, ext := range []string{".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs"} {
		out = append(out, key+ext)
	}
	for _, ext := range []string{".js", ".ts", ".tsx"} {
		out = append(out, key+"/index"+ext)
	}
	return out
}

// resolveImportURL resolves a module specifier against the importer. A bare
// package name, a non-http scheme, a cross-host target and an empty result are
// not bindings.
func resolveImportURL(importerURL, from string) string {
	from = strings.TrimSpace(from)
	if from == "" {
		return ""
	}
	if u, err := url.Parse(from); err == nil && u.IsAbs() {
		if u.Scheme != "http" && u.Scheme != "https" {
			return ""
		}
		if !sameHost(importerURL, from) {
			return ""
		}
		return stripQueryFragment(from)
	}
	if !strings.HasPrefix(from, ".") && !strings.HasPrefix(from, "/") {
		return ""
	}
	resolved := resolveURL(importerURL, from)
	if resolved == "" || !sameHost(importerURL, resolved) {
		return ""
	}
	return stripQueryFragment(resolved)
}

func stripQueryFragment(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.RawQuery, u.Fragment = "", ""
	return u.String()
}

// moduleKey is the identity a binding is stored under: scheme, lowercase host
// and path, without a query, fragment or trailing slash.
func moduleKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.TrimSuffix(raw, "/")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.RawQuery, u.Fragment = "", ""
	return strings.TrimSuffix(u.String(), "/")
}

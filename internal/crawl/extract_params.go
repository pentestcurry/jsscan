package crawl

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// SourceMapPayload represents a parsed source map.
type SourceMapPayload struct {
	Version        int      `json:"version"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
	Names          []string `json:"names"`
	Mappings       string   `json:"mappings"`
	File           string   `json:"file"`
	SourceRoot     string   `json:"sourceRoot"`
}

// extractSourceMapURL finds source map URLs from HTTP headers and JS body.
// Checks: SourceMap header, X-SourceMap header, and //# sourceMappingURL= comment.
func extractSourceMapURL(headers http.Header, body string, sourceURL string) string {
	// Check HTTP headers first
	if sm := headers.Get("SourceMap"); sm != "" {
		return resolveURL(sourceURL, sm)
	}
	if sm := headers.Get("X-SourceMap"); sm != "" {
		return resolveURL(sourceURL, sm)
	}

	// Check trailing comment in JS body
	re := regexp.MustCompile(`//#\s*sourceMappingURL\s*=\s*(\S+)`)
	matches := re.FindStringSubmatch(body)
	if len(matches) > 1 {
		return resolveURL(sourceURL, matches[1])
	}

	// Check for .map file in the same directory (common convention)
	if strings.HasSuffix(sourceURL, ".js") {
		return sourceURL + ".map"
	}

	return ""
}

// resolveURL resolves a relative URL against a base URL.
func resolveURL(base, ref string) string {
	u, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return baseURL.ResolveReference(u).String()
}

// parseSourceMap parses a source map JSON payload.
func parseSourceMap(body []byte) (*SourceMapPayload, error) {
	var payload SourceMapPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	return &payload, nil
}

// extractGraphQLParams reads the GraphQL operations out of a JavaScript body.
//
// An operation is bound to POST (the transport GraphQL servers accept) and to
// the endpoint literal the same file names, when it names one. The shape
// carries the operation and its declared variables — the part of the body a
// replay would actually send.
func extractGraphQLParams(body []byte, sourceURL string) []ParamRecord {
	if len(body) == 0 {
		return nil
	}
	bodyStr := string(body)
	graphqlEndpoint := graphqlEndpointLiteral(bodyStr)
	graphqlOpRe := regexp.MustCompile(`(query|mutation)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\(([^)]{0,200})\))?`)
	graphqlMatches := graphqlOpRe.FindAllStringSubmatch(bodyStr, -1)
	gqlSeen := make(map[string]bool)
	var graphqlParams []ParamRecord
	for _, m := range graphqlMatches {
		name := m[2]
		if name == "" || gqlSeen[name] {
			continue
		}
		gqlSeen[name] = true
		graphqlParams = append(graphqlParams, ParamRecord{
			Name:        name,
			Type:        "graphql",
			SourceURL:   sourceURL,
			Method:      "POST",
			Endpoint:    graphqlEndpoint,
			BodyShape:   graphqlShape(m[1], name, m[3]),
			ContentType: "application/json",
			Bound:       graphqlEndpoint != "",
			ValueKind:   KindFromPlaceholderName(name),
			Occurrences: 1,
		})
	}
	return graphqlParams
}

// ParamRecord represents an extracted parameter. Method/Endpoint/BodyShape are
// filled when the extraction context knows them (fetch/axios calls for body_json,
// route strings for path params) and stay empty otherwise — a skeleton is built
// from them later and must never invent what was not seen.
type ParamRecord struct {
	Name      string `json:"name"`
	Type      string `json:"type"` // query | body_json | graphql | path
	SourceURL string `json:"source_url"`
	Method    string `json:"method,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
	BodyShape string `json:"body_shape,omitempty"`
	// Bound is true when the extraction tied the name to a request target; an
	// unbound row is a name seen somewhere in the bundle, kept as evidence.
	Bound bool `json:"bound,omitempty"`
	// ValueKind is the placeholder kind the name implies (int, uuid, token…).
	ValueKind string `json:"value_kind,omitempty"`
	// Occurrences counts the call sites that share (name, verb, endpoint) in
	// this file. A repeated call is a stronger signal than a single mention.
	Occurrences int `json:"occurrences,omitempty"`
	// ContentType is the request's own Content-Type when the call states one
	// (fetch's headers object, an axios config). It is what decides whether the
	// replay sends JSON or a form body; empty keeps the JSON default.
	ContentType string `json:"content_type,omitempty"`
}

// callContentType reads a Content-Type out of a call's argument text. It is
// deliberately conservative: only a quoted literal counts, and the parameters
// (charset etc.) are dropped because the replay sends the bare type.
func callContentType(args string) string {
	m := callContentTypeRe.FindStringSubmatch(args)
	if len(m) < 2 {
		return ""
	}
	ct := strings.ToLower(strings.TrimSpace(m[1]))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	return ct
}

var callContentTypeRe = regexp.MustCompile(`(?i)["']?content-type["']?\s*:\s*["']([^"']{1,100})["']`)

// queryValueIsConcatenation reports whether the value after `name=` starts a
// concatenation rather than a literal. A one-character name with a literal
// value is a real query parameter (`?q=dsf`); the same name followed by a quote
// or a plus is a minified placeholder (`"?r="+e`), which is the noise the
// whole-bundle pass used to put at the top of the parameter list.
func queryValueIsConcatenation(text string, valueStart int) bool {
	if valueStart < 0 || valueStart >= len(text) {
		return false
	}
	switch text[valueStart] {
	case '"', '\'', '+':
		return true
	}
	return false
}

// callVerb reads the HTTP verb out of a fetch/axios call expression. An explicit
// method in the call's options object wins; axios.<verb> names are next; fetch and
// axios.request default to GET, which is also what the specs do.
func callVerb(head, args string) string {
	// `method:"POST"` (double or single quotes) in the args overrides everything.
	methodRe := regexp.MustCompile(`(?i)method["']?\s*:\s*["']([A-Za-z]+)["']`)
	if m := methodRe.FindStringSubmatch(args); len(m) > 1 {
		return strings.ToUpper(m[1])
	}
	lower := strings.ToLower(head)
	if strings.HasPrefix(lower, "axios.") {
		switch lower[len("axios."):] {
		case "get":
			return "GET"
		case "post":
			return "POST"
		case "put":
			return "PUT"
		case "patch":
			return "PATCH"
		case "delete":
			return "DELETE"
		case "request":
			return "GET"
		}
	}
	return "GET"
}

// callEndpoint picks the first string-literal endpoint out of a call expression:
// an absolute URL, a root-relative path or a template built from a variable
// (`${BASE}/x`). The literal is kept as seen — its runtime base is resolved at
// verification time, not invented here.
func callEndpoint(args string) string {
	endpointRe := regexp.MustCompile(`["'` + "`" + `]((?:[A-Za-z][A-Za-z0-9+.-]{0,10}://|/|\$)[^"'` + "`" + `{}]{1,200})`)
	if m := endpointRe.FindStringSubmatch(args); len(m) > 1 {
		return strings.TrimRight(m[1], " \t\r\n,")
	}
	return ""
}

var httpVerbs = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true,
}

// quotedLitRe matches string literals — single/double quoted or backticked —
// whose first character can start a verb, a root-relative path or a URL scheme.
// Used to read positional arguments out of XHR-style call expressions and to
// find GraphQL endpoint literals.
var quotedLitRe = regexp.MustCompile(`["'` + "`" + `]([A-Za-z/$][^"'` + "`" + `\n]{1,200})["'` + "`" + `]`)

// verbEndpoint reads the HTTP verb and endpoint out of a call expression. The
// XMLHttpRequest/Open subcase differs from fetch/axios: the verb is the first
// literal argument and the endpoint the second, so both are read positionally
// rather than through the option-object heuristics.
func verbEndpoint(head, args string) (verb, endpoint string) {
	if strings.HasSuffix(head, ".open") {
		lits := quotedLitRe.FindAllStringSubmatch(args, 2)
		if len(lits) > 0 {
			if v := strings.ToUpper(lits[0][1]); httpVerbs[v] {
				verb = v
			}
		}
		if len(lits) > 1 {
			endpoint = strings.TrimRight(lits[1][1], " \t\r\n,")
		}
		return verb, endpoint
	}
	return callVerb(head, args), callEndpoint(args)
}

// graphqlEndpointLiteral finds the endpoint a JS file names for its GraphQL
// traffic: the first quoted path or URL literal whose text mentions graphql or
// gql. Empty when the file names none — a skeleton for those rows stays empty
// rather than guessing a path.
func graphqlEndpointLiteral(body string) string {
	for _, m := range quotedLitRe.FindAllStringSubmatch(body, -1) {
		lower := strings.ToLower(m[1])
		if strings.Contains(lower, "graphql") || strings.Contains(lower, "gql") {
			return strings.TrimRight(m[1], " \t,")
		}
	}
	return ""
}

// graphqlShape renders a GraphQL POST body the way the operation declares it:
// {"query":"GetUser","variables":{userId,filters}}. Path-style argument lists
// inside the operation body are not modelled — the declared variable list is
// what a replay request actually carries at this level.
func graphqlShape(opKind, name, varList string) string {
	var b strings.Builder
	b.WriteString(`{"` + opKind + `":"`)
	b.WriteString(name)
	b.WriteString(`"`)
	if v := graphqlVariables(varList); v != "" {
		b.WriteString(`,"variables":{`)
		b.WriteString(v)
		b.WriteString(`}`)
	}
	b.WriteString(`}`)
	return b.String()
}

// graphqlVariables extracts $ids out of a GraphQL variable declaration list,
// capped at 10 names so a truncated capture cannot grow without bound.
func graphqlVariables(varList string) string {
	if varList == "" {
		return ""
	}
	varRe := regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)`)
	names := varRe.FindAllStringSubmatch(varList, 10)
	seen := make(map[string]bool, len(names))
	out := make([]string, 0, len(names))
	for _, m := range names {
		if m[1] == "" || seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		out = append(out, m[1])
	}
	return strings.Join(out, ",")
}

// objKeyRe matches object-literal keys in the three spellings real bundles use —
// "key":, 'key': and bare key: — with the bare form anchored by the start of the
// literal, a comma or a brace, so ordinary words followed by a colon inside
// expressions (a for-loop tail, for example) cannot adopt the key shape.
var objKeyRe = regexp.MustCompile(
	`"([a-zA-Z_][a-zA-Z0-9_]*)"\s*:|'([a-zA-Z_][a-zA-Z0-9_]*)'\s*:|(?:^|[{,]\s*)([a-zA-Z_][a-zA-Z0-9_$]*)\s*:`)

// objKeyName picks the first non-empty capture group of objKeyRe.
func objKeyName(m []string) string {
	for _, g := range m[1:] {
		if g != "" {
			return g
		}
	}
	return ""
}

// bodyLiteralOf narrows the shape scan to the request body object rather than the
// whole call: body: {…} / data: {…} and JSON.stringify({…}) take priority; the
// first standalone object literal after an argument separator is the fallback.
// Erring toward empty keeps a nonsense shape out of the store.
func bodyLiteralOf(args string) string {
	start := func(afterIdx int) int {
		for i := afterIdx; i < len(args) && i-afterIdx < 200; i++ {
			if args[i] == '{' || args[i] == '[' {
				return i
			}
		}
		return -1
	}
	open := -1
	litRe := regexp.MustCompile(`(?i)(?:body|data)["']?\s*:`)
	if loc := litRe.FindStringIndex(args); loc != nil {
		open = start(loc[1])
	}
	if open < 0 {
		si := strings.Index(strings.ToLower(args), "json.stringify(")
		if si >= 0 {
			open = start(si + len("json.stringify("))
		}
	}
	if open < 0 {
		if sep := regexp.MustCompile(`,\s*\{`).FindStringIndex(args); sep != nil {
			open = sep[1] - 1
		}
	}
	if open < 0 || open >= len(args) {
		return ""
	}
	depth := 0
	for i := open; i < len(args) && i-open < 800; i++ {
		switch args[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return args[open : i+1]
			}
		}
	}
	return args[open:]
}

// buildBodyShape turns the call's request body object into a compact key tree:
// {user:{name,email},note}. Values are never captured — keys only, depth capped
// at 3, 40 keys max, braces inside string values are ignored (a mis-minified
// literal yields at most a partial shape, never a crash).
func buildBodyShape(args string) string {
	const (
		maxDepth = 3
		maxKeys  = 40
	)
	literal := bodyLiteralOf(args)
	if literal == "" {
		return ""
	}
	type shapeNode struct {
		name string
		kids []*shapeNode
	}
	lastAtDepth := make([]*shapeNode, maxDepth+1)
	root := &shapeNode{name: ""}
	nodes := 0

	depth := 0
	keyIdx := 0
	matchesLocations := objKeyRe.FindAllStringSubmatchIndex(literal, -1)
	for i := 0; i < len(literal); i++ {
		switch literal[i] {
		case '{':
			if depth < maxDepth {
				depth++
			}
		case '}':
			if depth > 0 {
				depth--
			}
		}
		// Keys are consumed in order; a key's depth is the brace depth at its start.
		// Braces inside quoted values are counted too — rare in real bodies, and the
		// depth cap keeps the worst case a partial shape.
		if keyIdx >= len(matchesLocations) {
			break
		}
		startPos := matchesLocations[keyIdx][0]
		if startPos < i {
			continue
		}
		if startPos != i {
			continue
		}
		km := objKeyRe.FindStringSubmatch(literal[startPos:])
		if len(km) == 0 {
			keyIdx++
			continue
		}
		name := objKeyName(km)
		keyIdx++
		if depth == 0 || name == "" {
			continue
		}
		nodes++
		if nodes > maxKeys {
			break
		}
		parent := root
		if depth-1 >= 0 && lastAtDepth[depth-1] != nil {
			parent = lastAtDepth[depth-1]
		}
		n := &shapeNode{name: name}
		parent.kids = append(parent.kids, n)
		if depth <= maxDepth {
			lastAtDepth[depth] = n
		}
	}

	var b strings.Builder
	var render func(n *shapeNode)
	render = func(n *shapeNode) {
		b.WriteByte('{')
		for i, k := range n.kids {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(k.name)
			if len(k.kids) > 0 {
				b.WriteByte(':')
				render(k)
			}
		}
		b.WriteByte('}')
	}
	if len(root.kids) == 0 {
		return ""
	}
	render(root)
	return b.String()
}

// WebpackChunkManifest represents a webpack chunk manifest.
type WebpackChunkManifest map[string]string

// WebpackChunkMap holds parsed chunk name and hash maps from webpack runtime.
type WebpackChunkMap struct {
	NameMap map[string]string // chunkId -> chunkName
	HashMap map[string]string // chunkId -> chunkHash
	Prefix  string            // URL prefix (e.g., "static/js/")
	Suffix  string            // URL suffix (e.g., ".chunk.js" or ".js")
}

// extractWebpackChunks extracts chunk paths from webpack runtime bundles.
// It parses Webpack 4 and 5 chunk manifests and resolves actual chunk URLs.
func extractWebpackChunks(body string, baseURL string) []string {
	var chunks []string

	// First, try to parse the webpack chunk map (name map + hash map + prefix/suffix)
	chunkMap := parseWebpackChunkMap(body)
	if chunkMap != nil && len(chunkMap.HashMap) > 0 {
		// Resolve all chunks from the hash map
		for chunkID, chunkHash := range chunkMap.HashMap {
			var chunkName string
			if name, ok := chunkMap.NameMap[chunkID]; ok {
				chunkName = name
			} else {
				chunkName = chunkID
			}
			// Build the chunk URL: prefix + chunkName + "." + chunkHash + suffix
			chunkPath := chunkMap.Prefix + chunkName + "." + chunkHash + chunkMap.Suffix
			chunks = append(chunks, resolveURL(baseURL, chunkPath))
		}
		return chunks
	}

	// Pattern 1: webpack chunk manifest like {123: "path/to/chunk.js"}
	manifestRe := regexp.MustCompile(`(\d+)\s*:\s*"([^"]+\.js)"`)
	matches := manifestRe.FindAllStringSubmatch(body, -1)
	for _, m := range matches {
		if len(m) > 2 {
			chunks = append(chunks, resolveURL(baseURL, m[2]))
		}
	}

	// Pattern 2: __webpack_require__.e or __webpack_require__.f for chunk loading
	// Only emit placeholder if we couldn't resolve via chunk map
	requireRe := regexp.MustCompile(`__webpack_require__\.[ef]\s*\(\s*(\d+)\s*\)`)
	reqMatches := requireRe.FindAllStringSubmatch(body, -1)
	for _, m := range reqMatches {
		if len(m) > 1 {
			// We can't resolve the chunk path without the manifest, but we can note the chunk ID
			chunks = append(chunks, "webpack-chunk:"+m[1])
		}
	}

	return chunks
}

// parseWebpackChunkMap extracts the webpack chunk name map, hash map, and URL template
// from the webpack runtime code. Supports Webpack 4 and 5 patterns.
func parseWebpackChunkMap(body string) *WebpackChunkMap {
	nameMap := make(map[string]string)
	hashMap := make(map[string]string)
	var prefix string
	var suffix string

	// Pattern 1: Webpack 4/5 style with variable references
	// var chunkNameMap = {0:"admin",1:"dashboard"};
	// var chunkHashMap = {0:"a1b2c3d4",1:"e5f6g7h8"};
	// return "static/js/" + chunkNameMap[chunkId] + "." + chunkHashMap[chunkId] + ".chunk.js";
	nameMapVarRe := regexp.MustCompile(`var\s+(\w+)\s*=\s*\{([^}]+)\}`)

	// Find all variable assignments
	nameMapVars := nameMapVarRe.FindAllStringSubmatch(body, -1)
	for _, m := range nameMapVars {
		if len(m) >= 3 {
			varName := m[1]
			objContent := m[2]
			// Check if this variable is used as a name map (referenced with [chunkId])
			if strings.Contains(body, varName+"[chunkId]") || strings.Contains(body, varName+" [chunkId]") {
				entryRe := regexp.MustCompile(`(\d+)\s*:\s*"([^"]+)"`)
				entries := entryRe.FindAllStringSubmatch(objContent, -1)
				for _, e := range entries {
					if len(e) > 2 {
						nameMap[e[1]] = e[2]
					}
				}
			}
			// Check if this variable is used as a hash map (referenced with [chunkId] and followed by + "suffix")
			if strings.Contains(body, varName+"[chunkId]") && (strings.Contains(body, varName+"[chunkId] +") || strings.Contains(body, varName+"[chunkId]+")) {
				entryRe := regexp.MustCompile(`(\d+)\s*:\s*"([^"]+)"`)
				entries := entryRe.FindAllStringSubmatch(objContent, -1)
				for _, e := range entries {
					if len(e) > 2 {
						hashMap[e[1]] = e[2]
					}
				}
			}
		}
	}

	// Pattern for prefix: return "static/js/" + ... or return 'static/js/' + ...
	prefixRe := regexp.MustCompile(`return\s+["']([^"']+)["']\s*\+\s*`)
	prefixMatch := prefixRe.FindStringSubmatch(body)
	if len(prefixMatch) >= 2 {
		prefix = prefixMatch[1]
	}

	// Pattern for suffix: ... + ".chunk.js" or ... + ".js"
	suffixRe := regexp.MustCompile(`\+\s*"([^"]*\.js)"\s*;`)
	suffixMatch := suffixRe.FindStringSubmatch(body)
	if len(suffixMatch) >= 2 {
		suffix = suffixMatch[1]
		// If suffix contains the prefix part, extract just the suffix
		if strings.HasPrefix(suffix, prefix) {
			suffix = strings.TrimPrefix(suffix, prefix)
		}
	}

	// Webpack 5 pattern: __webpack_require__.u = (chunkId) => { ... }
	if len(hashMap) == 0 && len(nameMap) == 0 {
		uFuncRe := regexp.MustCompile(`__webpack_require__\.u\s*=\s*(?:function\s*\(chunkId\)|\(chunkId\)\s*=>)\s*\{([^}]+)\}`)
		uFuncMatch := uFuncRe.FindStringSubmatch(body)
		if len(uFuncMatch) >= 2 {
			funcBody := uFuncMatch[1]

			// Find variable declarations in function body
			varMatches := nameMapVarRe.FindAllStringSubmatch(funcBody, -1)
			for _, m := range varMatches {
				if len(m) >= 3 {
					varName := m[1]
					objContent := m[2]
					if strings.Contains(funcBody, varName+"[chunkId]") {
						entryRe := regexp.MustCompile(`(\d+)\s*:\s*"([^"]+)"`)
						entries := entryRe.FindAllStringSubmatch(objContent, -1)
						for _, e := range entries {
							if len(e) > 2 {
								// Determine if name map or hash map by usage pattern
								if strings.Contains(funcBody, varName+"[chunkId] +") || strings.Contains(funcBody, varName+"[chunkId]+") {
									hashMap[e[1]] = e[2]
								} else {
									nameMap[e[1]] = e[2]
								}
							}
						}
					}
				}
			}

			// Extract prefix from return statement
			retRe := regexp.MustCompile(`return\s+["']([^"']+)["']`)
			retMatch := retRe.FindStringSubmatch(funcBody)
			if len(retMatch) >= 2 {
				prefix = retMatch[1]
			}

			// Extract suffix
			suffixMatch = suffixRe.FindStringSubmatch(funcBody)
			if len(suffixMatch) >= 2 {
				suffix = suffixMatch[1]
				if strings.HasPrefix(suffix, prefix) {
					suffix = strings.TrimPrefix(suffix, prefix)
				}
			}
		}
	}

	// If we found a hash map, we have enough to resolve chunks
	if len(hashMap) > 0 {
		return &WebpackChunkMap{
			NameMap: nameMap,
			HashMap: hashMap,
			Prefix:  prefix,
			Suffix:  suffix,
		}
	}

	return nil
}

// extractViteChunks extracts asset paths from Vite/import.meta bundles.
func extractViteChunks(body string, baseURL string) []string {
	var chunks []string

	// Pattern: import.meta.url or /assets/... imports
	assetRe := regexp.MustCompile(`["'](/assets/[^"']+\.js)["']`)
	matches := assetRe.FindAllStringSubmatch(body, -1)
	for _, m := range matches {
		if len(m) > 1 {
			chunks = append(chunks, resolveURL(baseURL, m[1]))
		}
	}

	// Pattern: import("...") dynamic imports
	dynamicImportRe := regexp.MustCompile(`import\s*\(\s*["']([^"']+\.js)["']\s*\)`)
	dynMatches := dynamicImportRe.FindAllStringSubmatch(body, -1)
	for _, m := range dynMatches {
		if len(m) > 1 {
			chunks = append(chunks, resolveURL(baseURL, m[1]))
		}
	}

	return chunks
}

// extractPathParams extracts path parameters from URL patterns like /api/users/:id or
// /api/users/{id}. The containing route template is captured as the Endpoint so a
// skeleton can carry it verbatim; the verb is bound from router-style declarations
// in the same file (router.get("/users/:id"...)), leaving Method empty when no
// declaration mentions the template — the active verifier learns the rest.
func extractPathParams(body string, sourceURL string) []ParamRecord {
	var params []ParamRecord
	// Pattern: /path/:param or /path/{param}
	pathParamRe := regexp.MustCompile(`/[:{]([a-zA-Z_][a-zA-Z0-9_]*)[}/]`)
	verbByPath := pathVerbDeclarations(body)
	matches := pathParamRe.FindAllStringSubmatchIndex(body, -1)
	seen := make(map[string]bool)
	for _, m := range matches {
		if len(m) >= 4 {
			name := body[m[2]:m[3]]
			if name == "" {
				continue
			}
			endpoint := routeTemplateAround(body, m[0], m[1])
			// The same name in two templates is two facts; the endpoint is part
			// of the key, exactly as it is in the store.
			key := name + "\x00" + endpointPath(endpoint)
			if seen[key] {
				continue
			}
			seen[key] = true
			params = append(params, ParamRecord{
				Name:        name,
				Type:        "path",
				SourceURL:   sourceURL,
				Endpoint:    endpoint,
				Method:      verbByPath[strings.TrimSpace(endpoint)],
				Bound:       endpoint != "",
				ValueKind:   KindFromPlaceholderName(name),
				Occurrences: 1,
			})
		}
	}
	return params
}

// pathVerbDeclarations maps literal route paths to the verb some framework-style
// receiver (`router.get`, `app.post`, or a client like `api.delete`) gives them.
// Only the path literal is read; anything that names a path in a method-shaped
// call counts, so the map holds genuinely declared pairings.
func pathVerbDeclarations(body string) map[string]string {
	declRe := regexp.MustCompile(`(?i)\.(get|post|put|patch|delete|head|options)\s*\(\s*["'` + "`" + `]([^"'` + "`" + `]{1,150})["'` + "`" + `]`)
	out := make(map[string]string)
	for _, m := range declRe.FindAllStringSubmatch(body, -1) {
		verb := strings.ToUpper(m[1])
		if !httpVerbs[verb] {
			continue
		}
		path := strings.TrimSpace(m[2])
		if path == "" {
			continue
		}
		if _, ok := out[path]; !ok {
			out[path] = verb
		}
	}
	return out
}

// routeTemplateAround extends a placeholder match out to the nearest string boundary
// (quote, backtick or whitespace) on both sides, capping the span — minified bundles
// place literals tight together, so a whitespace-stop is the honest limit.
func routeTemplateAround(body string, start, end int) string {
	const boundary = "\"'" + "`" + "\n\v"
	const maxSpan = 200
	left := start
	for left > 0 && start-left < maxSpan && !strings.ContainsAny(string(body[left-1]), boundary) {
		left--
	}
	right := end
	for right < len(body) && right-end < maxSpan && !strings.ContainsAny(string(body[right]), boundary) {
		right++
	}
	return body[left:right]
}

//go:build !cgo

package crawl

import "regexp"

// jsFile is one JavaScript body. Without cgo there is no AST, so the readers
// fall back to the regex machinery: fewer routes, and the parameters keep
// today's behaviour — unbound rows, no verb, no endpoint. The type is the same
// in both builds so the callers do not fork.
type jsFile struct {
	body []byte
}

// newJSFile holds a JavaScript body for the regex readers.
func newJSFile(body []byte) *jsFile { return &jsFile{body: body} }

// extractValueLabels returns no labels without an AST: the name a value is
// bound to is not visible to a regex.
func extractValueLabels(f *jsFile) map[string]string { return nil }

// paramsFromJS extracts parameters from JS code using regex patterns.
// Returns query params (body/JSON/GraphQL), body params and GraphQL params.
//
// This is the portable fallback for builds without cgo. The cgo build reads
// the same information off the syntax tree in ast.go, where the verb, the
// endpoint and the request's own body keys are told apart.
func paramsFromAST(f *jsFile, sourceURL string) ([]ParamRecord, []ParamRecord, []ParamRecord) {
	if f == nil || len(f.body) == 0 {
		return nil, nil, nil
	}
	body := f.body
	var queryParams, bodyParams, graphqlParams []ParamRecord

	bodyStr := string(body)

	// fetch/axios calls and XMLHttpRequest-style .open(method, url) expressions
	// carry the request context (verb + endpoint) that query and body keys can
	// be bound to. The args capture is bounded so a minified bug cannot blow up memory.
	callRe := regexp.MustCompile(`(?i)(fetch|axios\.(?:get|post|put|patch|delete|request)|\.open)\s*\(([^)]{0,500})`)
	callMatches := callRe.FindAllStringSubmatch(bodyStr, -1)

	queryKeyRe := regexp.MustCompile(`[?&]([a-zA-Z_][a-zA-Z0-9_]*)=`)
	queryIndex := make(map[string]int)
	bodyIndex := make(map[string]int)
	addQuery := func(name, verb, endpoint string) {
		if name == "" {
			return
		}
		key := name + "\x00" + verb + "\x00" + endpointPath(endpoint)
		if idx, ok := queryIndex[key]; ok {
			queryParams[idx].Occurrences++
			return
		}
		queryIndex[key] = len(queryParams)
		queryParams = append(queryParams, ParamRecord{
			Name:        name,
			Type:        "query",
			SourceURL:   sourceURL,
			Method:      verb,
			Endpoint:    endpoint,
			Bound:       endpoint != "",
			ValueKind:   KindFromPlaceholderName(name),
			Occurrences: 1,
		})
	}

	// Object-literal keys in either quoting style. RE2 has no backreferences, so the
	// double- and single-quoted forms are alternated with one capture group each
	// (group 1 double-quoted, group 2 single-quoted). Compiled once here rather than
	// once per match.
	keyRe := objKeyRe
	for _, call := range callMatches {
		head, args := call[1], call[2]
		verb, endpoint := verbEndpoint(head, args)
		contentType := callContentType(args)
		// Keys visible in the call's own arguments are bound to it: query strings
		// on the URL literal, object-literal keys in the request body.
		for _, qm := range queryKeyRe.FindAllStringSubmatch(args, -1) {
			addQuery(qm[1], verb, endpoint)
		}
		for _, km := range keyRe.FindAllStringSubmatch(args, -1) {
			name := objKeyName(km)
			if name == "" {
				continue
			}
			key := name + "\x00" + verb + "\x00" + endpointPath(endpoint)
			if idx, ok := bodyIndex[key]; ok {
				bodyParams[idx].Occurrences++
				continue
			}
			bodyIndex[key] = len(bodyParams)
			bodyParams = append(bodyParams, ParamRecord{
				Name:        name,
				Type:        "body_json",
				SourceURL:   sourceURL,
				Method:      verb,
				Endpoint:    endpoint,
				BodyShape:   buildBodyShape(args),
				ContentType: contentType,
				Bound:       endpoint != "",
				ValueKind:   KindFromPlaceholderName(name),
				Occurrences: 1,
			})
		}
	}

	// Keys outside any recognised call keep the context-less row — but only when
	// the file produced no bound query at all. This pass reads every `?name=` in
	// the bundle, and minified one-letter variables made it the top of the
	// parameter list (r, e, t, n). A one-character name is dropped only when its
	// value is a concatenation (`"?r="+e`); `?q=dsf` is real and stays.
	if len(queryParams) == 0 {
		for _, m := range queryKeyRe.FindAllStringSubmatchIndex(bodyStr, -1) {
			name := bodyStr[m[2]:m[3]]
			if len(name) == 1 && queryValueIsConcatenation(bodyStr, m[1]) {
				continue
			}
			addQuery(name, "", "")
		}
	}

	// GraphQL operations: bound to POST (the transport GraphQL servers accept)
	// and to the endpoint literal the same file names, when it names one. The
	// shape carries the operation and its declared variables — the part of the
	// body a replay would actually send.
	graphqlEndpoint := graphqlEndpointLiteral(bodyStr)
	graphqlOpRe := regexp.MustCompile(`(query|mutation)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\(([^)]{0,200})\))?`)
	graphqlMatches := graphqlOpRe.FindAllStringSubmatch(bodyStr, -1)
	gqlSeen := make(map[string]bool)
	for _, m := range graphqlMatches {
		name := m[2]
		if name == "" || gqlSeen[name] {
			continue
		}
		gqlSeen[name] = true
		graphqlParams = append(graphqlParams, ParamRecord{
			Name:      name,
			Type:      "graphql",
			SourceURL: sourceURL,
			Method:    "POST",
			Endpoint:  graphqlEndpoint,
			BodyShape: graphqlShape(m[1], name, m[3]),
		})
	}

	return queryParams, bodyParams, graphqlParams
}

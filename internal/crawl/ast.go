//go:build cgo

package crawl

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/BishopFox/jsluice"
)

// jsFile is one parsed JavaScript body.
//
// The parse is the expensive part of the analysis, and until now only the
// route extractor paid for it: the parameter binder and the secret labeller
// read the same bytes with regexes. One parse, three readers — that is what
// this type is for.
type jsFile struct {
	body     []byte
	analyzer *jsluice.Analyzer
}

// newJSFile parses a JavaScript body once.
func newJSFile(body []byte) *jsFile {
	return &jsFile{body: body, analyzer: jsluice.NewAnalyzer(body)}
}

// callQuery matches every call expression: the shape that carries a request's
// verb, its endpoint and its parameters.
const callQuery = "(call_expression) @c"

// requestInitKeys are the option-object keys a fetch-style request carries.
// The object that holds one of them is the request's *options*, not its body —
// which is the distinction the regex pass could not make, and the reason
// "headers", "method" and "body" turned up as body parameters.
var requestInitKeys = map[string]bool{
	"method":         true,
	"headers":        true,
	"credentials":    true,
	"signal":         true,
	"mode":           true,
	"cache":          true,
	"redirect":       true,
	"referrer":       true,
	"referrerPolicy": true,
	"integrity":      true,
	"keepalive":      true,
	"duplex":         true,
	"body":           true,
}

// httpVerbsByCallee maps the last segment of a callee name to the verb it
// implies. axios.post("/x") is a POST; fetch("/x") is a GET unless its
// options say otherwise.
var httpVerbsByCallee = map[string]string{
	"get":     "GET",
	"post":    "POST",
	"put":     "PUT",
	"patch":   "PATCH",
	"delete":  "DELETE",
	"head":    "HEAD",
	"options": "OPTIONS",
}

// labelQuery matches every string literal — the values a bundle carries.
const labelQuery = "(string) @s"

// extractValueLabels reads the name each string literal is bound to.
//
// The name is the evidence a regex pass cannot have: `apiKey: "…"` says the
// value is a key, `chunkHash: "…"` says it is not, and a literal with no name
// says nothing at all — which is a fact, not a guess.
//
// The names only exist in unminified source, so this is worth most on the
// original sources a source map carries — which the crawl already reads.
func extractValueLabels(f *jsFile) map[string]string {
	out := map[string]string{}
	if f == nil || f.analyzer == nil {
		return out
	}
	f.analyzer.Query(labelQuery, func(n *jsluice.Node) {
		v := n.RawString()
		if len(v) < 8 {
			return
		}
		if _, ok := out[v]; ok {
			return
		}
		if lbl := labelOf(n); lbl != "" {
			out[v] = lbl
		}
	})
	return out
}

// labelOf walks up from a string literal to the name it is bound to: a
// variable declarator's name, a property's key, or an assignment's left.
func labelOf(n *jsluice.Node) string {
	for depth := 0; depth < 6 && n != nil; depth++ {
		p := n.Parent()
		if p == nil {
			return ""
		}
		switch p.Type() {
		case "variable_declarator":
			if c := p.ChildByFieldName("name"); c != nil {
				return c.Content()
			}
		case "pair":
			if c := p.ChildByFieldName("key"); c != nil {
				return c.Content()
			}
		case "assignment_expression":
			if c := p.ChildByFieldName("left"); c != nil {
				return c.Content()
			}
		case "property":
			if c := p.ChildByFieldName("key"); c != nil {
				return c.Content()
			}
		case "member_expression":
			if c := p.ChildByFieldName("property"); c != nil {
				return c.Content()
			}
		}
		n = p
	}
	return ""
}

// queryKeyRe matches a query key in a URL literal. It is used for the rows the
// tree cannot bind: a key that appears outside any call site is still evidence
// of what the application asks for.
var queryKeyRe = regexp.MustCompile(`[?&]([a-zA-Z_][a-zA-Z0-9_]*)=`)

// paramsFromAST reads the request parameters out of the parsed file.
//
// What the tree buys over the regex pass it replaces:
//
//   - the verb, taken from the callee (axios.post) or the options object
//     (fetch's `method`);
//   - the endpoint, taken from the argument that names it;
//   - the request's *body* keys, told apart from its *options* keys by the
//     argument position and the option keys themselves — so "headers",
//     "method" and "body" stop turning up as body parameters;
//   - the query keys, both the ones in the URL literal and the ones in an
//     axios `params` object.
//
// The rows it cannot bind are still collected, as unbound rows: the name is
// evidence of what the application asks for even when the tree cannot say
// which request it belongs to.
func paramsFromAST(f *jsFile, sourceURL string) ([]ParamRecord, []ParamRecord, []ParamRecord) {
	if f == nil || len(f.body) == 0 {
		return nil, nil, nil
	}
	var queryParams, bodyParams []ParamRecord
	// The key includes the endpoint and the verb: `id` in /users/:id and `id` in
	// /orders/:id are different facts, and the store keys its rows the same way.
	// Occurrences counts the call sites that share the key.
	queryIndex := map[string]int{}
	bodyIndex := map[string]int{}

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
	addBody := func(name, verb, endpoint, shape, contentType string) {
		if name == "" {
			return
		}
		key := name + "\x00" + verb + "\x00" + endpointPath(endpoint)
		if idx, ok := bodyIndex[key]; ok {
			bodyParams[idx].Occurrences++
			return
		}
		bodyIndex[key] = len(bodyParams)
		bodyParams = append(bodyParams, ParamRecord{
			Name:        name,
			Type:        "body_json",
			SourceURL:   sourceURL,
			Method:      verb,
			Endpoint:    endpoint,
			BodyShape:   shape,
			ContentType: contentType,
			Bound:       endpoint != "",
			ValueKind:   KindFromPlaceholderName(name),
			Occurrences: 1,
		})
	}

	f.analyzer.Query(callQuery, func(n *jsluice.Node) {
		fn := n.ChildByFieldName("function")
		args := n.ChildByFieldName("arguments")
		if fn == nil || args == nil {
			return
		}
		callee := strings.TrimSpace(fn.Content())
		if callee == "" {
			return
		}
		// The endpoint is the first argument that names one.
		endpoint := ""
		for i := 0; i < args.NamedChildCount(); i++ {
			arg := args.NamedChild(i)
			if arg == nil || !arg.IsStringy() {
				continue
			}
			raw := strings.TrimSpace(arg.CollapsedString())
			if raw == "" {
				continue
			}
			if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "http") {
				endpoint = raw
			}
			break
		}

		// The verb: the callee's own name wins (axios.post), then the options
		// object (fetch's `method`), then GET.
		verb := ""
		if seg := lastSegment(callee); seg != "" {
			verb = httpVerbsByCallee[strings.ToLower(seg)]
		}
		optionsNode, options := requestOptions(args)
		// The tree matches every call, including JSON.stringify({...}) and
		// format({...}). The old name-only dedupe hid those bodies behind the
		// real request; the endpoint-aware key exposed them as unbound GET rows.
		// Only a request-shaped callee (or one carrying an options object or an
		// endpoint literal) is a request.
		if !isRequestCall(callee, endpoint, options.HasValidNode()) {
			return
		}
		// The headers live inside the call's arguments text; the options object
		// wrapper does not expose its source.
		contentType := callContentType(args.Content())
		if verb == "" && options.HasValidNode() {
			verb = strings.ToUpper(options.GetString("method", "GET"))
		}
		if verb == "" {
			verb = "GET"
		}

		// The query keys: the URL literal's own query string, and an axios
		// `params` object.
		if endpoint != "" {
			for _, k := range queryKeysInURL(endpoint) {
				addQuery(k, verb, endpoint)
			}
		}
		if options.HasValidNode() {
			if params := options.GetObject("params"); params.HasValidNode() {
				for _, k := range params.GetKeys() {
					addQuery(k, verb, endpoint)
				}
			}
		}

		// The body: the options object's `body` (a JSON string, or an object
		// literal), or a plain object argument that is not the options.
		if options.HasValidNode() {
			if body := options.GetNode("body"); body != nil {
				for _, k := range bodyKeys(body) {
					addBody(k, verb, endpoint, astBodyShape(body, 0), contentType)
				}
			}
		}
		for i := 0; i < args.NamedChildCount(); i++ {
			arg := args.NamedChild(i)
			if arg == nil || arg.Type() != "object" {
				continue
			}
			// An object argument that is not the options object is the body
			// (axios.post(url, data)).
			if optionsNode != nil && sameNode(arg, optionsNode) {
				continue
			}
			obj := arg.AsObject()
			if !obj.HasValidNode() {
				continue
			}
			keys := obj.GetKeys()
			isOptions := false
			for _, k := range keys {
				if requestInitKeys[strings.ToLower(k)] {
					isOptions = true
					break
				}
			}
			if isOptions {
				continue
			}
			for _, k := range keys {
				addBody(k, verb, endpoint, astBodyShape(arg, 0), contentType)
			}
		}
	})

	// The rows the tree could not bind. Only when the file produced no bound
	// query at all: this pass reads every `?name=` in the bundle, and minified
	// one-letter variables made it the top of the parameter list (r, e, t, n).
	// A one-character name is dropped only when its value is a concatenation
	// (`"?r="+e`); `?q=dsf` is a real query parameter and stays.
	if len(queryParams) == 0 {
		text := string(f.body)
		for _, m := range queryKeyRe.FindAllStringSubmatchIndex(text, -1) {
			name := text[m[2]:m[3]]
			if len(name) == 1 && queryValueIsConcatenation(text, m[1]) {
				continue
			}
			addQuery(name, "", "")
		}
	}

	// The GraphQL operations are matched on their own shape (an operation
	// name and its variables), which the tree does not make simpler.
	graphqlParams := extractGraphQLParams(f.body, sourceURL)
	return queryParams, bodyParams, graphqlParams
}

// isRequestCall reports whether a matched call expression is an HTTP request.
// The AST query is deliberately broad; the binder must not treat every call with
// an object argument as a request body.
func isRequestCall(callee, endpoint string, hasOptions bool) bool {
	seg := strings.ToLower(lastSegment(callee))
	switch seg {
	case "fetch", "open", "request", "axios":
		return true
	}
	if _, ok := httpVerbsByCallee[seg]; ok {
		return true
	}
	if strings.Contains(strings.ToLower(callee), "axios") {
		return true
	}
	return hasOptions || endpoint != ""
}

// requestOptions finds the argument that holds a request's options: an object
// literal carrying one of the RequestInit keys. It returns the node, so the
// caller can tell the options apart from a body that is also an object.
func requestOptions(args *jsluice.Node) (*jsluice.Node, jsluice.Object) {
	for i := 0; i < args.NamedChildCount(); i++ {
		arg := args.NamedChild(i)
		if arg == nil || arg.Type() != "object" {
			continue
		}
		obj := arg.AsObject()
		if !obj.HasValidNode() {
			continue
		}
		for _, k := range obj.GetKeys() {
			if requestInitKeys[strings.ToLower(k)] {
				return arg, obj
			}
		}
	}
	return nil, jsluice.Object{}
}

// astBodyShape renders a request body's shape: the keys it carries, nested up
// to three levels, in the same form the regex builder produced. A body that is
// a JSON string (fetch's `body: JSON.stringify({...})`) is read as JSON.
func astBodyShape(n *jsluice.Node, depth int) string {
	if n == nil || depth > 3 {
		return ""
	}
	if n.Type() == "object" {
		obj := n.AsObject()
		if !obj.HasValidNode() {
			return ""
		}
		var b strings.Builder
		b.WriteByte('{')
		for i, k := range obj.GetKeys() {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(k)
			if child := obj.GetNode(k); child != nil {
				if sub := astBodyShape(child, depth+1); sub != "" {
					b.WriteByte(':')
					b.WriteString(sub)
				}
			}
		}
		b.WriteByte('}')
		return b.String()
	}
	if n.Type() == "call_expression" {
		// fetch(url, {body: JSON.stringify({...})}) — the body is a call, and
		// the object is its argument.
		args := n.ChildByFieldName("arguments")
		if args == nil {
			return ""
		}
		inner := args.NamedChild(0)
		if inner == nil {
			return ""
		}
		return astBodyShape(inner, depth+1)
	}
	if !n.IsStringy() {
		return ""
	}
	raw := strings.TrimSpace(n.RawString())
	if !strings.HasPrefix(raw, "{") {
		return ""
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		return ""
	}
	keys := make([]string, 0, len(decoded))
	for k := range decoded {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
	}
	b.WriteByte('}')
	return b.String()
}

// bodyKeys reads the keys of a request body: an object literal's keys, the
// keys of the JSON a body string carries, or the keys of the object a
// JSON.stringify call wraps.
func bodyKeys(body *jsluice.Node) []string {
	if body == nil {
		return nil
	}
	if body.Type() == "object" {
		obj := body.AsObject()
		if !obj.HasValidNode() {
			return nil
		}
		return obj.GetKeys()
	}
	if body.Type() == "call_expression" {
		args := body.ChildByFieldName("arguments")
		if args == nil {
			return nil
		}
		inner := args.NamedChild(0)
		if inner == nil || inner.Type() != "object" {
			return nil
		}
		obj := inner.AsObject()
		if !obj.HasValidNode() {
			return nil
		}
		return obj.GetKeys()
	}
	if !body.IsStringy() {
		return nil
	}
	raw := strings.TrimSpace(body.RawString())
	if !strings.HasPrefix(raw, "{") {
		return nil
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		return nil
	}
	keys := make([]string, 0, len(decoded))
	for k := range decoded {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// queryKeysInURL reads the query keys out of a URL literal.
func queryKeysInURL(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	q := u.Query()
	if len(q) == 0 {
		return nil
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	return keys
}

// lastSegment returns the last dot-separated segment of a callee name:
// "axios.post" is "post", "fetch" is "fetch".
func lastSegment(callee string) string {
	if i := strings.LastIndex(callee, "."); i >= 0 && i+1 < len(callee) {
		return callee[i+1:]
	}
	return callee
}

// sameNode reports whether two nodes are the same source range.
func sameNode(a, b *jsluice.Node) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Content() == b.Content()
}

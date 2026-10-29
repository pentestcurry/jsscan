package crawl

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

// shapeField is one key of an extracted body shape, with whatever is nested under it.
type shapeField struct {
	name string
	kids []shapeField
}

// bodyPayload renders a request body from the key tree extraction recorded for an
// endpoint, so a replay sends a body a validating server will accept instead of "{}".
//
// Every leaf gets a typed placeholder: the name picks the kind, an observed exemplar
// wins when the crawl saw one, and the static default fills in otherwise — the same
// hydration the route verifier already does. A shape that is not the brace/comma tree
// buildBodyShape emits, or that carries no key at all, is refused so the caller keeps
// "{}": a body is never invented, and a form or multipart body is never sent as JSON.
func bodyPayload(shape string, observed *ObservedValues) ([]byte, bool) {
	tree, ok := parseBodyShape(shape)
	if !ok || len(tree) == 0 {
		return nil, false
	}
	out, err := json.Marshal(shapeValue(tree, observed))
	if err != nil {
		return nil, false
	}
	return out, true
}

// bodyPayloadFor renders the body under the content type the call actually
// stated. JSON keeps bodyPayload's typed placeholders; a form body is flattened
// to key=value with the same placeholders, because sending a JSON object under
// application/x-www-form-urlencoded is a request the API never made. Multipart
// is refused: a boundary and its parts cannot be invented.
func bodyPayloadFor(shape, contentType string, observed *ObservedValues) ([]byte, bool) {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.Contains(ct, "multipart/") {
		return nil, false
	}
	if !strings.Contains(ct, "x-www-form-urlencoded") {
		return bodyPayload(shape, observed)
	}
	tree, ok := parseBodyShape(shape)
	if !ok || len(tree) == 0 {
		return nil, false
	}
	vals := url.Values{}
	for _, f := range tree {
		if len(f.kids) > 0 {
			continue
		}
		vals.Set(f.name, placeholderValue(f.name, observed))
	}
	if len(vals) == 0 {
		return nil, false
	}
	return []byte(vals.Encode()), true
}

// shapeValue renders parsed fields to the object a JSON body is marshalled from.
func shapeValue(fields []shapeField, observed *ObservedValues) map[string]any {
	m := make(map[string]any, len(fields))
	for _, f := range fields {
		if len(f.kids) > 0 {
			m[f.name] = shapeValue(f.kids, observed)
			continue
		}
		m[f.name] = placeholderValue(f.name, observed)
	}
	return m
}

// placeholderValue is what a leaf carries: an observed exemplar of the kind its name
// implies, otherwise the static default for that kind.
func placeholderValue(name string, observed *ObservedValues) string {
	kind := KindFromPlaceholderName(name)
	if observed != nil {
		if v := observed.get(kind); v != "" {
			return v
		}
	}
	if v := defaultValues[kind]; v != "" {
		return v
	}
	return "x"
}

// parseBodyShape reads the tree buildBodyShape emits: `{orderId,customer_ref,profile:{name,email}}`.
// A key is a bare name, or a name followed by `:` and a nested tree.
func parseBodyShape(shape string) ([]shapeField, bool) {
	s := strings.TrimSpace(shape)
	if len(s) < 2 || s[0] != '{' || s[len(s)-1] != '}' {
		return nil, false
	}
	return parseShapeLevel(s[1 : len(s)-1])
}

func parseShapeLevel(s string) ([]shapeField, bool) {
	var out []shapeField
	depth, start := 0, 0
	flush := func(seg string) bool {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return true
		}
		colon := strings.IndexByte(seg, ':')
		if colon < 0 {
			if strings.ContainsAny(seg, "{}") {
				return false
			}
			out = append(out, shapeField{name: seg})
			return true
		}
		name := strings.TrimSpace(seg[:colon])
		if name == "" {
			return false
		}
		kids, ok := parseBodyShape(seg[colon+1:])
		if !ok || len(kids) == 0 {
			return false
		}
		out = append(out, shapeField{name: name, kids: kids})
		return true
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return nil, false
			}
		case ',':
			if depth != 0 {
				continue
			}
			if !flush(s[start:i]) {
				return nil, false
			}
			start = i + 1
		}
	}
	if depth != 0 {
		return nil, false
	}
	return out, flush(s[start:])
}

// bodyShapeKey names the lookup that ties a replay target to the body its own
// extraction recorded. Both sides go through endpointPath, because one is a stored
// endpoint and the other a full URL.
func bodyShapeKey(method, endpoint string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" || m == "?" {
		m = "POST"
	}
	return m + " " + endpointPath(endpoint)
}

// endpointPath reduces a stored endpoint or a full URL to the path that keys a body shape.
func endpointPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		return u.Path
	}
	return raw
}

// mutateBodyIdentifier rewrites one identifier-shaped body value to a different value
// of the same kind — the step that turns "the endpoint answered both clients" into "a
// different identifier still returned a matching object".
//
// It declines when the body carries nothing identifier-shaped: a mutation with no
// identifier proves nothing, and inventing one would send a request the API never made.
// Of several candidates the most unambiguous kind wins, using the same ranking the path
// mutator uses, so an int is preferred over a slug.
func mutateBodyIdentifier(payload []byte, observed *ObservedValues) ([]byte, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	var body map[string]any
	if err := json.Unmarshal(payload, &body); err != nil {
		return nil, false
	}
	var best *bodyCandidate
	collectIdentifiers(body, nil, &best)
	if best == nil {
		return nil, false
	}
	next, ok := differentValue(best.kind, best.value, observed)
	if !ok || next == best.value {
		return nil, false
	}
	setPath(body, best.path, next)
	out, err := json.Marshal(body)
	if err != nil {
		return nil, false
	}
	return out, true
}

type bodyCandidate struct {
	path  []string
	kind  string
	value string
}

// collectIdentifiers walks the body in key order, so the choice is the same on every
// run, and keeps the candidate with the strongest kind.
func collectIdentifiers(m map[string]any, path []string, best **bodyCandidate) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		child := append(append([]string(nil), path...), k)
		switch v := m[k].(type) {
		case map[string]any:
			collectIdentifiers(v, child, best)
		case string:
			kind := classifyValue(v)
			if kind == "" {
				continue
			}
			if *best == nil || kindPreference[kind] < kindPreference[(*best).kind] {
				*best = &bodyCandidate{path: child, kind: kind, value: v}
			}
		}
	}
}

func setPath(m map[string]any, path []string, value any) {
	for i, key := range path {
		if i == len(path)-1 {
			m[key] = value
			return
		}
		next, ok := m[key].(map[string]any)
		if !ok {
			return
		}
		m = next
	}
}

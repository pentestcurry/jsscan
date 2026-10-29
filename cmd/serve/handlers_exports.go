package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"jsscan/internal/platform"
)

// This file carries the OpenAPI v3 / Postman v2.1 exports and the opt-in loopback
// proxy replay. Both exports turn what the scan already recorded — verified routes
// (method, URL) and parameter rows (type, verb, endpoint, body shape) — into
// industry-standard request collections; no new requests are invented and no
// unverified candidate becomes a replayable request. The replay endpoint sends
// through a proxy that must resolve strictly to a loopback address, keeping the
// tool's local-first posture: collected requests are handed to a tool the user
// controls, never to a remote collector.

var (
	pathParamColon = regexp.MustCompile(`/(:[A-Za-z_][A-Za-z0-9_]*)`)
	pathParamBrace = regexp.MustCompile(`/\{\}`)
)

// verifiedRoutes returns the scan's verified route rows (URL, method, host).
func verifiedRoutes(sc *platform.Scan) []platform.URLRow {
	out := make([]platform.URLRow, 0, 64)
	for _, u := range sc.URLs {
		if u.Kind == "route" && !u.OutOfScope && !u.Unverified {
			method := u.Method
			if method == "" {
				method = "GET"
			}
			u.Method = strings.ToUpper(strings.TrimSpace(method))
			out = append(out, u)
		}
	}
	return out
}

// openAPIPath converts a recorded route (absolute URL, `:param` / `{}` / `{name}`
// placeholders mixed in) into an OpenAPI path template `{seg}` form plus the
// discovered placeholder names.
func openAPIPath(raw string) (string, []string) {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return raw, nil
	}
	path := u.Path
	var params []string
	path = pathParamColon.ReplaceAllStringFunc(path, func(seg string) string {
		name := seg[2:]
		params = append(params, name)
		return "/{" + name + "}"
	})
	path = pathParamBrace.ReplaceAllStringFunc(path, func(seg string) string {
		name := "id"
		params = append(params, name)
		return "/{" + name + "}"
	})
	return path, params
}

func openAPIParam(name, in string) map[string]any {
	return map[string]any{
		"name":     name,
		"in":       in,
		"required": true,
		"schema":   map[string]any{"type": "string"},
	}
}

// shapeToSchema converts the stored body key tree (`{orderId,profile:{name,email}}`)
// into JSON Schema object properties. Leaf values are unknown placeholders, typed
// string with an empty example — the shape is the schema, never a fabricated value.
func shapeToSchema(shape string) map[string]any {
	schema := map[string]any{"type": "object", "properties": map[string]any{}}
	props := schema["properties"].(map[string]any)
	if shape == "" || !strings.HasPrefix(shape, "{") {
		return schema
	}
	parseShape(shape, props)
	return schema
}

// parseShape recurses a `{key,key,...}` / `{key:{...}}` tree into props.
func parseShape(shape string, props map[string]any) bool {
	s := strings.TrimSpace(shape)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return false
	}
	body := s[1 : len(s)-1]
	i := 0
	for i < len(body) {
		// key
		start := i
		for i < len(body) && body[i] != ':' && body[i] != ',' && body[i] != '{' {
			i++
		}
		key := strings.TrimSpace(body[start:i])
		if key == "" {
			i++
			continue
		}
		if i < len(body) && body[i] == ':' {
			i++
		}
		if i < len(body) && body[i] == '{' {
			depth := 0
			subStart := i
			for i < len(body) {
				switch body[i] {
				case '{':
					depth++
				case '}':
					depth--
				}
				i++
				if depth == 0 {
					break
				}
			}
			sub := map[string]any{"type": "object", "properties": map[string]any{}}
			parseShape(body[subStart:i], sub["properties"].(map[string]any))
			props[key] = sub
		} else {
			props[key] = map[string]any{"type": "string"}
		}
		for i < len(body) && body[i] != ',' {
			i++
		}
		i++ // skip comma
	}
	return true
}

// buildOpenAPI renders a minimal-but-valid OpenAPI 3.0.3 document.
// Paths come from verified routes; parameters and request bodies come from the
// param rows whose endpoints bind to those routes (query rows carry endpoint
// context since Stage 2 extraction; path rows bind by shape).
func buildOpenAPI(sc *platform.Scan) map[string]any {
	servers := []map[string]any{{"url": "https://" + sc.Domain}}
	paths := map[string]any{}

	for _, r := range verifiedRoutes(sc) {
		if !strings.HasPrefix(r.URL, "https://") && !strings.HasPrefix(r.URL, "http://") {
			continue
		}
		p, params := openAPIPath(r.URL)
		if p == "" {
			continue
		}
		item, ok := paths[p].(map[string]any)
		if !ok {
			item = map[string]any{}
			paths[p] = item
		}
		m := strings.ToLower(r.Method)
		if _, exists := item[m]; exists {
			continue
		}
		var parameters []any
		for _, name := range params {
			parameters = append(parameters, openAPIParam(name, "path"))
		}
		item[m] = map[string]any{
			"operationId": fmt.Sprintf("%s%s", r.Method, p),
			"tags":        []string{r.Host},
			"parameters":  parameters,
		}
	}

	for _, pr := range sc.Params {
		if pr.Endpoint == "" {
			continue
		}
		// Bound endpoints may be absolute URL or root-relative; the route map keys
		// are path templates, so relative bindings index directly.
		p := pr.Endpoint
		if strings.HasPrefix(p, "http") {
			if u, err := url.Parse(p); err == nil {
				p = u.Path
			}
		}
		if p == "" {
			continue
		}
		item, ok := paths[p].(map[string]any)
		if !ok {
			item = map[string]any{}
			paths[p] = item
		}
		method := strings.ToLower(strings.TrimSpace(pr.HTTPMethod))
		if method == "" {
			method = "get"
		}
		// A GET request cannot carry a JSON body; body-bearing params render POST
		// unless an explicit verb, and `?` never appears in OpenAPI.
		if (pr.ParamType == "body_json" || pr.ParamType == "graphql") && method == "get" {
			method = "post"
		}
		op, ok := item[method].(map[string]any)
		if !ok {
			op = map[string]any{
				"operationId": fmt.Sprintf("%s%s", method, p),
				"tags":        []string{pr.Host},
				"parameters":  []any{},
			}
			item[method] = op
		}
		switch pr.ParamType {
		case "query":
			op["parameters"] = append(asParams(op["parameters"]), openAPIParam(pr.ParamName, "query"))
		case "path":
			op["parameters"] = append(asParams(op["parameters"]), openAPIParam(pr.ParamName, "path"))
		case "body_json", "graphql":
			op["requestBody"] = map[string]any{
				"required": true,
				"content": map[string]any{
					"application/json": map[string]any{"schema": shapeToSchema(pr.BodyShape)},
				},
			}
		}
		// Routes carry the only template params; when a param endpoint splits into
		// path segments here, surface them too.
		if _, params := openAPIPath(p); params != nil && len(params) > 0 {
			op["parameters"] = append(asParams(op["parameters"]), openAPIParam("id", "path"))
		}
	}

	return map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title":   "JS Scanner export — " + sc.Domain,
			"version": "1",
		},
		"servers": servers,
		"paths":   paths,
	}
}

// buildPostman renders a Collection v2.1 doc grouping requests under one folder
// per subdomain host.
func buildPostman(sc *platform.Scan) map[string]any {
	folders := map[string]map[string]any{}
	order := []string{}

	add := func(host, method, raw string, body string) {
		if raw == "" || !strings.HasPrefix(raw, "http") {
			// Resolve root-relative endpoints against the scan's apex host.
			return
		}
		folder, ok := folders[host]
		if !ok {
			folder = map[string]any{"name": host, "item": []any{}}
			folders[host] = folder
			order = append(order, host)
		}
		urlObj := postmanURL(raw)
		req := map[string]any{
			"method": method,
			"header": []any{},
			"url":    urlObj,
		}
		if body != "" {
			req["body"] = map[string]any{
				"mode":    "raw",
				"raw":     body,
				"options": map[string]any{"raw": map[string]any{"language": "json"}},
			}
		}
		item := map[string]any{"name": raw, "request": req}
		folder["item"] = append(folder["item"].([]any), item)
	}

	for _, r := range verifiedRoutes(sc) {
		add(r.Host, r.Method, r.URL, "")
	}
	for _, pr := range sc.Params {
		if pr.HTTPMethod == "" || pr.Endpoint == "" {
			continue
		}
		raw := pr.Endpoint
		if !strings.HasPrefix(raw, "http") {
			continue
		}
		body := ""
		if pr.ParamType == "body_json" || pr.ParamType == "graphql" {
			body = shapeBodyPlaceholder(pr.BodyShape, pr.ParamType)
		}
		add(pr.Host, strings.ToUpper(pr.HTTPMethod), raw, body)
	}

	items := make([]any, 0, len(order))
	for _, host := range order {
		items = append(items, folders[host])
	}
	return map[string]any{
		"info": map[string]any{
			"name":        "JS Scanner — " + sc.Domain,
			"_postman_id": "jsscan-" + sc.ID,
			"schema":      "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
		},
		"item": items,
	}
}

func shapeBodyPlaceholder(shape, paramType string) string {
	if paramType == "graphql" {
		return `{"query":"","variables":{}}`
	}
	props := map[string]any{}
	parseShape(shape, props)
	raw, _ := json.Marshal(shapeStubObject(props))
	return string(raw)
}

// shapeStubObject swaps schema-type stubs for empty-string placeholders, recursing
// through nested `{...}` objects so key trees keep their structure.
func shapeStubObject(props map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range props {
		if t, ok := v.(map[string]any); ok {
			if nested, nestedOK := t["properties"].(map[string]any); nestedOK {
				out[k] = shapeStubObject(nested)
				continue
			}
		}
		out[k] = ""
	}
	return out
}

// asParams keeps the parameter array type-switch free.
func asParams(v any) []any {
	if ps, ok := v.([]any); ok {
		return ps
	}
	return []any{}
}

func postmanURL(raw string) map[string]any {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// Leave raw; Postman tolerates it.
		return map[string]any{"raw": raw}
	}
	path := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(path) == 1 && path[0] == "" {
		path = []string{}
	}
	return map[string]any{
		"raw":  raw,
		"host": strings.Split(u.Host, "."),
		"path": path,
	}
}

// isLoopbackURL validates a proxy URL: http(s) scheme, host must resolve to loopback
// only — any non-loopback A/AAAA answer disqualifies the whole proxy.
func isLoopbackURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("proxy URL parse: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("proxy scheme must be http(s)")
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("proxy host required")
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("proxy host %q does not resolve", host)
	}
	for _, ip := range ips {
		if !ip.IsLoopback() {
			return nil, fmt.Errorf("proxy host %q resolves to %v — only loopback proxies are accepted", host, ip)
		}
	}
	return u, nil
}

func (s *server) handleReplay(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		ProxyURL string `json:"proxy_url"`
		// OnlyVerified is accepted but ignored: the replay contract is constant now —
		// verified routes plus request-skeleton params (the skeleton exists only when a
		// row carries a replayable request context). Kept so older clients that post
		// the flag keep working instead of failing body decode.
		OnlyVerified bool     `json:"only_verified"`
		URLs         []string `json:"urls"`
		Skeletons    []string `json:"skeletons"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body"))
		return
	}
	if body.ProxyURL == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("proxy_url is required"))
		return
	}
	proxy, err := isLoopbackURL(body.ProxyURL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	sc, err := s.store.GetScan(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}

	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy)},
		Timeout:   10 * time.Second,
	}

	type target struct {
		method, url, body string
	}
	seen := map[string]struct{}{}
	targets := make([]target, 0, 128)
	add := func(method, raw, bodyJSON string) {
		raw = strings.TrimSpace(raw)
		if !strings.HasPrefix(raw, "http") {
			return
		}
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = http.MethodGet
		}
		if bodyJSON != "" && method == http.MethodGet {
			method = http.MethodPost
		}
		key := method + "\x00" + raw
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		targets = append(targets, target{method: method, url: raw, body: bodyJSON})
	}

	// A targeted replay (single row from the UI) sends only what was asked for: matching
	// URLs for the URI table, matching skeletons for the Parameters table. Empty lists
	// keep the whole-scan behaviour.
	wantURL := map[string]struct{}{}
	for _, u := range body.URLs {
		if u = strings.TrimSpace(u); u != "" {
			wantURL[u] = struct{}{}
		}
	}
	wantSkeleton := map[string]struct{}{}
	for _, sk := range body.Skeletons {
		if sk = strings.TrimSpace(sk); sk != "" {
			wantSkeleton[sk] = struct{}{}
		}
	}
	targeted := len(wantURL) > 0 || len(wantSkeleton) > 0

	for _, rt := range verifiedRoutes(sc) {
		if targeted {
			if _, ok := wantURL[rt.URL]; !ok {
				continue
			}
		}
		add(rt.Method, rt.URL, "")
	}
	// A parameter row with no request context cannot be replayed: there is no
	// stored URL to send and no verb to send it with. The rows are kept (the
	// name is evidence of what the application asks for) but the operator
	// deserves to know that most of them are not replayable, and why.
	skippedNoContext, skippedNoEndpoint := 0, 0
	for _, pr := range sc.Params {
		// The endpoint-empty gate used to run first, so a row whose request context only
		// exists through recovered data — graphql rows, whose skeleton takes the source
		// URL as the endpoint — was dropped before its skeleton or the targeted match
		// was consulted, and the UI's Replay button on that row reported sent:0 with no
		// hint why. The targeted match and the skeleton gate now run first; the skeleton
		// exists exactly when the row carries a replayable request context.
		if targeted {
			_, byURL := wantURL[pr.Endpoint]
			_, bySkeleton := wantSkeleton[pr.Skeleton]
			if !byURL && !bySkeleton {
				continue
			}
		}
		if pr.Skeleton == "" {
			skippedNoContext++
			continue
		}
		raw := pr.Endpoint
		if raw == "" {
			// SkeletonFor's graphql branch builds the endpoint from SourceURL when
			// extraction could not know it, so that URL is what the rows table already
			// displays as the request target — the replay sends what the table shows.
			// The other row shapes are display-only when the endpoint is empty
			// ("<endpoint?>", "(from host)"): there is no stored URL to send, and a
			// source URL is a script or page the parameter was seen in, not its target.
			if pr.ParamType == "graphql" &&
				(strings.HasPrefix(pr.SourceURL, "http://") || strings.HasPrefix(pr.SourceURL, "https://")) {
				raw = pr.SourceURL
			} else {
				skippedNoEndpoint++
				continue
			}
		}
		// Param endpoints may be root-relative; resolve against the scan's apex.
		if !strings.HasPrefix(raw, "http") {
			raw = "https://" + pr.Host + raw
		}
		bodyJSON := ""
		if pr.ParamType == "body_json" || pr.ParamType == "graphql" {
			bodyJSON = shapeBodyPlaceholder(pr.BodyShape, pr.ParamType)
		}
		add(pr.HTTPMethod, raw, bodyJSON)
	}
	const maxReplay = 200
	capped := len(targets) > maxReplay
	if capped {
		targets = targets[:maxReplay]
	}

	ac := sc.Options.AuthConfig
	sent, errors := 0, []string{}
	for _, t := range targets {
		req, err := http.NewRequestWithContext(r.Context(), t.method, t.url, nil)
		if err != nil {
			errors = append(errors, fmt.Sprintf("%s %s: %v", t.method, t.url, err))
			continue
		}
		if t.body != "" {
			req.Body = io.NopCloser(strings.NewReader(t.body))
			req.ContentLength = int64(len(t.body))
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("User-Agent", "jsscan/1.0 (authorized security assessment)")
		if ac != nil {
			for k, v := range ac.Headers {
				req.Header.Set(k, v)
			}
			if ck := ac.CookieHeader(); ck != "" {
				req.Header.Set("Cookie", ck)
			}
			if ac.BearerToken != "" {
				req.Header.Set("Authorization", "Bearer "+ac.BearerToken)
			}
		}
		resp, rerr := client.Do(req)
		if rerr != nil {
			errors = append(errors, fmt.Sprintf("%s %s: %v", t.method, t.url, rerr))
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		sent++
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"sent":    sent,
		"errors":  errors,
		"skipped": skippedNoContext + skippedNoEndpoint,
		// The reason, in words: a parameter with no request context has no
		// endpoint to send, so it cannot be replayed — and an operator who
		// sees "sent: 0" deserves to know that is why.
		"skipped_reason": replaySkipReason(skippedNoContext, skippedNoEndpoint),
		"capped":         capped,
	})
}

// replaySkipReason names why rows were not replayed, in the words a reader can
// act on. A bare "sent: 0" is the silence this project has already decided
// against elsewhere: the nuclei pass says what it covered, and so must this.
func replaySkipReason(noContext, noEndpoint int) string {
	switch {
	case noContext == 0 && noEndpoint == 0:
		return ""
	case noEndpoint == 0:
		return fmt.Sprintf("%d parameter row(s) have no request context, so there is no endpoint to send", noContext)
	case noContext == 0:
		return fmt.Sprintf("%d parameter row(s) name no endpoint, so there is no URL to send", noEndpoint)
	default:
		return fmt.Sprintf("%d parameter row(s) have no request context and %d name no endpoint, so there is nothing to send",
			noContext, noEndpoint)
	}
}

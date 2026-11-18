package crawl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"jsscan/internal/signals"
)

// GraphQLIntrospectionQuery is the standard introspection query to fetch schema information.
const GraphQLIntrospectionQuery = `query {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      name
      kind
      fields {
        name
        args {
          name
          type {
            name
            kind
            ofType {
              name
              kind
            }
          }
        }
      }
    }
  }
}`

// GraphQLIntrospectionResponse represents the response from a GraphQL introspection query.
type GraphQLIntrospectionResponse struct {
	Data   *GraphQLSchemaData `json:"data,omitempty"`
	Errors []GraphQLError     `json:"errors,omitempty"`
}

type GraphQLSchemaData struct {
	Schema GraphQLSchema `json:"__schema"`
}

type GraphQLSchema struct {
	QueryType    *GraphQLTypeRef `json:"queryType"`
	MutationType *GraphQLTypeRef `json:"mutationType"`
	Types        []GraphQLType   `json:"types"`
}

type GraphQLTypeRef struct {
	Name string `json:"name"`
}

type GraphQLType struct {
	Name   string         `json:"name"`
	Kind   string         `json:"kind"`
	Fields []GraphQLField `json:"fields,omitempty"`
}

type GraphQLField struct {
	Name string              `json:"name"`
	Args []GraphQLInputValue `json:"args,omitempty"`
}

type GraphQLInputValue struct {
	Name string         `json:"name"`
	Type GraphQLTypeRef `json:"type"`
}

type GraphQLError struct {
	Message string `json:"message"`
}

// IsGraphQLEndpoint checks whether the URL's path is one of the discovery paths
// graphw00f and this scanner try. It matches the path, not a substring: the old
// `strings.Contains` marked every `/static/graphql-client.js` as an endpoint.
func IsGraphQLEndpoint(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	path := strings.ToLower(strings.TrimSuffix(u.Path, "/"))
	for _, p := range []string{
		"/graphql", "/api/graphql", "/gql", "/v1/graphql", "/v2/graphql", "/graph",
		"/graphiql", "/api/graphiql", "/query", "/graphql/console", "/graphql.php",
	} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// IsGraphQLResponse checks if an HTTP response body indicates a GraphQL endpoint.
func IsGraphQLResponse(body string, contentType string) bool {
	lowerBody := strings.ToLower(body)
	lowerCT := strings.ToLower(contentType)

	// Check content type
	if strings.Contains(lowerCT, "application/graphql") ||
		strings.Contains(lowerCT, "application/json") {
		// Check for GraphQL-specific patterns in body
		if strings.Contains(lowerBody, "graphql") ||
			strings.Contains(lowerBody, "__schema") ||
			strings.Contains(lowerBody, "__typename") ||
			strings.Contains(lowerBody, "extensions") {
			return true
		}
	}

	// Check for GraphQL error responses
	if strings.Contains(lowerBody, "graphql") &&
		(strings.Contains(lowerBody, "syntax error") ||
			strings.Contains(lowerBody, "validation failed") ||
			strings.Contains(lowerBody, "cannot query field") ||
			strings.Contains(lowerBody, "unknown field")) {
		return true
	}

	return false
}

// IntrospectGraphQL sends an introspection query to a GraphQL endpoint.
// Returns the extracted query/mutation field names and argument names.
func IntrospectGraphQL(ctx context.Context, client *http.Client, url string) ([]ParamRecord, error) {
	params, _, err := introspectGraphQLFull(ctx, client, url)
	return params, err
}

// introspectGraphQLFull is the implementation of IntrospectGraphQL that also returns
// the raw response body so callers can pass it to signals.AnalyzeGraphQL.
func introspectGraphQLFull(ctx context.Context, client *http.Client, url string) ([]ParamRecord, []byte, error) {
	reqBody := map[string]string{
		"query": GraphQLIntrospectionQuery,
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(jsonBody)))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", signals.UserAgentForHost(req.URL.Hostname()))
	req.Close = true

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("graphql introspection failed with status %d", resp.StatusCode)
	}

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20)) // cap at 4 MiB
	if err != nil {
		return nil, nil, err
	}

	var introspectionResp GraphQLIntrospectionResponse
	if err := json.NewDecoder(bytes.NewReader(rawBody)).Decode(&introspectionResp); err != nil {
		return nil, nil, err
	}

	if len(introspectionResp.Errors) > 0 {
		// Introspection might be disabled
		return nil, rawBody, fmt.Errorf("graphql introspection errors: %v", introspectionResp.Errors)
	}

	if introspectionResp.Data == nil || introspectionResp.Data.Schema.Types == nil {
		return nil, rawBody, fmt.Errorf("no schema data in response")
	}

	var params []ParamRecord
	seen := make(map[string]bool)

	// Extract query fields
	if introspectionResp.Data.Schema.QueryType != nil {
		queryTypeName := introspectionResp.Data.Schema.QueryType.Name
		for _, t := range introspectionResp.Data.Schema.Types {
			if t.Name == queryTypeName && t.Kind == "OBJECT" {
				for _, field := range t.Fields {
					key := "query:" + field.Name
					if !seen[key] {
						seen[key] = true
						params = append(params, ParamRecord{
							Name:      field.Name,
							Type:      "graphql",
							SourceURL: url,
							Method:    "POST",
							Endpoint:  url,
							BodyShape: `{"query":"` + field.Name + `"}`,
						})
					}
					for _, arg := range field.Args {
						argKey := "query:" + field.Name + ":" + arg.Name
						if !seen[argKey] {
							seen[argKey] = true
							params = append(params, ParamRecord{
								Name:      field.Name + "." + arg.Name,
								Type:      "graphql",
								SourceURL: url,
								Method:    "POST",
								Endpoint:  url,
								BodyShape: `{"query":"` + field.Name + `","variables":{` + arg.Name + `}}`,
							})
						}
					}
				}
			}
		}
	}

	// Extract mutation fields
	if introspectionResp.Data.Schema.MutationType != nil {
		mutationTypeName := introspectionResp.Data.Schema.MutationType.Name
		for _, t := range introspectionResp.Data.Schema.Types {
			if t.Name == mutationTypeName && t.Kind == "OBJECT" {
				for _, field := range t.Fields {
					key := "mutation:" + field.Name
					if !seen[key] {
						seen[key] = true
						params = append(params, ParamRecord{
							Name:      field.Name,
							Type:      "graphql",
							SourceURL: url,
							Method:    "POST",
							Endpoint:  url,
							BodyShape: `{"mutation":"` + field.Name + `"}`,
						})
					}
					for _, arg := range field.Args {
						argKey := "mutation:" + field.Name + ":" + arg.Name
						if !seen[argKey] {
							seen[argKey] = true
							params = append(params, ParamRecord{
								Name:      field.Name + "." + arg.Name,
								Type:      "graphql",
								SourceURL: url,
								Method:    "POST",
								Endpoint:  url,
								BodyShape: `{"mutation":"` + field.Name + `","variables":{` + arg.Name + `}}`,
							})
						}
					}
				}
			}
		}
	}

	// GraphQL is a POST transport carrying a JSON body, whether the operation
	// came from introspection or from source.
	for i := range params {
		if params[i].Type == "graphql" {
			params[i].ContentType = "application/json"
			params[i].Bound = params[i].Endpoint != ""
			params[i].ValueKind = KindFromPlaceholderName(params[i].Name)
			if params[i].Occurrences == 0 {
				params[i].Occurrences = 1
			}
		}
	}
	return params, rawBody, nil
}

// GraphQLProbeResult holds the result of a GraphQL probe.
type GraphQLProbeResult struct {
	URL          string
	IsGraphQL    bool
	Introspected bool
	Params       []ParamRecord
	// SchemaJSON is the raw introspection response body when Introspected is true.
	// It is passed to signals.AnalyzeGraphQL so the analyzer can inspect type/field names
	// without the caller having to re-issue a query.
	SchemaJSON []byte
	// Typename is the answer to the GET `{__typename}` probe.
	Typename string
	// APQEnabled is true when the endpoint speaks Apollo persisted queries
	// (PersistedQueryNotFound is an enabled protocol, not a failure).
	APQEnabled bool
	// Suggestions are the bounded "Did you mean …" messages from the detection
	// probe. Three at most, 160 characters each.
	Suggestions []string
	// SchemaExposedUnauth is true when the __typename probe was refused with
	// 401 but a single {__schema{queryType{name}}} retry answered 200 — the
	// endpoint gates the cheap query and leaves introspection open.
	SchemaExposedUnauth bool
	Error               error
}

const (
	graphqlTypenameQuery = "{__typename}"
	// graphqlSchemaProbeQuery is the one-query schema check used after a 401:
	// small enough to be cheap, and its answer proves introspection is open.
	graphqlSchemaProbeQuery = "{__schema{queryType{name}}}"
	maxGraphQLSuggestions   = 3
	maxGraphQLSuggestion    = 160
)

// GraphQL error messages that identify a GraphQL endpoint even when it refuses
// the GET. A generic JSON error is not enough.
var graphqlErrorMarkers = []string{
	"graphql", "cannot query field", "syntax error", "did you mean",
	"persistedquery", "must provide query", "introspection", "schema",
}

func looksGraphQLError(errors []GraphQLError) bool {
	for _, e := range errors {
		low := strings.ToLower(e.Message)
		for _, m := range graphqlErrorMarkers {
			if strings.Contains(low, m) {
				return true
			}
		}
	}
	return false
}

func boundedSuggestions(errors []GraphQLError) []string {
	var out []string
	for _, e := range errors {
		low := strings.ToLower(e.Message)
		if !strings.Contains(low, "did you mean") && !strings.Contains(low, "suggest") {
			continue
		}
		msg := strings.TrimSpace(e.Message)
		if len(msg) > maxGraphQLSuggestion {
			msg = msg[:maxGraphQLSuggestion] + "…"
		}
		out = append(out, msg)
		if len(out) >= maxGraphQLSuggestions {
			break
		}
	}
	return out
}

type graphqlTypenameResponse struct {
	Data *struct {
		Typename string `json:"__typename"`
	} `json:"data,omitempty"`
	Errors []GraphQLError `json:"errors,omitempty"`
}

// graphqlGET sends one GET to the endpoint with the given query parameters. It
// is the only safe way to fingerprint an endpoint a script merely named.
func graphqlGET(ctx context.Context, client *http.Client, endpoint string, params url.Values) (int, []byte, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return 0, nil, err
	}
	q := u.Query()
	for k, vals := range params {
		for _, v := range vals {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", signals.UserAgentForHost(req.URL.Hostname()))
	req.Close = true
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, body, nil
}

// graphqlTypenameProbe is the one request that fingerprints the endpoint: a GET
// with `?query={__typename}`. It returns the typename when the server answers it,
// whether the response is GraphQL-shaped at all, and the HTTP status so the
// caller can tell a refused probe (401) from a non-GraphQL answer.
func graphqlTypenameProbe(ctx context.Context, client *http.Client, endpoint string) (string, bool, []GraphQLError, int) {
	status, body, err := graphqlGET(ctx, client, endpoint, url.Values{"query": {graphqlTypenameQuery}})
	if err != nil || status == 0 {
		return "", false, nil, 0
	}
	var r graphqlTypenameResponse
	if json.Unmarshal(body, &r) == nil {
		if r.Data != nil && r.Data.Typename != "" {
			return r.Data.Typename, true, r.Errors, status
		}
		if len(r.Errors) > 0 && looksGraphQLError(r.Errors) {
			return "", true, r.Errors, status
		}
	}
	return "", false, nil, status
}

// graphqlAPQProbe asks whether Apollo persisted queries are enabled. The GET
// carries only the extensions object and the documented sha256 of
// `{__typename}`; PersistedQueryNotFound means the protocol is enabled, and
// PersistedQueryNotSupported means the endpoint is GraphQL but APQ is off.
func graphqlAPQProbe(ctx context.Context, client *http.Client, endpoint string) (bool, bool, []GraphQLError) {
	hash := sha256.Sum256([]byte(graphqlTypenameQuery))
	ext := fmt.Sprintf(`{"persistedQuery":{"version":1,"sha256Hash":"%s"}}`, hex.EncodeToString(hash[:]))
	status, body, err := graphqlGET(ctx, client, endpoint, url.Values{"extensions": {ext}})
	if err != nil || status == 0 {
		return false, false, nil
	}
	var r graphqlTypenameResponse
	if json.Unmarshal(body, &r) != nil {
		return false, false, nil
	}
	if r.Data != nil {
		return true, true, r.Errors
	}
	enabled := false
	graphql := false
	for _, e := range r.Errors {
		low := strings.ToLower(e.Message)
		if strings.Contains(low, "persistedquerynotfound") {
			enabled, graphql = true, true
		}
		if strings.Contains(low, "persistedquerynotsupported") {
			graphql = true
		}
	}
	return enabled, graphql, r.Errors
}

// ProbeGraphQL probes a URL without sending a write to an endpoint it has not
// fingerprinted. It first GETs `{__typename}`; when that (or the one-request APQ
// GET) proves the endpoint is GraphQL, the full introspection POST is allowed.
// The caller's mode gate still decides whether this runs at all.
func ProbeGraphQL(ctx context.Context, client *http.Client, endpoint string) *GraphQLProbeResult {
	res := &GraphQLProbeResult{URL: endpoint}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	typename, confirmed, errs, probeStatus := graphqlTypenameProbe(probeCtx, client, endpoint)
	if confirmed {
		res.IsGraphQL = true
		res.Typename = typename
		res.Suggestions = boundedSuggestions(errs)
	}
	if !res.IsGraphQL && probeStatus == http.StatusUnauthorized {
		// A protected endpoint can still answer __schema without credentials —
		// the gate sits on the cheap query, not on introspection (the Enjin
		// report, Dec 2025). One bounded GET retry, never more; only a 401 on
		// the fingerprint probe earns it, not a 403 or a 404.
		schemaStatus, schemaBody, schemaErr := graphqlGET(probeCtx, client, endpoint,
			url.Values{"query": {graphqlSchemaProbeQuery}})
		if schemaErr == nil && schemaStatus == http.StatusOK && bytes.Contains(schemaBody, []byte("queryType")) {
			res.IsGraphQL = true
			res.SchemaExposedUnauth = true
		}
	}
	if !res.IsGraphQL {
		enabled, apqConfirmed, apqErrs := graphqlAPQProbe(probeCtx, client, endpoint)
		if apqConfirmed {
			res.IsGraphQL = true
			res.APQEnabled = enabled
			if len(res.Suggestions) == 0 {
				res.Suggestions = boundedSuggestions(apqErrs)
			}
		}
	}
	if !res.IsGraphQL {
		return res
	}

	// Fingerprinted: the full schema request is safe, and the caller's
	// introspection gate (mode + endpoint detection) is what decided to get here.
	params, schemaJSON, err := introspectGraphQLFull(probeCtx, client, endpoint)
	if err != nil {
		res.Error = err
		return res
	}
	res.Introspected = true
	res.Params = params
	res.SchemaJSON = schemaJSON
	return res
}

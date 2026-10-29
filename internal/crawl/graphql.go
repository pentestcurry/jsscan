package crawl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

// IsGraphQLEndpoint checks if a URL is likely a GraphQL endpoint.
func IsGraphQLEndpoint(rawURL string) bool {
	lower := strings.ToLower(rawURL)
	paths := []string{
		"/graphql",
		"/api/graphql",
		"/gql",
		"/v1/graphql",
		"/v2/graphql",
		"/graph",
	}
	for _, p := range paths {
		if strings.Contains(lower, p) {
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
	Error      error
}

// ProbeGraphQL probes a URL to detect and introspect GraphQL endpoints.
func ProbeGraphQL(ctx context.Context, client *http.Client, url string) *GraphQLProbeResult {
	// First, send a simple introspection query to check if it's a GraphQL endpoint
	reqBody := map[string]string{
		"query": "{ __schema { queryType { name } } }",
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return &GraphQLProbeResult{URL: url, Error: err}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(jsonBody)))
	if err != nil {
		return &GraphQLProbeResult{URL: url, Error: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", signals.UserAgentForHost(req.URL.Hostname()))
	req.Close = true

	// Use a short timeout for the probe
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	resp, err := client.Do(req.WithContext(probeCtx))
	if err != nil {
		return &GraphQLProbeResult{URL: url, Error: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &GraphQLProbeResult{URL: url, IsGraphQL: false}
	}

	var probeResp GraphQLIntrospectionResponse
	if err := json.NewDecoder(resp.Body).Decode(&probeResp); err != nil {
		return &GraphQLProbeResult{URL: url, IsGraphQL: false}
	}

	// If we got a response with data.__schema, it's a GraphQL endpoint with introspection enabled
	if probeResp.Data != nil && probeResp.Data.Schema.QueryType != nil {
		// Full introspection — use the variant that also returns the raw schema bytes so
		// the caller can pass them to signals.AnalyzeGraphQL for type/field name analysis.
		params, schemaJSON, err := introspectGraphQLFull(ctx, client, url)
		if err != nil {
			return &GraphQLProbeResult{
				URL:          url,
				IsGraphQL:    true,
				Introspected: false,
				Error:        err,
			}
		}
		return &GraphQLProbeResult{
			URL:          url,
			IsGraphQL:    true,
			Introspected: true,
			Params:       params,
			SchemaJSON:   schemaJSON,
		}
	}

	// Check if it's a GraphQL endpoint but introspection is disabled
	if len(probeResp.Errors) > 0 {
		for _, e := range probeResp.Errors {
			if strings.Contains(strings.ToLower(e.Message), "introspection") ||
				strings.Contains(strings.ToLower(e.Message), "schema") {
				return &GraphQLProbeResult{
					URL:          url,
					IsGraphQL:    true,
					Introspected: false,
				}
			}
		}
	}

	return &GraphQLProbeResult{URL: url, IsGraphQL: false}
}

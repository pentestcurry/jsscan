package crawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const graphqlSchemaBody = `{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":null,"types":[{"name":"Query","kind":"OBJECT","fields":[{"name":"user","args":[]}]}]}}}`

func TestProbeGraphQLGETFirstThenIntrospect(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			if r.URL.Query().Get("query") == "{__typename}" {
				_, _ = w.Write([]byte(`{"data":{"__typename":"Query"}}`))
				return
			}
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(graphqlSchemaBody))
	}))
	defer srv.Close()

	res := ProbeGraphQL(context.Background(), srv.Client(), srv.URL+"/graphql")
	if !res.IsGraphQL || res.Typename != "Query" || !res.Introspected || len(res.Params) == 0 {
		t.Fatalf("probe = %+v, want a typed, introspected endpoint", res)
	}
	mu.Lock()
	got := append([]string(nil), methods...)
	mu.Unlock()
	if len(got) < 2 || got[0] != http.MethodGet || got[1] != http.MethodPost {
		t.Errorf("methods = %v, want the GET fingerprint before the POST", got)
	}
}

func TestProbeGraphQLNeverPOSTsToAnUnfingerprintedEndpoint(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer srv.Close()

	res := ProbeGraphQL(context.Background(), srv.Client(), srv.URL+"/graphql")
	if res.IsGraphQL {
		t.Errorf("a 404 endpoint was called GraphQL: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, m := range methods {
		if m == http.MethodPost {
			t.Errorf("POST sent to an unfingerprinted endpoint: %v", methods)
		}
	}
}

func TestProbeGraphQLAPQ(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			if r.URL.Query().Get("extensions") != "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":[{"message":"PersistedQueryNotFound"}]}`))
				return
			}
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errors":[{"message":"introspection is disabled"}]}`))
	}))
	defer srv.Close()

	res := ProbeGraphQL(context.Background(), srv.Client(), srv.URL+"/graphql")
	if !res.IsGraphQL || !res.APQEnabled {
		t.Fatalf("probe = %+v, want GraphQL with APQ enabled", res)
	}
	if res.Introspected {
		t.Errorf("a 400 introspection was marked Introspected: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	// APQ fingerprinted the endpoint, so the introspection POST is allowed.
	post := false
	for _, m := range methods {
		if m == http.MethodPost {
			post = true
		}
	}
	if !post {
		t.Errorf("no introspection POST after APQ fingerprint: %v", methods)
	}
}

func TestProbeGraphQLSuggestionsAreBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"errors":[{"message":"Cannot query field \"nmae\". Did you mean \"name\"?"}]}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errors":[{"message":"introspection is disabled"}]}`))
	}))
	defer srv.Close()

	res := ProbeGraphQL(context.Background(), srv.Client(), srv.URL+"/graphql")
	if !res.IsGraphQL {
		t.Fatalf("a GraphQL error response was not recognised: %+v", res)
	}
	if len(res.Suggestions) != 1 || !strings.Contains(res.Suggestions[0], "Did you mean") {
		t.Fatalf("suggestions = %v, want the bounded typo suggestion", res.Suggestions)
	}
}

func TestBoundedSuggestions(t *testing.T) {
	long := "Did you mean " + strings.Repeat("name", 100) + "?"
	got := boundedSuggestions([]GraphQLError{
		{Message: long},
		{Message: "Did you mean name?"},
		{Message: "Did you mean email?"},
		{Message: "Did you mean id?"},
		{Message: "no suggestion here"},
	})
	if len(got) != maxGraphQLSuggestions {
		t.Fatalf("got %d suggestions, want %d", len(got), maxGraphQLSuggestions)
	}
	if len(got[0]) > maxGraphQLSuggestion+3 {
		t.Errorf("first suggestion is %d bytes, want at most %d plus an ellipsis", len(got[0]), maxGraphQLSuggestion)
	}
	for _, s := range got {
		if strings.Contains(s, "no suggestion here") {
			t.Errorf("a non-suggestion message was kept: %q", s)
		}
	}
}

func TestIsGraphQLEndpointExactPaths(t *testing.T) {
	yes := []string{
		"https://api.example.com/graphql",
		"https://api.example.com/graphql/v1",
		"https://api.example.com/api/graphql",
		"https://api.example.com/graphiql",
		"https://api.example.com/query",
		"https://api.example.com/graphql/console",
		"https://api.example.com/graphql.php",
	}
	for _, u := range yes {
		if !IsGraphQLEndpoint(u) {
			t.Errorf("IsGraphQLEndpoint(%q) = false, want true", u)
		}
	}
	no := []string{
		"https://api.example.com/graphics",
		"https://api.example.com/static/graphql-client.js",
		"https://api.example.com/blog/graph",
	}
	for _, u := range no {
		if IsGraphQLEndpoint(u) {
			t.Errorf("IsGraphQLEndpoint(%q) = true, want false", u)
		}
	}
}

func TestProbeGraphQLSchemaRetryAfter401(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		mu.Lock()
		queries = append(queries, q)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case q == "{__typename}":
			w.WriteHeader(http.StatusUnauthorized)
		case q == "{__schema{queryType{name}}}":
			_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
		default:
			// The full introspection POST answers with the schema.
			_, _ = w.Write([]byte(graphqlSchemaBody))
		}
	}))
	defer srv.Close()

	res := ProbeGraphQL(context.Background(), srv.Client(), srv.URL+"/graphql")
	if !res.IsGraphQL || !res.SchemaExposedUnauth {
		t.Fatalf("probe = %+v, want GraphQL with the unauthenticated-schema flag", res)
	}
	mu.Lock()
	defer mu.Unlock()
	retries := 0
	for _, q := range queries {
		if q == "{__schema{queryType{name}}}" {
			retries++
		}
	}
	if retries != 1 {
		t.Errorf("__schema retry count = %d, want exactly 1 (queries: %v)", retries, queries)
	}
}

func TestProbeGraphQLNoSchemaRetryAfter403(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.Query().Get("query"))
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	res := ProbeGraphQL(context.Background(), srv.Client(), srv.URL+"/graphql")
	if res.IsGraphQL || res.SchemaExposedUnauth {
		t.Fatalf("probe = %+v, want no GraphQL and no exposed-schema flag", res)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, q := range queries {
		if strings.Contains(q, "__schema") {
			t.Errorf("__schema retry sent after a 403: %v", queries)
		}
	}
}

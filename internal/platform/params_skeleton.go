package platform

import (
	"fmt"
	"net/url"
	"strings"
)

// SkeletonFor renders a replayable request skeleton from a ParamRow's stored
// extraction context. It never invents context: a verb or endpoint that
// extraction could not know renders as "?" or "<endpoint?>" so the output stays
// honest at a glance. Values never appear — bodies are key shapes only, and the
// actual sending of a skeleton is the next stage's decision, not this function's.
func SkeletonFor(row ParamRow) string {
	method := strings.ToUpper(strings.TrimSpace(row.HTTPMethod))
	if method == "" {
		method = "?"
	}
	switch row.ParamType {
	case "body_json":
		body := row.BodyShape
		if body == "" {
			body = "<body?>"
		}
		if ct := strings.TrimSpace(row.ContentType); ct != "" {
			return fmt.Sprintf("%s %s [%s] %s", method, endpointOrDefault(row.Endpoint), ct, body)
		}
		return fmt.Sprintf("%s %s %s", method, endpointOrDefault(row.Endpoint), body)
	case "path":
		return fmt.Sprintf("%s %s", method, endpointOrDefault(row.Endpoint))
	case "query":
		if endpoint := strings.TrimSpace(row.Endpoint); endpoint != "" {
			return fmt.Sprintf("%s %s?%s=", method, endpoint, row.ParamName)
		}
		return fmt.Sprintf("%s (from %s) ?%s=", method, displaySource(row.SourceURL), row.ParamName)
	case "graphql":
		// GraphQL rows carry their endpoint (discovered or introspected), the POST
		// transport method by definition, and the operation the body sends.
		endpoint := strings.TrimSpace(row.Endpoint)
		if endpoint == "" && looksLikeURL(row.SourceURL) {
			endpoint = row.SourceURL
		}
		if endpoint == "" {
			return ""
		}
		// POST is the transport GraphQL servers accept, so an unknown verb in the
		// stored row does not degrade the skeleton.
		gqlMethod := method
		if gqlMethod == "?" {
			gqlMethod = "POST"
		}
		shape := strings.TrimSpace(row.BodyShape)
		if shape == "" {
			shape = fmt.Sprintf(`{"query":"%s(...)"}`, row.ParamName)
		}
		return fmt.Sprintf("%s %s %s", gqlMethod, endpoint, shape)
	}
	return ""
}

func endpointOrDefault(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return "<endpoint?>"
	}
	return endpoint
}

// displaySource keeps a query-param skeleton short: the JS/page hostname where the
// parameter was seen, not the full file URL.
func displaySource(sourceURL string) string {
	if u, err := url.Parse(sourceURL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "<source?>"
}

func looksLikeURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

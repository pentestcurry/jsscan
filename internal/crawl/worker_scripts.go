package crawl

import (
	"regexp"
	"strings"
)

// workerScriptCallRe finds the calls that load a script outside the document:
// a service-worker registration, importScripts(), or a Worker constructor. The
// crawl only followed <script src> and chunk manifests, so the scripts these
// calls name were never fetched or analysed.
var workerScriptCallRe = regexp.MustCompile(`(?is)(?:serviceWorker\.register|importScripts|new\s+(?:Shared)?Worker)\s*\(\s*([^)]{0,1000})\)`)

var workerScriptLiteralRe = regexp.MustCompile(`["'\x60]([^"'\x60\s]{1,300})["'\x60]`)

// workerScriptURLs returns the literal script URLs a worker call names. A
// template expression is skipped: "/w/${id}.js" has no URL until it runs. The
// caller resolves the values against the source URL and applies the scope rules,
// so an out-of-scope absolute URL is still rejected there.
func workerScriptURLs(body []byte) []string {
	calls := workerScriptCallRe.FindAllSubmatch(body, -1)
	if len(calls) == 0 {
		return nil
	}
	out := make([]string, 0, len(calls))
	seen := make(map[string]struct{}, len(calls))
	for _, call := range calls {
		for _, lit := range workerScriptLiteralRe.FindAllSubmatch(call[1], -1) {
			v := strings.TrimSpace(string(lit[1]))
			if v == "" || strings.Contains(v, "${") {
				continue
			}
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

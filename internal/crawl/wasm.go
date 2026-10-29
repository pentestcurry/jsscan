package crawl

import (
	"strings"

	"jsscan/internal/secrets"
)

// A WebAssembly module is a binary, but its data section is a string table:
// endpoint paths and, occasionally, a provider key. The text scanner cannot see
// them, so the crawl extracts the printable runs and scans those. The budget is
// per module; a wasm file is a single response, not a crawl frontier.
const (
	maxWasmStrings = 2000
	maxWasmRoutes  = 200
	maxWasmString  = 512
)

// isWasmBody reports the WebAssembly magic.
func isWasmBody(body string) bool {
	return len(body) >= 4 && body[:4] == "\x00asm"
}

// wasmStrings returns the printable ASCII runs of a module, de-duplicated. A
// run shorter than four bytes is an instruction/opcode fragment, not a string.
func wasmStrings(body []byte) []string {
	out := make([]string, 0, 256)
	seen := make(map[string]struct{}, 256)
	start := -1
	for i := 0; i <= len(body); i++ {
		printable := i < len(body) && body[i] >= 0x20 && body[i] <= 0x7e
		if printable {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if n := i - start; n >= 4 && n <= maxWasmString {
				s := string(body[start:i])
				if _, ok := seen[s]; !ok {
					seen[s] = struct{}{}
					out = append(out, s)
					if len(out) >= maxWasmStrings {
						return out
					}
				}
			}
			start = -1
		}
	}
	return out
}

// scanWasm scans the module's string table. Secrets use the typed detectors
// only: the entropy family over an arbitrary binary's strings is noise, and a
// real key in wasm carries a provider prefix. Routes are the strings that look
// like an endpoint path; the caller resolves and scope-checks them.
func scanWasm(sourceURL string, body []byte, onSecrets func(string, []secrets.Secret), onRoute func(string)) {
	routes := 0
	for _, s := range wasmStrings(body) {
		if onRoute != nil && routes < maxWasmRoutes && wasmRouteString(s) {
			onRoute(s)
			routes++
		}
		if onSecrets != nil && len(s) >= 8 {
			if found := secrets.ExtractTyped([]byte(s), sourceURL); len(found) > 0 {
				onSecrets(sourceURL, found)
			}
		}
	}
}

// wasmRouteString accepts an absolute http(s) URL or a rooted path with at
// least one segment. A bare file ("/app.wasm") is not an endpoint.
func wasmRouteString(s string) bool {
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return true
	}
	if !strings.HasPrefix(s, "/") || len(s) > 300 {
		return false
	}
	for _, r := range s {
		if r == ' ' || r == '"' || r == '\'' || r == '\\' {
			return false
		}
	}
	return strings.Count(s, "/") >= 2 || strings.Contains(s, "?")
}

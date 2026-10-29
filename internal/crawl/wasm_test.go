package crawl

import (
	"testing"

	"jsscan/internal/secrets"
)

const testWasm = "\x00asm\x01\x00\x00\x00" +
	"\x01\x02\x03" +
	"https://api.example.com/v1/users\x00" +
	"\x02\x03/api/v1/items?x=1\x00" +
	"/app.wasm\x00" +
	"AKIATN7ZQ4RD8VXP1KMB\x00" +
	"short\x00" +
	"\xff\xfe\x00"

func TestWasmStrings(t *testing.T) {
	got := wasmStrings([]byte(testWasm))
	want := map[string]bool{
		"https://api.example.com/v1/users": true,
		"/api/v1/items?x=1":                true,
		"/app.wasm":                        true,
		"AKIATN7ZQ4RD8VXP1KMB":             true,
		"short":                            true,
	}
	seen := map[string]bool{}
	for _, s := range got {
		seen[s] = true
	}
	for s := range want {
		if !seen[s] {
			t.Errorf("missing printable run %q in %v", s, got)
		}
	}
	for _, s := range got {
		for _, r := range s {
			if r < 0x20 || r > 0x7e {
				t.Errorf("non-printable byte in extracted run %q", s)
			}
		}
	}
}

func TestScanWasmFindsRoutesAndSecrets(t *testing.T) {
	var routes []string
	var found []secrets.Secret
	scanWasm("https://app.example.com/app.wasm", []byte(testWasm),
		func(_ string, secs []secrets.Secret) { found = append(found, secs...) },
		func(raw string) { routes = append(routes, raw) })

	routeSet := map[string]bool{}
	for _, r := range routes {
		routeSet[r] = true
	}
	for _, want := range []string{"https://api.example.com/v1/users", "/api/v1/items?x=1"} {
		if !routeSet[want] {
			t.Errorf("route %q not extracted from wasm: %v", want, routes)
		}
	}
	if routeSet["/app.wasm"] {
		t.Errorf("a bare file path was treated as a route: %v", routes)
	}
	typed := false
	for _, s := range found {
		if s.Type == "aws_access_key_id" {
			typed = true
		}
	}
	if !typed {
		t.Errorf("AWS key in the wasm string table was not found: %+v", found)
	}
}

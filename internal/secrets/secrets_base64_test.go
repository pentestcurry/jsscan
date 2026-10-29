package secrets

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Config shipped as a base64 blob and unpacked with atob() at load time is invisible to every
// pattern in the table, because the key text does not exist in the file.
func TestBase64WrappedSecretsAreFound(t *testing.T) {
	inner := `{"apiKey":"` + corpusKey + `"}`
	blob := base64.StdEncoding.EncodeToString([]byte(inner))
	body := []byte(`var cfg=atob("` + blob + `");`)

	found := ExtractSecrets(body, "https://example.com/app.js")
	var hit *Secret
	for i := range found {
		if found[i].Value == corpusKey {
			hit = &found[i]
			break
		}
	}
	if hit == nil {
		t.Fatalf("key inside the base64 blob not reported")
	}
	if hit.Type != "api_key" {
		t.Errorf("decoded key reported as %q, want api_key", hit.Type)
	}
	if !strings.Contains(hit.Description, "base64-decoded") {
		t.Errorf("decoded finding not labelled: %+v", hit)
	}
	// Unwrapping obfuscation is not the same as finding a key in the clear.
	if hit.Severity == "critical" || hit.Severity == "high" {
		t.Errorf("decoded finding kept severity %q, want it capped at medium", hit.Severity)
	}
}

// The decoded pass must not scan assets. A base64 image decodes to binary, which the printable
// check rejects — otherwise every inlined icon in a bundle would be scanned as config.
func TestBase64BinaryIsNotScannedAsText(t *testing.T) {
	// A 1x1 PNG.
	const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg=="
	body := []byte(`var img="data:image/png;base64,` + png + `";`)

	for _, s := range ExtractSecrets(body, "https://example.com/app.js") {
		if strings.Contains(s.Description, "base64-decoded") {
			t.Errorf("binary blob scanned as text: %+v", s)
		}
	}
}

// One level only: an encoded blob inside a decoded blob is not opened again.
func TestBase64IsNotDecodedRecursively(t *testing.T) {
	inner := base64.StdEncoding.EncodeToString([]byte(`{"apiKey":"` + corpusKey + `"}`))
	outer := base64.StdEncoding.EncodeToString([]byte(inner))
	body := []byte(`var cfg="` + outer + `";`)

	for _, s := range ExtractSecrets(body, "https://example.com/app.js") {
		if s.Value == corpusKey {
			t.Fatalf("key recovered from a doubly-encoded blob; only one level should be opened")
		}
	}
}

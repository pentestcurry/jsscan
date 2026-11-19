package secrets

import (
	"strings"
	"testing"
)

// Values are persisted verbatim. Masking at extraction time destroyed the middle of every
// secret before it ever reached the store, so the real value was unrecoverable from the
// API, the JSONL stream and every export.
func TestExtractSecretsKeepsFullValue(t *testing.T) {
	const marker = "OhbVrpoi6gR1IfLBc7Wn3GMSJmXAPC5zUayEZwQk"
	body := []byte(`x="sk-ant-api03-` + marker + `";`)

	got := ExtractSecrets(body, "https://example.com/app.js")
	if len(got) == 0 {
		t.Fatal("no secrets extracted")
	}
	intact := false
	for _, s := range got {
		if strings.Contains(s.Value, "*") {
			t.Errorf("value still masked: %q", s.Value)
		}
		if strings.Contains(s.Value, marker) {
			intact = true
		}
	}
	if !intact {
		t.Errorf("full value not preserved: %+v", got)
	}
}

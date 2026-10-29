package secrets

import "testing"

// The byte-window detector claimed a value because a credential word happened
// to sit near it. The source names it something else, and that is a fact: the
// value goes back to being an unnamed string.
func TestExtractSecretsWithLabelsDismissesTheContradicted(t *testing.T) {
	const value = "Xq7bRt2mK9pLwZ4vN8cY"
	// The word "signin" is right next to the value and names no provider, so
	// the byte-window detector claims it and no typed rule does.
	js := []byte(`var meta = { signin: "` + value + `" };`)

	without := ExtractSecrets(js, "https://example.com/app.js")
	claimed := false
	for _, s := range without {
		if s.Value == value && s.Type == "credential_context_string" {
			claimed = true
		}
	}
	if !claimed {
		t.Fatalf("the byte-window detector did not claim the value; found %v", without)
	}

	labels := map[string]string{value: "chunkHash"}
	with := ExtractSecretsWithLabels(js, "https://example.com/app.js", labels)
	for _, s := range with {
		if s.Value == value && s.Type == "credential_context_string" {
			t.Errorf("a value the source names chunkHash stayed a credential finding: %+v", s)
		}
		if s.Value == value && s.Type == HighEntropyType && s.Label != "chunkHash" {
			t.Errorf("the dismissed value should keep the label as its evidence; got %q", s.Label)
		}
	}
}

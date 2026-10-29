package secrets

import "testing"

// A value the source names as a credential is a finding, and the name is the
// evidence. The unnamed family would otherwise report it as noise.
//
// The value is long on purpose: the byte-window detector stops at forty
// characters, so the long credentials are exactly the ones it cannot see.
func TestExtractSecretsWithLabelsPromotesTheNamedValue(t *testing.T) {
	const value = "Xq7bRt2mK9pLwZ4vN8cY3eF6hJ1sD5gU8zA0bC2fE4hI6jK9lM1nO3pQ5rS7tU9vW2xY4zA6bC8dE0fG2h"
	js := []byte(`var config = { masterKey: "` + value + `" };`)

	labels := map[string]string{value: "masterKey"}
	found := ExtractSecretsWithLabels(js, "https://example.com/app.js", labels)

	labelled := 0
	for _, s := range found {
		if s.Value == value {
			labelled++
			if s.Type != LabelledCredentialType {
				t.Errorf("value labelled apiKey reported as %q, want %q", s.Type, LabelledCredentialType)
			}
			if s.Label != "masterKey" {
				t.Errorf("label = %q, want masterKey", s.Label)
			}
		}
	}
	if labelled == 0 {
		t.Errorf("the labelled value was not reported at all; found %v", found)
	}
}

// A value the source names as something that is not a credential stays
// unnamed: the label dismisses it, and that is the point of having it.
func TestExtractSecretsWithLabelsDismissesTheUncredential(t *testing.T) {
	const value = "9f8e7d6c5b4a3210ffeeddccbbaa9988"
	js := []byte(`var meta = { chunkHash: "` + value + `" };`)

	labels := map[string]string{value: "chunkHash"}
	found := ExtractSecretsWithLabels(js, "https://example.com/app.js", labels)
	for _, s := range found {
		if s.Value == value && s.Type == LabelledCredentialType {
			t.Errorf("a chunk hash was reported as a credential: %+v", s)
		}
	}
}

// A value a provider's own rule claimed keeps its type: the label never
// takes a finding away from the detector that named it.
func TestExtractSecretsWithLabelsDoesNotStealAClaimedValue(t *testing.T) {
	const value = "AIzaSyA1234567890abcdefghijklmnopqrstuv"
	js := []byte(`var config = { googleApiKey: "` + value + `" };`)

	labels := map[string]string{value: "apiKey"}
	found := ExtractSecretsWithLabels(js, "https://example.com/app.js", labels)
	for _, s := range found {
		if s.Value == value && s.Type != "google_api_key" {
			t.Errorf("a typed finding was re-typed to %q", s.Type)
		}
	}
}

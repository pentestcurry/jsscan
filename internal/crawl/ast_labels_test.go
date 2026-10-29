//go:build cgo

package crawl

import (
	"testing"
)

// The label a value is bound to is the evidence a regex cannot have: it says
// the value is a key, or that it is a chunk hash, or that it is nothing at all.
func TestASTLabelsNameTheValue(t *testing.T) {
	js := []byte(`
		const config = {
			apiKey: "sk_live_abcdef123456",
			chunkHash: "9f8e7d6c5b4a3210",
			sessionToken: "sess_abcdef123456789"
		};
		var refreshToken = "rt_abcdef123456789";
		window.CONFIG = { stripeSecret: "sk_live_abcdef123456" };
	`)
	labels := extractValueLabels(newJSFile(js))

	for value, want := range map[string]string{
		"sk_live_abcdef123456": "apiKey",
		"9f8e7d6c5b4a3210":     "chunkHash",
		"sess_abcdef123456789": "sessionToken",
		"rt_abcdef123456789":   "refreshToken",
	} {
		got, ok := labels[value]
		if !ok {
			t.Errorf("no label for %q; got %v", value, labels)
			continue
		}
		if got != want {
			t.Errorf("label for %q = %q, want %q", value, got, want)
		}
	}
}

// A value with no name has no label: that is a fact, not a gap. The
// detector must not invent one.
func TestASTLabelsLeaveUnnamedValuesAlone(t *testing.T) {
	js := []byte(`doThing("abcdefghijklmnop");`)
	labels := extractValueLabels(newJSFile(js))
	if len(labels) != 0 {
		t.Errorf("an unnamed value should carry no label; got %v", labels)
	}
}

// A label is the name, reported verbatim — not a claim about what the value
// is. "notAKey" is a name; deciding that it is (or is not) a credential is
// the triage rules' job, not the extractor's.
func TestASTLabelsAreNamesNotClaims(t *testing.T) {
	js := []byte(`var notAKey = "abcdefghijklmnop";`)
	labels := extractValueLabels(newJSFile(js))
	got, ok := labels["abcdefghijklmnop"]
	if !ok {
		t.Fatalf("no label; got %v", labels)
	}
	if got != "notAKey" {
		t.Errorf("label = %q, want the name verbatim (%q)", got, "notAKey")
	}
}

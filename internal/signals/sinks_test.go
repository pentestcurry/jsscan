package signals

import (
	"strings"
	"testing"
)

// TestAnalyzeJSMarkupAndNavigationSinks pins the static upgrade: jQuery's
// markup inserters, attribute writers and navigation sinks are reported as
// dom_sink findings, not just innerHTML/eval.
func TestAnalyzeJSMarkupAndNavigationSinks(t *testing.T) {
	js := `
$el.html(userInput);
el.setAttribute("href", next);
location.href = redirect;
window.open(target);
el.srcdoc = doc;
`
	got := AnalyzeJS("https://a.example/app.js", js)
	details := make([]string, 0, len(got))
	for _, f := range got {
		if f.Kind == KindDOMSink {
			details = append(details, f.Detail)
		}
	}
	for _, want := range []string{"jQuery markup sink", "Attribute sink", "Navigation sink"} {
		found := false
		for _, d := range details {
			if strings.Contains(d, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %q in %v", want, details)
		}
	}
	// One jQuery hit, one attribute hit, and three navigation hits (location,
	// window.open, srcdoc).
	if len(details) != 5 {
		t.Errorf("got %d dom_sink findings, want 5: %v", len(details), details)
	}
}

// TestAnalyzeJSRuntimeDemotesNewSinks keeps the same runtime-plumbing rule for
// the new classes: a hit inside webpack HMR code is demoted, not dropped.
func TestAnalyzeJSRuntimeDemotesNewSinks(t *testing.T) {
	js := `webpackHotUpdate("chunk", function(){ $el.html(data); location.href = next; });`
	for _, f := range AnalyzeJS("https://a.example/static/js/chunk.abc.js", js) {
		if f.Kind != KindDOMSink {
			continue
		}
		if f.Severity != SevInfo {
			t.Errorf("runtime-context sink severity = %q, want %q: %+v", f.Severity, SevInfo, f)
		}
		if !strings.Contains(f.Detail, runtimeContextNote) {
			t.Errorf("demoted sink lacks the context note: %+v", f)
		}
	}
}

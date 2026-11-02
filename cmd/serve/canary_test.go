package main

import (
	"strings"
	"testing"
)

func TestCanaryFlowRequiresTwoTokensInTheSameContext(t *testing.T) {
	ca, cb := "jsscanaaaa1111", "jsscanbbbb2222"
	baseline := `<html><body><div id="app"></div></body></html>`
	domA := `<html><body><div id="app">` + ca + `</div></body></html>`
	domB := `<html><body><div id="app">` + cb + `</div></body></html>`

	rows, warnings := canaryFlow("example.com", "https://example.com/", ca, cb, baseline, domA, domB)
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	if rows[0].Kind != "dom_flow" || rows[0].Severity != "low" || !strings.Contains(rows[0].Evidence, ca) {
		t.Errorf("row = %+v", rows[0])
	}

	// Different structural contexts do not reproduce.
	attrB := `<html><body><img src="` + cb + `"></body></html>`
	rows, warnings = canaryFlow("example.com", "https://example.com/", ca, cb, baseline, domA, attrB)
	if len(rows) != 0 || len(warnings) == 0 {
		t.Errorf("context mismatch = %+v / %v", rows, warnings)
	}

	// One render only is a warning, never a row.
	rows, warnings = canaryFlow("example.com", "https://example.com/", ca, cb, baseline, domA, baseline)
	if len(rows) != 0 || len(warnings) == 0 || !strings.Contains(warnings[0], "not reproduced") {
		t.Errorf("single hit = %+v / %v", rows, warnings)
	}

	// A baseline collision voids the feed.
	rows, warnings = canaryFlow("example.com", "https://example.com/", ca, cb, domA, domA, domB)
	if len(rows) != 0 || len(warnings) == 0 || !strings.Contains(warnings[0], "baseline") {
		t.Errorf("baseline collision = %+v / %v", rows, warnings)
	}
}

func TestCanaryFlowInertContextsAreInfo(t *testing.T) {
	ca, cb := "jsscanaaaa1111", "jsscanbbbb2222"
	baseline := `<html><body></body></html>`
	domA := `<html><template><p>` + ca + `</p></template></html>`
	domB := `<html><template><p>` + cb + `</p></template></html>`
	rows, warnings := canaryFlow("example.com", "https://example.com/", ca, cb, baseline, domA, domB)
	if len(warnings) != 0 || len(rows) != 1 {
		t.Fatalf("rows/warnings = %+v / %v", rows, warnings)
	}
	if rows[0].Severity != "info" {
		t.Errorf("inert context severity = %q, want info", rows[0].Severity)
	}
}

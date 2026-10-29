package nuclei

import (
	"encoding/json"
	"strings"
	"testing"
)

// nuclei v3 nests the template's metadata under "info". Reading only the
// top-level fields left every finding with an empty severity, so the
// severity filters and the severity summary had nothing to work with.
func TestResultReadsNucleiV3NestedInfo(t *testing.T) {
	line := `{"template-id":"waf-detect","template":"http/technologies/waf-detect.yaml","type":"http",
	"host":"a.example.com","matched-at":"https://a.example.com/","matcher-name":"nginxgeneric",
	"ip":"1.2.3.4","timestamp":"2026-10-20T09:11:02.361605565+05:30",
	"info":{"name":"WAF Detection","severity":"info","tags":["waf","tech","misc","discovery"],
	"description":"A web application firewall was detected.","reference":["https://example.com/ref"]}}`

	var r Result
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatal(err)
	}
	r.normalise()

	if r.Severity != "info" {
		t.Errorf("severity = %q, want info", r.Severity)
	}
	if len(r.Tags) != 4 || r.Tags[0] != "waf" {
		t.Errorf("tags = %v, want the four from info", r.Tags)
	}
	if r.Description == "" {
		t.Error("description is empty, want the one from info")
	}
	if len(r.Reference) != 1 {
		t.Errorf("reference = %v, want the one from info", r.Reference)
	}
}

// The v2 shape (severity at the top level) must still work.
func TestResultStillReadsTopLevelFields(t *testing.T) {
	line := `{"template-id":"old","severity":"high","tags":["cve"],"description":"d","reference":["r"]}`

	var r Result
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatal(err)
	}
	r.normalise()

	if r.Severity != "high" {
		t.Errorf("severity = %q, want high", r.Severity)
	}
	if len(r.Tags) != 1 || r.Tags[0] != "cve" {
		t.Errorf("tags = %v, want [cve]", r.Tags)
	}
}

// A finding with no severity at all must not invent one.
func TestResultLeavesAnAbsentSeverityEmpty(t *testing.T) {
	var r Result
	if err := json.Unmarshal([]byte(`{"template-id":"x"}`), &r); err != nil {
		t.Fatal(err)
	}
	r.normalise()
	if r.Severity != "" {
		t.Errorf("severity = %q, want empty", r.Severity)
	}
	if strings.Contains(r.Severity, "unknown") {
		t.Error("the severity must not be filled with a placeholder")
	}
}

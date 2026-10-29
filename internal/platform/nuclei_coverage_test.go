package platform

import (
	"strings"
	"testing"

	"jsscan/internal/nuclei"
)

// A cut-short nuclei pass has to say how much of it ran. "No results" and
// "never got there" must not read the same.
func TestNucleiCoverageNoteReportsTheGroupsItCompleted(t *testing.T) {
	note := nucleiCoverageNote(&nuclei.ScanResult{
		GroupsTotal: 8, GroupsDone: 3, GroupsStarted: 4,
		TargetsTotal: 500, TargetsDone: 120, TargetsStarted: 494,
	})
	for _, want := range []string{"3 of 8", "120 of 500"} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q does not mention %q", note, want)
		}
	}
}

// The case that actually happens on a big target: the pass is still inside
// the first group when the clock runs out, so no URL finished at all.
func TestNucleiCoverageNoteSaysTheGroupWasUnfinished(t *testing.T) {
	note := nucleiCoverageNote(&nuclei.ScanResult{
		GroupsTotal: 8, GroupsDone: 0, GroupsStarted: 1,
		TargetsTotal: 500, TargetsDone: 0, TargetsStarted: 494,
	})
	for _, want := range []string{"0 of 8", "no URL finished", "494 of the 500"} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q does not mention %q", note, want)
		}
	}
}

func TestNucleiCoverageNoteHandlesAMissingResult(t *testing.T) {
	if note := nucleiCoverageNote(nil); note == "" {
		t.Error("note = empty, want a statement")
	}
	if note := nucleiCoverageNote(&nuclei.ScanResult{}); note == "" {
		t.Error("note = empty, want a statement")
	}
}

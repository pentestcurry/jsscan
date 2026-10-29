package nuclei

import (
	"context"
	"testing"
)

// A cancellation between template groups used to return (nil, ctx.Err()), throwing away
// every result the completed groups had already produced — which is why a timed-out
// nuclei pass persisted nothing at all. The partial result must travel with the error.
func TestScanSmartKeepsPartialResultsOnCancel(t *testing.T) {
	orig := scanFromFileFn
	defer func() { scanFromFileFn = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	var calls int
	scanFromFileFn = func(c context.Context, targetFile string, opts Options) (*ScanResult, error) {
		calls++
		// Cancel from inside this group so the check at the top of the next loop
		// iteration — not this call — is what stops the scan.
		cancel()
		return &ScanResult{Results: []Result{{
			TemplateID: "test-template",
			Host:       "a.example.com",
			MatchedAt:  "https://a.example.com/",
		}}}, nil
	}

	// Two distinct tech hints guarantee two template groups, so the loop re-enters and
	// observes the cancellation.
	targets := []SmartTarget{
		{URL: "https://a.example.com", Host: "a.example.com", TechHints: []string{"nginx"}},
		{URL: "https://b.example.com", Host: "b.example.com", TechHints: []string{"apache"}},
	}

	res, err := ScanSmart(ctx, targets, DefaultSmartOptions())
	if err == nil {
		t.Fatal("ScanSmart returned a nil error after cancellation, want the context error")
	}
	if res == nil {
		t.Fatal("ScanSmart discarded the partial result on cancellation")
	}
	if len(res.Results) != 1 {
		t.Fatalf("partial results = %d, want the 1 produced before the cancel", len(res.Results))
	}
	if res.Results[0].TemplateID != "test-template" {
		t.Errorf("kept the wrong partial result: %+v", res.Results[0])
	}
	if calls != 1 {
		t.Errorf("scan invocations = %d, want 1 — the loop must stop once the context is done", calls)
	}
}

// An already-cancelled context must still yield a non-nil result, so the caller can
// persist "the stage ran and was cut short" rather than treating it as never having run.
func TestScanSmartPreCancelledReturnsResult(t *testing.T) {
	orig := scanFromFileFn
	defer func() { scanFromFileFn = orig }()
	scanFromFileFn = func(c context.Context, targetFile string, opts Options) (*ScanResult, error) {
		t.Error("nuclei ran despite an already-cancelled context")
		return nil, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	targets := []SmartTarget{
		{URL: "https://a.example.com", Host: "a.example.com", TechHints: []string{"nginx"}},
	}
	res, err := ScanSmart(ctx, targets, DefaultSmartOptions())
	if err == nil {
		t.Fatal("want the context error for an already-cancelled context")
	}
	if res == nil {
		t.Fatal("want a non-nil result so the caller can persist the cut-short stage")
	}
}

// A pass that is cut short has to say how much of it ran: "no findings" and
// "never got there" must not read the same.
func TestScanSmartReportsCoverage(t *testing.T) {
	orig := scanFromFileFn
	defer func() { scanFromFileFn = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scanFromFileFn = func(c context.Context, targetFile string, opts Options) (*ScanResult, error) {
		return &ScanResult{}, nil
	}

	// Two distinct tech hints make two template groups, one target each.
	targets := []SmartTarget{
		{URL: "https://a.example.com", Host: "a.example.com", TechHints: []string{"nginx"}},
		{URL: "https://b.example.com", Host: "b.example.com", TechHints: []string{"apache"}},
	}
	res, err := ScanSmart(ctx, targets, DefaultSmartOptions())
	if err != nil {
		t.Fatalf("ScanSmart: %v", err)
	}
	if res.GroupsTotal != 2 {
		t.Errorf("GroupsTotal = %d, want 2", res.GroupsTotal)
	}
	if res.GroupsDone != 2 {
		t.Errorf("GroupsDone = %d, want 2", res.GroupsDone)
	}
	if res.TargetsTotal != 2 || res.TargetsDone != 2 {
		t.Errorf("targets = %d/%d, want 2/2", res.TargetsDone, res.TargetsTotal)
	}
}

// When the pass is cut short mid-way, the coverage must reflect what actually
// ran, not what was planned.
func TestScanSmartCoverageStopsAtTheCut(t *testing.T) {
	orig := scanFromFileFn
	defer func() { scanFromFileFn = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	var calls int
	scanFromFileFn = func(c context.Context, targetFile string, opts Options) (*ScanResult, error) {
		calls++
		cancel()
		return &ScanResult{}, nil
	}

	targets := []SmartTarget{
		{URL: "https://a.example.com", Host: "a.example.com", TechHints: []string{"nginx"}},
		{URL: "https://b.example.com", Host: "b.example.com", TechHints: []string{"apache"}},
	}
	res, err := ScanSmart(ctx, targets, DefaultSmartOptions())
	if err == nil {
		t.Fatal("want the context error after the cut")
	}
	if res.GroupsTotal != 2 {
		t.Errorf("GroupsTotal = %d, want 2 planned", res.GroupsTotal)
	}
	if res.GroupsDone != 1 {
		t.Errorf("GroupsDone = %d, want 1 — only the completed group counts", res.GroupsDone)
	}
	if res.GroupsStarted != 1 {
		t.Errorf("GroupsStarted = %d, want 1 — the cut-off group had started", res.GroupsStarted)
	}
	if res.TargetsDone != 1 {
		t.Errorf("TargetsDone = %d, want 1", res.TargetsDone)
	}
	if res.TargetsStarted != 1 {
		t.Errorf("TargetsStarted = %d, want 1", res.TargetsStarted)
	}
}

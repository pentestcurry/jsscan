package platform

import "testing"

func TestMergeUniqueWarnings(t *testing.T) {
	got := mergeUniqueWarnings(
		[]string{"JS route extractor: nocgo", "crawl cancelled"},
		[]string{"JS route extractor: nocgo", "new line"},
	)
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3: %v", len(got), got)
	}
	if got[0] != "JS route extractor: nocgo" || got[1] != "crawl cancelled" || got[2] != "new line" {
		t.Fatalf("unexpected order/content: %v", got)
	}
}

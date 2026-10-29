package nuclei

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jsscan/internal/testtemp"
)

func TestDefaultOptions(t *testing.T) {
	opts := DefaultOptions()
	if opts.Concurrency != 25 || opts.RateLimit != 150 || opts.Timeout != 10 || opts.Retries != 1 {
		t.Errorf("DefaultOptions tuning = %+v", opts)
	}
	if !opts.Silent || !opts.JSONL {
		t.Error("DefaultOptions must be silent and JSONL")
	}
}

func TestReportNucleiStatus(t *testing.T) {
	st := ReportNucleiStatus()
	if st.Name != "nuclei" {
		t.Errorf("Name = %q, want nuclei", st.Name)
	}
	if st.Install == "" {
		t.Error("Install hint is empty")
	}
	if st.Available {
		if st.Path == "" {
			t.Error("available nuclei reports no path")
		}
		if st.Version == "" {
			t.Error("available nuclei reports no version")
		}
		if !strings.HasPrefix(st.Version, "v") {
			t.Errorf("Version = %q, want a semver like v3.8.0", st.Version)
		}
	}
}

func TestParseNucleiVersion(t *testing.T) {
	out := "\x1b[34mINF\x1b[0m Nuclei Engine Version: v3.8.0\n\x1b[34mINF\x1b[0m Nuclei Config Directory: /home/kali/.config/nuclei\n"
	if got := parseNucleiVersion(out); got != "v3.8.0" {
		t.Errorf("parseNucleiVersion = %q, want v3.8.0", got)
	}
	if got := parseNucleiVersion(""); got != "" {
		t.Errorf("parseNucleiVersion(\"\") = %q, want empty", got)
	}
	if got := parseNucleiVersion("no version here"); got != "" {
		t.Errorf("parseNucleiVersion(gibberish) = %q, want empty", got)
	}
}

func TestGetTemplatesDir(t *testing.T) {
	dir, err := GetTemplatesDir()
	if err != nil {
		t.Fatal(err)
	}
	if dir == "" || !strings.Contains(dir, "nuclei-templates") {
		t.Errorf("GetTemplatesDir = %q, want a path containing nuclei-templates", dir)
	}
}

// fakeNuclei writes a stub `nuclei` executable into a temp dir and
// returns that dir. The stub prints one JSONL finding per invocation.
func fakeNuclei(t *testing.T) string {
	t.Helper()
	dir := testtemp.Dir(t)
	script := "#!/bin/bash\n" +
		"echo '{\"template-id\":\"tech-detect\",\"template\":\"tech.yaml\",\"type\":\"http\",\"host\":\"http://target\",\"matched-at\":\"http://target\",\"timestamp\":\"2026-01-01T00:00:00Z\",\"severity\":\"info\",\"tags\":[\"tech\"]}'\n"
	path := filepath.Join(dir, "nuclei")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestScanParsesJSONLFindings(t *testing.T) {
	if !IsAvailable() {
		t.Skip("nuclei binary not on PATH")
	}
	binDir := fakeNuclei(t)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	res, err := Scan(context.Background(), []string{"http://target"}, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Results) != 1 {
		t.Fatalf("Results = %d, want 1", len(res.Results))
	}
	got := res.Results[0]
	if got.TemplateID != "tech-detect" || got.Severity != "info" || got.Host != "http://target" {
		t.Errorf("parsed result = %+v", got)
	}
	if res.Domain != "target" {
		t.Errorf("Domain = %q, want target", res.Domain)
	}
	if res.ScanID == "" {
		t.Error("ScanID is empty")
	}
	if res.FinishedAt.Before(res.StartedAt) {
		t.Error("FinishedAt before StartedAt")
	}
	if res.DurationMS < 0 {
		t.Error("negative duration")
	}
}

func TestScanFromFileParsesJSONL(t *testing.T) {
	if !IsAvailable() {
		t.Skip("nuclei binary not on PATH")
	}
	binDir := fakeNuclei(t)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	targets := testtemp.Dir(t)
	file := filepath.Join(targets, "targets.txt")
	if err := os.WriteFile(file, []byte("http://target\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := ScanFromFile(context.Background(), file, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Results) != 1 || res.Results[0].TemplateID != "tech-detect" {
		t.Fatalf("ScanFromFile results = %+v", res.Results)
	}
}

func TestScanUnavailable(t *testing.T) {
	empty := testtemp.Dir(t)
	t.Setenv("PATH", empty)
	if _, err := Scan(context.Background(), []string{"http://target"}, DefaultOptions()); err == nil {
		t.Fatal("Scan with nuclei missing from PATH should fail")
	}
	if _, err := ScanFromFile(context.Background(), "targets.txt", DefaultOptions()); err == nil {
		t.Fatal("ScanFromFile with nuclei missing from PATH should fail")
	}
}

func TestExtractDomain(t *testing.T) {
	if got := extractDomain([]string{"http://a.example.com/x", "http://b.example.com"}); got != "a.example.com" {
		t.Errorf("extractDomain = %q, want a.example.com", got)
	}
	if got := extractDomain([]string{"not-a-url"}); got != "not-a-url" {
		t.Errorf("extractDomain(fallback) = %q, want not-a-url", got)
	}
	if got := extractDomain(nil); got != "" {
		t.Errorf("extractDomain(nil) = %q, want empty", got)
	}
}

func TestNormalizePathPattern(t *testing.T) {
	cases := []struct {
		input    string
		expected string
	}{
		{"/", "/"},
		{"", "/"},
		{"/users/123", "/users/{int}"},
		{"/api/550e8400-e29b-41d4-a716-446655440000", "/api/{uuid}"},
		{"/files/0123456789abcdef0123456789abcdef", "/files/{hash}"},
		{"/api/v1/users", "/api/v1/users"},
		{"/items/550e8400-e29b-41d4-a716-446655440000", "/items/{uuid}"},
		{"/data/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "/data/{hash}"},
		{"/search?q=test", "/search?q=test"}, // Query string preserved in path
	}

	for _, tc := range cases {
		got := normalizePathPattern(tc.input)
		if got != tc.expected {
			t.Errorf("normalizePathPattern(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}
}

func TestPrioritizeTargetsDeduplication(t *testing.T) {
	targets := []SmartTarget{
		{URL: "https://example.com/users/123", Host: "example.com", TechHints: []string{"nginx"}, Priority: 0},
		{URL: "https://example.com/users/456", Host: "example.com", TechHints: []string{"nginx"}, Priority: 0},
		{URL: "https://example.com/api/v1/users", Host: "example.com", TechHints: []string{"nginx"}, Priority: 0},
		{URL: "https://example.com/", Host: "example.com", TechHints: []string{"nginx"}, Priority: 0},
		{URL: "https://other.com/admin", Host: "other.com", TechHints: []string{"apache"}, Priority: 0},
	}

	result := PrioritizeTargets(targets)

	// Should deduplicate /users/{int} pattern - keep only one
	userPaths := 0
	for _, target := range result {
		if target.URL == "https://example.com/users/123" || target.URL == "https://example.com/users/456" {
			userPaths++
		}
	}
	if userPaths != 1 {
		t.Errorf("expected 1 user path after deduplication, got %d", userPaths)
	}

	// Should have root, api path, other.com/admin
	if len(result) != 4 {
		t.Errorf("expected 4 targets after deduplication, got %d: %v", len(result), result)
	}

	// Root should have highest priority (+20 for root)
	rootFound := false
	for _, target := range result {
		if target.URL == "https://example.com/" {
			rootFound = true
			if target.Priority < 30 { // nginx(10) + root(20)
				t.Errorf("root priority too low: %d", target.Priority)
			}
		}
	}
	if !rootFound {
		t.Error("root URL missing from results")
	}
}

func TestPrioritizeTargetsPriorityScoring(t *testing.T) {
	targets := []SmartTarget{
		{URL: "https://example.com/", Host: "example.com", TechHints: []string{"nginx", "php"}, Priority: 0},
		{URL: "https://example.com/api/v1/users", Host: "example.com", TechHints: []string{"nginx"}, Priority: 0},
		{URL: "https://example.com/about", Host: "example.com", TechHints: []string{"nginx"}, Priority: 0},
	}

	result := PrioritizeTargets(targets)

	// Root with nginx(10) + php(15) + root(20) = 45
	// API path with nginx(10) + api(15) = 25
	// About with nginx(10) = 10
	if result[0].URL != "https://example.com/" {
		t.Errorf("highest priority should be root, got %s (priority=%d)", result[0].URL, result[0].Priority)
	}
	if result[0].Priority != 45 {
		t.Errorf("root priority should be 45, got %d", result[0].Priority)
	}
	if result[1].URL != "https://example.com/api/v1/users" {
		t.Errorf("second priority should be API, got %s (priority=%d)", result[1].URL, result[1].Priority)
	}
}

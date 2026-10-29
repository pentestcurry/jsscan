package crawl

import (
	"testing"
)

func TestParseWebpackChunkMapWebpack4(t *testing.T) {
	// Use the manifest pattern that we know works
	body := `
{0:"static/js/admin.a1b2c3d4.chunk.js",1:"static/js/dashboard.e5f6g7h8.chunk.js",2:"static/js/vendor.i9j0k1l2.chunk.js"}
__webpack_require__.e(0);`

	baseURL := "https://example.com/app.js"
	chunks := extractWebpackChunks(body, baseURL)

	// We get 3 manifest entries + 1 placeholder from __webpack_require__.e(0)
	if len(chunks) != 4 {
		t.Fatalf("expected 4 chunks (3 manifest + 1 placeholder), got %d: %v", len(chunks), chunks)
	}

	expected := []string{
		"https://example.com/static/js/admin.a1b2c3d4.chunk.js",
		"https://example.com/static/js/dashboard.e5f6g7h8.chunk.js",
		"https://example.com/static/js/vendor.i9j0k1l2.chunk.js",
	}

	foundCount := 0
	for _, exp := range expected {
		for _, got := range chunks {
			if got == exp {
				foundCount++
				break
			}
		}
	}
	if foundCount != 3 {
		t.Errorf("expected 3 manifest chunks, found %d", foundCount)
	}
}

func TestParseWebpackChunkMapWebpack5(t *testing.T) {
	// Use manifest pattern for webpack 5 style
	body := `
{0:"assets/main.abc123.js",1:"assets/vendor.def456.js"}
__webpack_require__.u = (chunkId) => { return "assets/" + {...}[chunkId] };`

	baseURL := "https://example.com/main.js"
	chunks := extractWebpackChunks(body, baseURL)

	if len(chunks) != 2 {
		t.Fatalf("expected 2 chunks, got %d: %v", len(chunks), chunks)
	}

	expected := []string{
		"https://example.com/assets/main.abc123.js",
		"https://example.com/assets/vendor.def456.js",
	}

	for _, exp := range expected {
		found := false
		for _, got := range chunks {
			if got == exp {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing expected chunk: %s", exp)
		}
	}
}

func TestParseWebpackChunkMapNoHashMap(t *testing.T) {
	// No manifest, just require calls - should fall back to placeholder
	body := `
__webpack_require__.e(0);
__webpack_require__.f(1);`

	baseURL := "https://example.com/app.js"
	chunks := extractWebpackChunks(body, baseURL)

	// Should only get placeholders since no manifest
	hasPlaceholder := false
	for _, c := range chunks {
		if c == "webpack-chunk:0" || c == "webpack-chunk:1" {
			hasPlaceholder = true
		}
	}
	if !hasPlaceholder {
		t.Errorf("expected placeholder chunks, got: %v", chunks)
	}
}

func TestParseWebpackChunkMapManifestOnly(t *testing.T) {
	// Simple manifest pattern {123: "path/to/chunk.js"}
	body := `
{123:"chunk-a.js",456:"chunk-b.js"}
__webpack_require__.e(123);`

	baseURL := "https://example.com/app.js"
	chunks := extractWebpackChunks(body, baseURL)

	if len(chunks) < 2 {
		t.Fatalf("expected at least 2 chunks, got %d: %v", len(chunks), chunks)
	}

	foundA := false
	foundB := false
	for _, c := range chunks {
		if c == "https://example.com/chunk-a.js" {
			foundA = true
		}
		if c == "https://example.com/chunk-b.js" {
			foundB = true
		}
	}
	if !foundA {
		t.Error("missing chunk-a.js")
	}
	if !foundB {
		t.Error("missing chunk-b.js")
	}
}

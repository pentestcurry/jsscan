package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The page shell is embedded at build time; without no-store a browser can
// reuse the previous index.html and keep showing a header without the current
// nav/pill, even though /assets/ is fresh.
func TestHandleIndexNoStore(t *testing.T) {
	var srv server
	rec := httptest.NewRecorder()
	srv.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q", ct)
	}
}

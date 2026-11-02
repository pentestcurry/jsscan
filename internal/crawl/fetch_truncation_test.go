package crawl

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchNamesATruncatedNonJSBody(t *testing.T) {
	// A binary/unknown body is read in the 1 MiB window only. A body one byte
	// over that window must say so; otherwise a complete body and a cut one are
	// indistinguishable.
	big := bytes.Repeat([]byte("a"), maxBodyBytes+1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(big)
	}))
	defer srv.Close()
	_, body, _, _, ok, trunc := fetch(context.Background(), srv.Client(), srv.URL+"/blob", &byteBudget{limit: 64 << 20})
	if !ok {
		t.Fatal("fetch failed")
	}
	if int64(len(body)) != maxBodyBytes {
		t.Fatalf("body = %d bytes, want the %d-byte window", len(body), maxBodyBytes)
	}
	if !strings.Contains(trunc, "1 MiB") {
		t.Errorf("truncation note = %q, want the 1 MiB window named", trunc)
	}
}

func TestFetchIsSilentOnACompleteBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`var x = "y";`))
	}))
	defer srv.Close()
	_, _, _, _, ok, trunc := fetch(context.Background(), srv.Client(), srv.URL+"/app.js", &byteBudget{limit: 64 << 20})
	if !ok {
		t.Fatal("fetch failed")
	}
	if trunc != "" {
		t.Errorf("complete body produced a truncation note: %q", trunc)
	}
}

func TestFetchNamesAnExhaustedBudget(t *testing.T) {
	big := bytes.Repeat([]byte("b"), 8192)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(big)
	}))
	defer srv.Close()
	_, _, _, _, ok, trunc := fetch(context.Background(), srv.Client(), srv.URL+"/blob", &byteBudget{limit: 4096})
	if !ok {
		t.Fatal("fetch failed")
	}
	if !strings.Contains(trunc, "budget") {
		t.Errorf("truncation note = %q, want the aggregate budget named", trunc)
	}
}

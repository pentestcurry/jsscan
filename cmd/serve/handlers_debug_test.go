package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestGoroutinesEndpointAnswers pins the loopback diagnostic surface: a wedged
// crawl can ignore its context cancel, so the goroutine stacks must be
// retrievable over the API without killing the server (SIGQUIT exits it).
func TestGoroutinesEndpointAnswers(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	client := &http.Client{Timeout: 15 * time.Second}
	res, err := client.Get(srv.URL + "/api/debug/goroutines")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "goroutine ") {
		t.Fatalf("response is not a goroutine dump: %.200q", body)
	}
}

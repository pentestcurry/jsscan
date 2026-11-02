package crawl

import (
	"strings"
	"testing"
)

func TestLooksLikeStatusPage(t *testing.T) {
	cases := []struct {
		name        string
		contentType string
		body        string
		want        bool
	}{
		{"html login", "text/html", `<html><body>Please log in to continue</body></html>`, true},
		{"json unauthorized", "application/json", `{"message":"Unauthorized"}`, true},
		{"html redirecting", "text/html; charset=utf-8", `<html>redirecting…</html>`, true},
		{"json object", "application/json", `{"id":1,"email":"a@example.com"}`, false},
		{"plain text", "text/plain", `please log in`, false},
		{"large page", "text/html", strings.Repeat("x", 20000) + " log in", false},
		{"empty", "text/html", "", false},
	}
	for _, tc := range cases {
		if got := looksLikeStatusPage(tc.contentType, []byte(tc.body)); got != tc.want {
			t.Errorf("%s: looksLikeStatusPage = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestClassifyAuthDiffStatusPage(t *testing.T) {
	pageA := &authProbe{status: 200, length: 120, statusPage: true}
	pageB := &authProbe{status: 200, length: 121, statusPage: true}
	verdict, note := classifyAuthDiff(pageA, pageB)
	if verdict != "" || !strings.Contains(note, "status-page") {
		t.Errorf("status-page pair = %q/%q, want no BAC verdict", verdict, note)
	}

	// An object-like JSON pair is still the potential-BAC shape.
	objA := &authProbe{status: 200, length: 100, keys: []string{"email", "id"}}
	objB := &authProbe{status: 200, length: 101, keys: []string{"email", "id"}}
	verdict, note = classifyAuthDiff(objA, objB)
	if verdict != AuthDiffPotentialBAC || !strings.Contains(note, "matching top-level keys") {
		t.Errorf("object pair = %q/%q, want potential_bac", verdict, note)
	}
}

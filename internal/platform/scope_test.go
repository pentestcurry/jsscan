package platform

import "testing"

func TestParseExcludeText(t *testing.T) {
	text := `
1. staging.example.com
2) old.example.com
3
4
- vendor.example.com
plain.example.com
https://api.example.com/path
`
	got := ParseExcludeText(text)
	want := []string{
		"staging.example.com",
		"old.example.com",
		"vendor.example.com",
		"plain.example.com",
		"api.example.com",
	}
	if len(got) != len(want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %#v want %#v", got, want)
		}
	}
}

func TestApplyHostExclusions(t *testing.T) {
	hosts := []HostRow{
		{Host: "a.example.com", Status: "alive"},
		{Host: "b.example.com", Status: "alive"},
		{Host: "c.example.com", Status: "dead"},
	}
	marked, removed, still := ApplyHostExclusions(hosts, []string{"B.example.com"})
	if removed != 1 || still != 1 {
		t.Fatalf("removed=%d still=%d", removed, still)
	}
	if !marked[1].OutOfScope || marked[0].OutOfScope {
		t.Fatalf("%+v", marked)
	}
}

func TestParseURLExcludeAndApply(t *testing.T) {
	text := "1. cdn.example.com\n2. https://app.example.com/logout\n"
	got := ParseURLExcludeText(text)
	if len(got) < 2 {
		t.Fatalf("got %v", got)
	}
	urls := []URLRow{
		{Host: "app.example.com", URL: "https://app.example.com/", Kind: "page"},
		{Host: "app.example.com", URL: "https://app.example.com/logout", Kind: "page"},
		{Host: "cdn.example.com", URL: "https://cdn.example.com/a.js", Kind: "js"},
		{Host: "api.example.com", URL: "https://api.example.com/v1", Kind: "page"},
	}
	marked, removed := ApplyURLExclusions(urls, got, nil)
	if removed < 2 {
		t.Fatalf("removed=%d marked=%+v", removed, marked)
	}
	if !marked[1].OutOfScope || !marked[2].OutOfScope {
		t.Fatalf("expected logout+cdn oos: %+v", marked)
	}
	if marked[3].OutOfScope {
		t.Fatal("api should stay in scope")
	}
}

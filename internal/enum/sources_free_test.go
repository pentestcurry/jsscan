package enum

import (
	"context"
	"io"
	"strings"
	"testing"
)

type fixedHTTP string

func (f fixedHTTP) Get(_ context.Context, _ string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(string(f))), nil
}

func TestHostFromURL(t *testing.T) {
	cases := map[string]string{
		"https://API.Example.com/path": "api.example.com",
		"http://a.b.example.com":       "a.b.example.com",
		"example.com/x":                "example.com",
	}
	for in, want := range cases {
		if got := hostFromURL(in); got != want {
			t.Fatalf("hostFromURL(%q)=%q want %q", in, got, want)
		}
	}
}

func TestHackerTargetParsesCSV(t *testing.T) {
	src := HackerTargetSource{HTTP: fixedHTTP("www.example.com,1.2.3.4\napi.example.com,1.2.3.5\n")}
	got, err := src.Collect(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%v", got)
	}
}

func TestHackerTargetErrorBody(t *testing.T) {
	src := HackerTargetSource{HTTP: fixedHTTP("error invalid host")}
	if _, err := src.Collect(context.Background(), "example.com"); err == nil {
		t.Fatal("expected error")
	}
}

func TestAnubisJSON(t *testing.T) {
	src := AnubisSource{HTTP: fixedHTTP(`["a.example.com","b.example.com"]`)}
	got, err := src.Collect(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%v", got)
	}
}

func TestWaybackCDX(t *testing.T) {
	payload := `[["original"],["https://www.example.com/a"],["http://api.example.com/"]]`
	src := WaybackSource{HTTP: fixedHTTP(payload)}
	got, err := src.Collect(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%v", got)
	}
}

func TestURLScanJSON(t *testing.T) {
	payload := `{"results":[{"page":{"domain":"www.example.com"}},{"page":{"domain":"cdn.example.com"}}]}`
	src := URLScanSource{HTTP: fixedHTTP(payload)}
	got, err := src.Collect(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%v", got)
	}
}

func TestNewPassiveSourceRegistry(t *testing.T) {
	for _, name := range PassiveSources {
		src, err := NewPassiveSource(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if src.Name() != name {
			t.Fatalf("%s name=%s", name, src.Name())
		}
		if src.ResolvesLiveDNS() {
			t.Fatalf("%s should be passive", name)
		}
	}
	if _, err := NewPassiveSource("nope"); err == nil {
		t.Fatal("expected error")
	}
}

// The CDX tail is old vanity URLs and tracking pixels, not subdomains — the
// default endpoint caps the response at 500 rows.
func TestWaybackLimitIs500(t *testing.T) {
	src := WaybackSource{}
	ep := src.endpoint("example.com")
	if !strings.Contains(ep, "limit=500") || strings.Contains(ep, "limit=5000") {
		t.Fatalf("wayback endpoint limit wrong: %s", ep)
	}
}

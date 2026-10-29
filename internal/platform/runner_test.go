package platform

import (
	"reflect"
	"testing"

	"jsscan/internal/nuclei"
)

func TestIsSubdomainInput(t *testing.T) {
	cases := map[string]bool{
		"example.com":        false,
		"www.example.com":    true,
		"api.example.com":    true,
		"a.b.example.com":    true,
		"example.co.uk":      false,
		"www.example.co.uk":  true,
		"example.co.in":      false,
		"blog.example.co.in": true,
		"127.0.0.1":          true,
		"localhost":          false,
		"":                   false,
	}
	for domain, want := range cases {
		if got := isSubdomainInput(domain); got != want {
			t.Errorf("isSubdomainInput(%q) = %v, want %v", domain, got, want)
		}
	}
}

func TestApplyNucleiOverrides(t *testing.T) {
	base := nuclei.DefaultOptions()
	base.Tags = []string{"cve", "vuln"}
	base.Severities = []string{"critical", "high"}
	base.Concurrency, base.RateLimit, base.Timeout, base.Retries = 10, 50, 15, 1

	applyNucleiOverrides(&base, &nuclei.Options{
		Concurrency:  3,
		Severities:   []string{"critical"},
		ProxyURL:     "http://proxy:8080",
		TemplatesDir: "/custom/templates",
		Headers:      []string{"X-Test: 1"},
	})

	if base.Concurrency != 3 {
		t.Errorf("Concurrency = %d, want 3 (user override)", base.Concurrency)
	}
	if base.RateLimit != 50 {
		t.Errorf("RateLimit = %d, want 50 (default kept)", base.RateLimit)
	}
	if base.Timeout != 15 {
		t.Errorf("Timeout = %d, want 15 (default kept)", base.Timeout)
	}
	if base.Retries != 1 {
		t.Errorf("Retries = %d, want 1 (default kept)", base.Retries)
	}
	if len(base.Severities) != 1 || base.Severities[0] != "critical" {
		t.Errorf("Severities = %v, want [critical]", base.Severities)
	}
	if len(base.Tags) != 2 {
		t.Errorf("Tags = %v, want defaults kept", base.Tags)
	}
	if base.ProxyURL != "http://proxy:8080" {
		t.Errorf("ProxyURL = %q, want user value", base.ProxyURL)
	}
	if base.TemplatesDir != "/custom/templates" {
		t.Errorf("TemplatesDir = %q, want user value", base.TemplatesDir)
	}
	if len(base.Headers) != 1 || base.Headers[0] != "X-Test: 1" {
		t.Errorf("Headers = %v, want user value", base.Headers)
	}
}

func TestApplyNucleiOverridesEmpty(t *testing.T) {
	base := nuclei.DefaultOptions()
	before := base
	applyNucleiOverrides(&base, &nuclei.Options{})
	if !reflect.DeepEqual(base, before) {
		t.Errorf("empty user options changed defaults: %+v -> %+v", before, base)
	}
}

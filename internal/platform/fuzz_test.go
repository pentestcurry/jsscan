//go:build fuzz

package platform

import (
	"testing"
)

func FuzzIsSubdomainInput(f *testing.F) {
	seeds := []string{
		"example.com",
		"www.example.com",
		"api.example.com",
		"a.b.example.com",
		"example.co.uk",
		"www.example.co.uk",
		"example.co.in",
		"blog.example.co.in",
		"127.0.0.1",
		"localhost",
		"",
		"a.b.c.d.e.f.g",
		"xn--example.com",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, domain string) {
		_ = isSubdomainInput(domain)
	})
}

func FuzzParseExcludeText(f *testing.F) {
	seeds := []string{
		"example.com",
		"www.example.com\nother.example.com",
		"1. example.com\n2. other.example.com",
		"- example.com\n- other.example.com",
		"",
		"  \n  ",
		"example.com\n\nother.example.com",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		result := ParseExcludeText(text)
		// Should not panic
		_ = result
	})
}

func FuzzParseURLExcludeText(f *testing.F) {
	seeds := []string{
		"example.com",
		"https://example.com/path",
		"https://example.com/path?query=1",
		"cdn.example.com\nother.example.com",
		"1. https://example.com\n2. https://other.com",
		"",
		"  \n  ",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		result := ParseURLExcludeText(text)
		_ = result
	})
}

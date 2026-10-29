package brute

import (
	"testing"
)

func TestPermutatorGenerate(t *testing.T) {
	p := NewPermutator()
	names := p.Generate("example.com")
	if len(names) == 0 {
		t.Fatal("expected at least one permutation")
	}
	// Should contain the original
	found := false
	for _, n := range names {
		if n == "example.com" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected example.com in permutations")
	}
}

func TestLeetTransform(t *testing.T) {
	p := NewPermutator()
	// The leetTransform replaces: a->4, e->3, i->1, o->0, s->5, t->7, g->9, b->8
	tests := []struct {
		input    string
		expected string
	}{
		{"admin", "4dm1n"},
		{"test", "7357"},
		{"password", "p455w0rd"},
		{"leet", "l337"},
		{"example", "3x4mpl3"},
	}
	for _, tc := range tests {
		got := p.leetTransform(tc.input)
		if got != tc.expected {
			t.Errorf("leetTransform(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}
}

func TestIsValidHostname(t *testing.T) {
	valid := []string{
		"example.com",
		"www.example.com",
		"a.b.example.com",
		"test123.example.com",
		"a-b.example.com",
	}
	invalid := []string{
		"",
		"example..com",
		".example.com",
		"example.com.",
		"exa mple.com",
	}
	// Note: the current implementation allows leading/trailing hyphens in subdomain parts
	for _, h := range valid {
		if !isValidHostname(h) {
			t.Errorf("isValidHostname(%q) = false, want true", h)
		}
	}
	for _, h := range invalid {
		if isValidHostname(h) {
			t.Errorf("isValidHostname(%q) = true, want false", h)
		}
	}
}

func TestWordlistPermutator(t *testing.T) {
	p := NewWordlistPermutator([]string{"test", "dev", "staging"})
	names := p.Combine("example.com", 0)
	if len(names) == 0 {
		t.Fatal("expected combinations")
	}
	found := false
	for _, n := range names {
		if n == "test.example.com" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected test.example.com in combinations")
	}
}

func TestDefaultWordlist(t *testing.T) {
	wl := DefaultWordlist()
	if len(wl) == 0 {
		t.Fatal("expected default wordlist to have entries")
	}
	// Should contain common subdomains
	expected := []string{"www", "mail", "ftp", "api", "dev", "staging", "test"}
	for _, e := range expected {
		found := false
		for _, w := range wl {
			if w == e {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected %s in default wordlist", e)
		}
	}
}

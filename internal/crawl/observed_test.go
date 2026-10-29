package crawl

import "testing"

// TestClassifyValueKinds pins the value taxonomy the IDOR substitution reads.
// A hex digest and an epoch timestamp are their own kinds: substituting either
// with a token/slug shape answers 404 and loses a confirmation.
func TestClassifyValueKinds(t *testing.T) {
	cases := []struct{ value, want string }{
		{"42", KindInt},
		{"1700000000", KindDate},                               // epoch seconds
		{"1700000000000", KindDate},                            // epoch millis
		{"2345678901", KindInt},                                // a 10-digit id that is not an epoch
		{"d41d8cd98f00b204e9800998ecf8427e", KindHash},         // MD5
		{"0123456789abcdef0123456789abcdef01234567", KindHash}, // SHA-1
		{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", KindHash}, // SHA-256
		{"550e8400-e29b-41d4-a716-446655440000", KindUUID},
		{"user@example.com", KindEmail},
		{"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", KindToken},
		{"some-slug", KindSlug},
	}
	for _, tc := range cases {
		if got := classifyValue(tc.value); got != tc.want {
			t.Errorf("classifyValue(%q) = %q, want %q", tc.value, got, tc.want)
		}
	}
}

func TestKindFromPlaceholderNameKinds(t *testing.T) {
	cases := []struct{ name, want string }{
		{"userId", KindInt},
		{"page", KindInt},
		{"user_hash", KindHash},
		{"sha256", KindHash},
		{"createdAt", KindDate},
		{"updated_at", KindDate},
		{"timestamp", KindDate},
		{"token", KindToken},
		{"apiKey", KindToken},
		{"email", KindEmail},
		{"guid", KindUUID},
	}
	for _, tc := range cases {
		if got := KindFromPlaceholderName(tc.name); got != tc.want {
			t.Errorf("KindFromPlaceholderName(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

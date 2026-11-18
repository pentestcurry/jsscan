package secrets

import (
	"fmt"
	"strings"
	"testing"
)

const corpusKey = "aB3xK9mQ7pR2wT8zL4vN6sY1"

// A key whose variable name minification destroyed must still be found. Nothing here
// labels either value, so only the generic shape detector can catch it.
func TestGenericEntropyFindsUnlabelledKeys(t *testing.T) {
	body := []byte(`var a=["aB3xK9mQ7pR2wT8zL4vN6sY1"],b={k:"Zq7Wm3Rt9Yp2Ld6Nv4Hx8Bs1"};`)
	found := ExtractSecrets(body, "https://example.com/app.js")
	for _, want := range []string{"aB3xK9mQ7pR2wT8zL4vN6sY1", "Zq7Wm3Rt9Yp2Ld6Nv4Hx8Bs1"} {
		if !corpusHasValue(found, want) {
			t.Errorf("unlabelled high-entropy value %q not reported: %+v", want, found)
		}
	}
}

// A value a specific pattern already named must not be reported a second time as an
// unnamed high-entropy string.
func TestSpecificPatternClaimsValueFirst(t *testing.T) {
	found := ExtractSecrets([]byte(`apiKey: "`+corpusKey+`"`), "https://example.com/app.js")
	types := corpusTypesFor(found, corpusKey)
	if len(types) != 1 || types[0] != "api_key" {
		t.Fatalf("value reported as %v, want exactly [api_key]", types)
	}
}

// A UUID next to a keyword is a real key shape (Segment, PostHog, Algolia keys are
// UUIDs); a bare one is a request id and stays out.
func TestUUIDKeptNextToKeywordOnly(t *testing.T) {
	const id = "550e8400-e29b-41d4-a716-446655440000"

	labelled := ExtractSecrets([]byte(`apiKey: "`+id+`"`), "https://example.com/app.js")
	if len(corpusTypesFor(labelled, id)) == 0 {
		t.Errorf("UUID-shaped key next to apiKey was dropped: %+v", labelled)
	}

	bare := ExtractSecrets([]byte(`requestId="`+id+`"`), "https://example.com/app.js")
	if got := corpusTypesFor(bare, id); len(got) != 0 {
		t.Errorf("bare UUID reported as %v, want nothing", got)
	}
}

// Known-fake placeholder values must never be reported as unnamed
// high-entropy strings, even when their shape passes every other gate.
func TestValueStopwordsSuppressKnownPlaceholders(t *testing.T) {
	placeholders := []string{
		"0123456789abcdef0123456789abcdef",
		"1234567890abcdef1234567890abcdef",
		"U0VDUkVUX0tFWV9IRVJFX1JFUExBQ0VfTUU",
		"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo",
		"0000000000000000000000000000000000000000",
		"ffffffffffffffffffffffffffffffffffffffff",
	}
	var b strings.Builder
	for _, p := range placeholders {
		b.WriteString(`k:"` + p + `",`)
	}
	b.WriteString(`k:"` + corpusKey + `"`)
	found := ExtractSecrets([]byte(b.String()), "https://example.com/app.js")
	for _, p := range placeholders {
		for _, s := range found {
			if s.Value == p {
				t.Errorf("placeholder %q was reported as %s", p, s.Type)
			}
		}
	}
	if !corpusHasValue(found, corpusKey) {
		t.Error("control key was suppressed — the stopword list is eating real values")
	}
}

// The shapes that fill every minified bundle must stay out, or the listing is unusable.
func TestGenericEntropyRejectsBundleNoise(t *testing.T) {
	cases := []struct{ name, value string }{
		{"lowercase word", "abcdefghijklmnopqrstuvwxyzabcd"},
		{"class list", "flexitems-centerjustify-betweenpxpy"},
		{"asset path", "/assets/build/main.8f2a1c9d4e7b3a6f.js"},
		{"url", "https://cdn.example.com/bundle.a1b2c3d4e5f6.js"},
		{"digit run", "12345678901234567890123456789012"},
		{"repeated char", "aaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"too short", "aB3xK9mQ7pR2"},
	}
	for _, c := range cases {
		body := []byte(`var k="` + c.value + `";`)
		if found := ExtractSecrets(body, "https://example.com/app.js"); len(found) != 0 {
			t.Errorf("%s: %q reported as %+v, want nothing", c.name, c.value, found)
		}
	}
}

// Provider-prefixed detection is unchanged by the generic detector.
func TestProviderPatternsStillFire(t *testing.T) {
	cases := []struct{ body, want string }{
		{`k="AKIAIOSFODNN7EXAMPLE"`, "aws_access_key_id"},
		{`k="ghp_0123456789abcdefghijklmnopqrstuvwxyz"`, "github_token"},
		{`k="sk_live_0123456789abcdefghijklmn"`, "stripe_secret_key"},
	}
	for _, c := range cases {
		found := ExtractSecrets([]byte(c.body), "https://example.com/app.js")
		if !corpusHasType(found, c.want) {
			t.Errorf("%s not reported from %s: %+v", c.want, c.body, found)
		}
	}
}

// One minified bundle carries thousands of long strings. Keep the highest-entropy N so
// the dashboard stays readable.
func TestGenericEntropyIsCappedPerBody(t *testing.T) {
	const planted = 500
	parts := make([]string, 0, planted)
	for i := 0; i < planted; i++ {
		parts = append(parts, fmt.Sprintf(`"aB3xK9mQ7pR2wT8zL4vN6sY%03d"`, i))
	}
	body := []byte("var a=[" + strings.Join(parts, ",") + "];")

	found := ExtractSecrets(body, "https://example.com/app.js")
	if len(found) != maxEntropyHitsPerBody {
		t.Fatalf("got %d findings, want the cap of %d", len(found), maxEntropyHitsPerBody)
	}
	for i := 1; i < len(found); i++ {
		if found[i-1].Entropy < found[i].Entropy {
			t.Fatalf("capped findings are not ordered by entropy at %d", i)
		}
	}

	// The same strings inside webpack runtime context are chunk hashes and
	// nonces, not credentials — they are downgraded to info, not dropped.
	// The marker must sit inside each hit's context window, so it is
	// interleaved through the bundle rather than written once at the top.
	interleaved := make([]string, 0, len(parts)*2)
	for _, part := range parts {
		interleaved = append(interleaved, part, `"__webpack_require__.e"`)
	}
	webpack := []byte("var a=[" + strings.Join(interleaved, ",") + "];")
	found = ExtractSecrets(webpack, "https://example.com/app.js")
	if len(found) == 0 {
		t.Fatal("webpack-context body produced no findings")
	}
	for _, f := range found {
		if f.Type == "high_entropy_string" && f.Severity != "info" {
			t.Fatalf("webpack-context hit kept severity %q: %+v", f.Severity, f)
		}
	}
}

// A leaked config file is JSON, and JSON quotes its keys: {"apiKey":"…"} puts a quote between
// the keyword and the colon, which every keyword-anchored pattern used to reject outright.
func TestJSONQuotedKeywordsAreFound(t *testing.T) {
	cases := []struct{ body, want string }{
		{`{"apiKey":"` + corpusKey + `"}`, "api_key"},
		{`{"client_secret":"` + corpusKey + `"}`, "client_secret"},
		{`{"access_token":"` + corpusKey + `"}`, "access_token"},
		{`{"aws_secret_access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`, "aws_secret_access_key"},
	}
	for _, c := range cases {
		found := ExtractSecrets([]byte(c.body), "https://example.com/config.json")
		if !corpusHasType(found, c.want) {
			t.Errorf("%s not reported from %s: %+v", c.want, c.body, found)
		}
	}
}

func corpusHasValue(found []Secret, value string) bool {
	for _, s := range found {
		if s.Value == value {
			return true
		}
	}
	return false
}

func corpusHasType(found []Secret, typ string) bool {
	for _, s := range found {
		if s.Type == typ {
			return true
		}
	}
	return false
}

func corpusTypesFor(found []Secret, value string) []string {
	var types []string
	for _, s := range found {
		if s.Value == value {
			types = append(types, s.Type)
		}
	}
	return types
}

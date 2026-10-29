package astsink

import (
	"testing"
)

func TestClassifyBuckets(t *testing.T) {
	const val = "VALUE_HERE"
	cases := []struct {
		name string
		line string
		want string
		path string
	}{
		{"header auth", `headers={Authorization:"` + val + `"}`, HeaderAuth, ""},
		{"x-api-key", `opts["x-api-key"]='` + val + `';`, HeaderAuth, ""},
		{"sdk init", `initializeApp('` + val + `')`, SDKInit, ""},
		{"sdk new", `new AWS.SecretsManager({` + val + `})`, SDKInit, ""},
		{"url param", `fetch("https://x.test/api?api_key=` + val + `&page=2")`, URLParam, ""},
		{"object prop", `const cfg={apiKey:"` + val + `",region:"eu"};`, ObjectProp, "apiKey"},
		{"quoted key", `cfg={"apiSecret":"` + val + `","sendTo":"web"};`, ObjectProp, "apiSecret"},
		{"single-quoted key", `cfg={'apiSecret':'` + val + `'};`, ObjectProp, "apiSecret"},
		{"dotted path", `config.auth.token="` + val + `";`, ObjectProp, "config.auth.token"},
		{"bare literal", `var LABELS=["one","` + val + `","three"];`, Bare, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			i := index(tc.line, val)
			site := Classify(tc.line, i, i+len(val))
			if site.Sink != tc.want {
				t.Fatalf("sink=%s want=%s", site.Sink, tc.want)
			}
			if tc.path != "" && site.PropPath != tc.path {
				t.Fatalf("path=%q want=%q", site.PropPath, tc.path)
			}
		})
	}
}

func index(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

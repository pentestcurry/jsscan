package render

import "testing"

func TestFindCanaryContexts(t *testing.T) {
	canary := "jsscanabcd1234"
	cases := []struct {
		name string
		dom  string
		want string
	}{
		{"text", `<html><body><div class="x">` + canary + `</div></body></html>`, "text node of <div>"},
		{"attribute", `<html><body><img src="` + canary + `"></body></html>`, "attribute <img>"},
		{"script", `<html><script>var x = "` + canary + `";</script></html>`, "script body"},
		{"template", `<html><template><p>` + canary + `</p></template></html>`, "template content"},
		{"textarea", `<html><textarea>` + canary + `</textarea></html>`, "textarea"},
	}
	for _, tc := range cases {
		hits := FindCanary(tc.dom, canary)
		if len(hits) != 1 {
			t.Fatalf("%s: hits = %+v", tc.name, hits)
		}
		if hits[0].Context != tc.want {
			t.Errorf("%s: context = %q, want %q", tc.name, hits[0].Context, tc.want)
		}
		if !contains(hits[0].Snippet, canary) {
			t.Errorf("%s: snippet lacks the canary: %q", tc.name, hits[0].Snippet)
		}
	}
	if got := FindCanary("<html>clean</html>", canary); len(got) != 0 {
		t.Errorf("a clean DOM produced hits: %+v", got)
	}
}

func TestNewCanaryShape(t *testing.T) {
	c := NewCanary()
	if len(c) != len("jsscan")+8 || c[:6] != "jsscan" {
		t.Errorf("canary = %q", c)
	}
	for i := 6; i < len(c); i++ {
		ch := c[i]
		if !(ch >= '0' && ch <= '9') && !(ch >= 'a' && ch <= 'f') {
			t.Errorf("canary %q has a non-hex character", c)
		}
	}
}

func contains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

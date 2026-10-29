package secrets

import "testing"

// A secret that only exists after the bundler has run must be found, and the
// finding must say how it was recovered.

func TestDecodePassFindsDecodedSecrets(t *testing.T) {
	// AKIATN7ZQ4RD8VXP1KMB, written five ways.
	cases := []struct {
		name string
		body string
		want string
	}{
		{"folded", `var k = "AKIA" + "TN7ZQ4RD8VXP1KMB";`, "aws_access_key_id"},
		{"folded three", `var k = "AKIA" + "TN7ZQ" + "4RD8VXP1KMB";`, "aws_access_key_id"},
		{"charcode", `var k = String.fromCharCode(65,75,73,65,84,78,55,90,81,52,82,68,56,86,88,80,49,75,77,66);`, "aws_access_key_id"},
		{"escape", `var k = "\x41\x4b\x49\x41\x54\x4e\x37\x5a\x51\x34\x52\x44\x38\x56\x58\x50\x31\x4b\x4d\x42";`, "aws_access_key_id"},
		{"percent", `var k = decodeURIComponent("AKIA%54%4E%37%5A%51%34%52%44%38%56%58%50%31%4B%4D%42");`, "aws_access_key_id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			found := ExtractSecrets([]byte(c.body), "https://example.com/app.js")
			var hit *Secret
			for i := range found {
				if found[i].Type == c.want {
					hit = &found[i]
					break
				}
			}
			if hit == nil {
				t.Fatalf("no %s found in %q; got %+v", c.want, c.body, found)
			}
			if hit.Value != "AKIATN7ZQ4RD8VXP1KMB" {
				t.Errorf("value = %q, want the recovered key", hit.Value)
			}
			// A recovered value is a derived finding: the severity is capped
			// and the description says how it was recovered.
			if hit.Severity == "critical" || hit.Severity == "high" {
				t.Errorf("severity = %q, want it capped at medium", hit.Severity)
			}
			if !contains(hit.Description, "decoded:") {
				t.Errorf("description = %q, want it to name the technique", hit.Description)
			}
		})
	}
}

// The decoders must not invent findings: a value that is already a literal is
// not reported twice, and a decoder that produces junk produces no row.
func TestDecodePassDoesNotInventFindings(t *testing.T) {
	cases := []string{
		`var k = String.fromCharCode(65,75,73);`,                 // "AKI"
		`var k = decodeURIComponent("not%20a%20key");`,           // junk
		`var k = "\x41\x4b\x49\x41";`,                            // "AKIA"
		`var msg = "hello" + " world" + " again" + " and more";`, // prose
		`var n = 1 + 2 + 3;`,                                     // numbers
	}
	for _, body := range cases {
		for _, s := range ExtractSecrets([]byte(body), "https://example.com/app.js") {
			if s.Type == "aws_access_key_id" {
				t.Errorf("body %q produced a key finding: %+v", body, s)
			}
			if contains(s.Description, "decoded:") {
				t.Errorf("body %q produced a decoded finding: %+v", body, s)
			}
		}
	}

	// A value that is already a literal is reported once, not once per decoder
	// that could have produced it.
	lit := `var k = "AKIATN7ZQ4RD8VXP1KMB";`
	count := 0
	for _, s := range ExtractSecrets([]byte(lit), "https://example.com/app.js") {
		if s.Type == "aws_access_key_id" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("a literal key was reported %d times, want once", count)
	}
}

// The header path must not report the entropy family: a header block is a
// small, typed surface and every session id in it is noise.
func TestTypedOnlyScanSkipsTheEntropyFamily(t *testing.T) {
	body := []byte("X-Api-Key: AKIATN7ZQ4RD8VXP1KMB\nX-Trace: \"St8wR2kQ5vXz1LbN4mH6JdK9pF3gY7cW\"\n")
	full := ExtractSecrets(body, "https://example.com/")
	typed := ExtractTyped(body, "https://example.com/")

	sawEntropy, sawKey := false, false
	for _, s := range full {
		if s.Type == "high_entropy_string" {
			sawEntropy = true
		}
		if s.Type == "aws_access_key_id" {
			sawKey = true
		}
	}
	if !sawEntropy {
		t.Error("the full scan did not report the entropy string; the test proves nothing")
	}
	if !sawKey {
		t.Error("the full scan did not report the key; the test proves nothing")
	}
	for _, s := range typed {
		if s.Type == "high_entropy_string" {
			t.Errorf("the typed scan reported an entropy string: %+v", s)
		}
	}
	if len(typed) != 1 || typed[0].Type != "aws_access_key_id" {
		t.Errorf("typed scan = %+v, want only the key", typed)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

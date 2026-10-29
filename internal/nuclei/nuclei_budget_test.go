package nuclei

import (
	"strings"
	"testing"
)

// The default template set has to stay inside the stage's budget.
//
// Measured against a local HTTP server with the community template library:
// the old set cost 12,978 requests per target, so a 500-target pass needed
// twelve hours against a fifteen-minute stage — it could never finish, and
// its empty result was never evidence of anything. The set below costs 1,366
// requests per target, which fits the stage.
func TestSelectTemplatesForTechStaysInsideTheStageBudget(t *testing.T) {
	tags := SelectTemplatesForTech([]string{"cloudflare", "react"})
	joined := strings.Join(tags, ",")

	for _, want := range []string{"misconfiguration", "default-login", "auth-bypass", "idor", "rfi", "ssrf"} {
		if !strings.Contains(joined, want) {
			t.Errorf("tags %v are missing %q — the high-signal checks must be in the default set", tags, want)
		}
	}
	// The broad families are what put the pass out of budget. They stay out
	// of the default; an operator who wants them adds them by hand and pays
	// for them with a smaller target set.
	for _, expensive := range []string{"cve", "vuln", "exposure", "rce", "sqli", "xss", "lfi"} {
		for _, tag := range tags {
			if tag == expensive {
				t.Errorf("tags %v include %q — 6,682 requests per target for cve alone", tags, expensive)
			}
		}
	}
}

// The tech-specific tags still ride along: the point of the smart pass is
// that a nginx host is checked with the nginx templates.
func TestSelectTemplatesForTechKeepsTheTechTags(t *testing.T) {
	tags := SelectTemplatesForTech([]string{"nginx"})
	joined := strings.Join(tags, ",")
	for _, want := range []string{"nginx", "web-server", "misconfiguration"} {
		if !strings.Contains(joined, want) {
			t.Errorf("tags %v are missing %q", tags, want)
		}
	}
}

// No duplicates: the same tag twice doubles the work for nothing.
func TestSelectTemplatesForTechHasNoDuplicates(t *testing.T) {
	tags := SelectTemplatesForTech([]string{"nginx", "misconfiguration", "cloudflare"})
	seen := map[string]bool{}
	for _, tag := range tags {
		if seen[tag] {
			t.Errorf("tag %q appears twice in %v", tag, tags)
		}
		seen[tag] = true
	}
}

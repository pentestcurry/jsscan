package secrets

import (
	"strings"
	"testing"
)

const (
	catMixed = "Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8"
	catLower = "qw3rty9pz2lm5nv8qw3rty9pz2lm5nv8qw3rty9pz2lm5nv8qw3rty9pz2lm5nv8"
	catHex   = "a3f5c9d1b7e2f4069a5c8d3b1e7f2c04"
	catUUID  = "3f1a9c72-5b8e-4d06-9a12-7c4e8b05d3f9"
	catUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	catAlnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	catTeams = "https://acme.webhook.office.com/webhookb2/12345678-1234-1234-1234-123456789012@" +
		"12345678-1234-1234-1234-123456789012/IncomingWebhook/" +
		"12345678901234567890123456789012/12345678-1234-1234-1234-123456789012"
)

// Every detector in the long tail reports its own type, and nothing else
// claims the same value. A detector that fires but reports the wrong type is
// as useless as one that does not fire: the type is what a reader triages on.
func TestCatalogueDetectorsReportTheirOwnType(t *testing.T) {
	cases := []struct {
		typ  string
		body string
	}{
		{"linear_api_key", `var k = "lin_api_` + catLower[:40] + `";`},
		{"linear_client_secret", `linear: "` + catHex + `";`},
		{"github_fine_grained_pat", `var k = "github_pat_11ABCDEFG0aBcDeFgHiJkLm";`},
		{"gitlab_routable_pat", `var k = "glpat-` + catMixed[:27] + `.a1b2c3d4e";`},
		{"bitbucket_client_id", `bitbucket: "` + catLower[:32] + `";`},
		{"bitbucket_client_secret", `bitbucket: "` + catMixed + `";`},
		{"atlassian_api_token", `var k = "ATATT3` + strings.Repeat(catMixed, 3)[:160] + `";`},
		{"notion_api_token", `var k = "ntn_12345678901` + catMixed[:32] + `Abc";`},
		{"mailchimp_api_key", `mailchimp: "` + catHex + `-us12";`},
		{"intercom_api_key", `intercom: "` + catMixed[:60] + `";`},
		{"hubspot_api_key", `hubspot: "` + catUUID + `";`},
		{"datadog_access_token", `datadog: "` + catLower[:40] + `";`},
		{"microsoft_teams_webhook", `var k = "` + catTeams + `";`},
		{"age_secret_key", `var k = "AGE-SECRET-KEY-1` + strings.Repeat(catUpper, 2)[:58] + `";`},
		{"http_basic_auth_header", `headers = { Authorization: "Basic dXNlcjpwYXNzd29yZA==" }`},
		{"npmrc_auth_token", `//registry.npmjs.org/:_authToken=npm_` + catAlnum[:36]},
	}

	for _, c := range cases {
		t.Run(c.typ, func(t *testing.T) {
			found := ExtractSecrets([]byte(c.body), "https://example.com/app.js")
			for _, s := range found {
				if s.Type == c.typ {
					if s.Severity == "" {
						t.Errorf("the finding has no severity: %+v", s)
					}
					return
				}
			}
			t.Errorf("no %s reported; got %+v", c.typ, found)
		})
	}
}

// The near-misses: a shape that is close but not the credential must not be
// reported as the credential. Each of these is a value that really does
// appear in the wild, in a shape the detector has to reject.
func TestCatalogueDetectorsRejectNearMisses(t *testing.T) {
	cases := []struct {
		typ  string
		body string
	}{
		// The prefix alone is not a token.
		{"linear_api_key", `var k = "lin_api_short";`},
		{"github_fine_grained_pat", `var k = "github_pat_short";`},
		{"atlassian_api_token", `var k = "ATATT3short";`},
		{"notion_api_token", `var k = "ntn_123";`},
		{"age_secret_key", `var k = "AGE-SECRET-KEY-1short";`},
		// A glpat- without the routable suffix is a plain PAT, not this one.
		{"gitlab_routable_pat", `var k = "glpat-short";`},
		// The provider's name next to a value of the wrong length or alphabet.
		{"linear_client_secret", `linear: "` + strings.Repeat("z", 32) + `";`},
		{"bitbucket_client_id", `bitbucket: "short";`},
		{"bitbucket_client_secret", `bitbucket: "short";`},
		{"intercom_api_key", `intercom: "short";`},
		{"datadog_access_token", `datadog: "short";`},
		{"hubspot_api_key", `hubspot: "not-a-uuid";`},
		// The Mailchimp suffix is what makes the key a Mailchimp key.
		{"mailchimp_api_key", `mailchimp: "` + catHex + `-zz12";`},
		// A Teams webhook on the wrong host.
		{"microsoft_teams_webhook", `var k = "https://outlook.office.com/webhookb2/short";`},
		// A base64 value too short to be a credential.
		{"http_basic_auth_header", `headers = { Authorization: "Basic c2hvcnQ=" }`},
		// An npm token of the wrong length.
		{"npmrc_auth_token", `//registry.npmjs.org/:_authToken=npm_short`},
	}
	for _, c := range cases {
		t.Run(c.typ, func(t *testing.T) {
			for _, s := range ExtractSecrets([]byte(c.body), "https://example.com/app.js") {
				if s.Type == c.typ {
					t.Errorf("a near-miss was reported as %s: %+v", c.typ, s)
				}
			}
		})
	}
}

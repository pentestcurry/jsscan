package main

import (
	"encoding/json"
	"strings"
	"testing"

	"jsscan/internal/auth"
	"jsscan/internal/platform"
)

// The operator's own credentials must not ride along in the read path.
//
// The project rule is that a *found* secret value is never masked: the store,
// the API, the JSONL stream, the dashboard and every export carry it
// verbatim so it can be verified. That rule is about the findings. The
// operator's own token is a different thing, and a live token in an exported
// file is how it ends up somewhere it should not.
func TestRedactScanDropsTheOperatorsCredentials(t *testing.T) {
	sc := &platform.Scan{
		ID: "s1",
		Options: platform.Options{
			Domain: "example.com",
			AuthConfig: &auth.AuthConfig{
				BearerToken: "primary-live-token",
				FormLogin: &auth.FormLoginConfig{
					URL:      "https://example.com/login",
					Username: "operator",
					Password: "operator-password",
				},
			},
			SecondaryAuth: &auth.AuthConfig{BearerToken: "secondary-live-token"},
		},
	}
	redactScan(sc)

	if sc.Options.AuthConfig != nil {
		t.Error("the primary credential survived the read path")
	}
	if sc.Options.SecondaryAuth != nil {
		t.Error("the secondary credential survived the read path")
	}
	// The rest of the options are untouched.
	if sc.Options.Domain != "example.com" {
		t.Errorf("domain = %q", sc.Options.Domain)
	}
	blob, _ := json.Marshal(sc)
	for _, secret := range []string{"primary-live-token", "secondary-live-token", "operator-password"} {
		if strings.Contains(string(blob), secret) {
			t.Errorf("the payload carries %q", secret)
		}
	}
}

// A nil scan must not panic: the read path calls this on every answer.
func TestRedactScanHandlesNil(t *testing.T) {
	if redactScan(nil) != nil {
		t.Error("redactScan(nil) must stay nil")
	}
}

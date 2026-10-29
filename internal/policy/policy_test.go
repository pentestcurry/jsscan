package policy

import (
	"testing"
)

func TestTier0Noise(t *testing.T) {
	cases := []struct {
		name   string
		f      Finding
		want   string
		reason string
	}{
		{"svg path", Finding{Type: "high_entropy_string", Value: "M46.04,12.89c-.53", Context: `<path class="uuid-ee63728b" d="M46.04..."`}, StatusDemoted, "svg path constant"},
		{"akamai", Finding{Type: "high_entropy_string", Value: "eyJkZWxheSI6ZmFsc2U", Context: `!function(e){var n="https://s.go-mpulse.net/boomerang/…"`}, StatusDemoted, "third-party bootstrap config constant"},
		{"css module", Finding{Type: "high_entropy_string", Value: "TextField__text-field__input__9VzPM_", Context: `.TextField__text-field`}, StatusDemoted, "bundled CSS-module class name"},
		{"module map", Finding{Type: "high_entropy_string", Value: "m78_0_content_carousel", Context: `"m78_0_content_carousel":"M 78.0"`}, StatusDemoted, "bundled module map key"},
		{"named credential immune", Finding{Type: "high_entropy_string", Value: "prod_secret_key_9fzK2mQ8", Context: `deploy("prod_secret_key_9fzK2mQ8")`}, "", ""},
		{"provider type immune", Finding{Type: "github_token", Value: "ghp_notcssmoduleAAbbCCdd", Context: `<path d="x"`}, "", ""},
		{"uuid asset", Finding{Type: "high_entropy_string", Value: "uuid-ee63728b-90cb-467d-9752-4803b5c80ff1", Context: `<img class="uuid-…"`}, StatusDemoted, "svg/uuid asset constant"},
		{"alphabet sorted", Finding{Type: "high_entropy_string", Value: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk…", Context: `crypto.rotor="…"`}, StatusDemoted, "alphabet constant table"},
		{"nanoid table", Finding{Type: "high_entropy_string", Value: "useandom-26T198340PX75pxJACKVERYMINDBUSHMINDBUSHMINDBUSH", Context: `nanoid()`}, StatusDemoted, "alphabet constant table"},
		{"module alphabet", Finding{Type: "high_entropy_string", Value: "ModuleSymbhasOwnPr-0123456789ABCDEFGHJKLMNPQRSTUVWXYZ", Context: `fallback="…"`}, StatusDemoted, "alphabet constant table"},
		{"real token untouched", Finding{Type: "high_entropy_string", Value: "ab3xfQ9zK1mN7pV2wLd5", Context: `deploy("ab3xfQ9zK1mN7pV2wLd5")`}, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(tc.f, Meta{})
			if tc.want == "" {
				if got.Status != StatusUnclassified && got.Status != "" {
					t.Fatalf("status=%s reason=%s", got.Status, got.Reason)
				}
				return
			}
			if got.Status != tc.want || (tc.reason != "" && got.Reason != tc.reason) {
				t.Fatalf("status=%s reason=%s want=%s/%s", got.Status, got.Reason, tc.want, tc.reason)
			}
		})
	}
}

func TestTierAPublic(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		want string
	}{
		{"stripe live", Finding{Type: "stripe_publishable_key", Value: "pk_live_49Nz"}, StatusDemoted},
		{"stripe test", Finding{Type: "stripe_publishable_key_test", Value: "pk_test_51H8"}, StatusDemoted},
		{"ga4 paired", Finding{Type: "ga4_api_secret", Value: "IZK3pBnTTV65NyLHBUAGVQ"}, StatusDemoted},
		{"recaptcha", Finding{Type: "high_entropy_string", Value: "6LdA9kYeAAAAAAAAAAAAAAAAAAAAAAAAAAAAb"}, StatusDemoted},
		{"mapbox public", Finding{Type: "high_entropy_string", Value: "pk.eyJ1IjoibWFwYm94In0.signature1234567890"}, StatusDemoted},
		{"odoo media capability", Finding{Type: "access_token", Value: "310a5edd-0641-496f-87d3-50e64f968187", Context: `<img src="/web/image/24213/IMG.jpg?access_token=310a5edd-0641-496f-87d3-50e64f968187">`}, StatusDemoted},
		{"access token elsewhere stays", Finding{Type: "access_token", Value: "310a5edd-0641-496f-87d3-50e64f968187", Context: `setConfig({access_token:"310a5edd-0641-496f-87d3-50e64f968187"})`}, ""},
		{"ga4 unpaired stays put", Finding{Type: "secret_key", Value: "IZK3pBnTTV65NyLHBUAGVQ", Context: `"loggedInUserInformationService"`}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(tc.f, Meta{})
			if tc.want == "" {
				if got.Status != StatusUnclassified && got.Status != "" {
					t.Fatalf("status=%s reason=%s", got.Status, got.Reason)
				}
				return
			}
			if got.Status != tc.want {
				t.Fatalf("status=%s reason=%s", got.Status, got.Reason)
			}
		})
	}
	// The unpaired IZK3-style finding stays UNCLASSIFIED: pairing evidence has to
	// arrive at ingest time (measurement_id ↔ api_secret in the same body), not
	// from value shape alone.
}

func TestTierASecondLook(t *testing.T) {
	// ga4_api_secret only ever exists as an ingest-side PAIRED type — the
	// unpaired lookalike must not match tier A (pairing evidence crosses a
	// bundle boundary, not a value shape).
	got := Classify(Finding{Type: "secret_key", Value: "IZK3pBnTTV65NyLHBUAGVQ", Context: `"loggedInUserInformationService"`}, Meta{})
	if got.Status != StatusUnclassified && got.Status != "" {
		t.Fatalf("unpaired %s-looking row demoted: %+v", "secret_key", got)
	}
}

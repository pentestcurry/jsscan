package platform

import (
	"strings"
	"testing"

	"jsscan/internal/crawl"
)

// A scan that asked for the differential replay and got nothing must say why.
// An empty Auth diff tab that reads as "no broken access control" is worse
// than no tab at all.
func TestAuthDiffCoverageNoteNamesWhyNothingCameBack(t *testing.T) {
	cases := []struct {
		name string
		cov  crawl.AuthDiffCoverage
		want string
	}{
		{
			name: "the option was off",
			cov:  crawl.AuthDiffCoverage{Enabled: false},
			want: "",
		},
		{
			name: "the replay ran and found something",
			cov:  crawl.AuthDiffCoverage{Enabled: true, Candidates: 412, Replayed: 60},
			want: "",
		},
		{
			name: "replayed against an unauthenticated client",
			cov:  crawl.AuthDiffCoverage{Enabled: true, Candidates: 412, Replayed: 60, SecondIdentity: crawl.AuthDiffIdentityUnauthenticated},
			want: "two-real-roles comparison needs a second identity",
		},
		{
			name: "replayed against a second real identity",
			cov:  crawl.AuthDiffCoverage{Enabled: true, Candidates: 412, Replayed: 60, SecondIdentity: crawl.AuthDiffIdentitySecondary},
			want: "",
		},
		{
			name: "the option was on and no route was verified",
			cov:  crawl.AuthDiffCoverage{Enabled: true, Candidates: 0, Replayed: 0},
			want: "no verified route to replay",
		},
		{
			name: "routes were verified but nothing completed",
			cov:  crawl.AuthDiffCoverage{Enabled: true, Candidates: 412, Replayed: 0},
			want: "412 verified route(s) were candidates",
		},
	}
	for _, tc := range cases {
		got := authDiffCoverageNote(tc.cov)
		if tc.want == "" {
			if got != "" {
				t.Errorf("%s: note = %q, want none", tc.name, got)
			}
			continue
		}
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: note = %q, want it to mention %q", tc.name, got, tc.want)
		}
	}
}

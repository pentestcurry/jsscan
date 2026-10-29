package policy

import (
	"testing"

	"jsscan/internal/introspect"
)

func TestTierBScoped(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		m    Meta
		want string
	}{
		{"supabase service role", Finding{Type: "supabase_service_role_jwt", Value: "eyJ..sig"}, Meta{}, StatusEscalated},
		{"jwt privileged", Finding{Type: "jwt", Value: "eyJ..sig"}, Meta{Claims: introspect.Claims{Role: "service_role", Valid: true}}, StatusEscalated},
		{"jwt anon", Finding{Type: "jwt", Value: "eyJ..sig"}, Meta{Claims: introspect.Claims{Role: "anon", Valid: true}}, StatusNeedsBind},
		{"eyJ in high-entropy bucket with role", Finding{Type: "high_entropy_string", Value: "eyJhbGciOiJIUzI1NiJ9.payload.sig"}, Meta{Claims: introspect.Claims{Role: "service_role", Valid: true}}, StatusEscalated},
		{"eyJ garbage stays put", Finding{Type: "high_entropy_string", Value: "eyJhbGciOiJIUzI1NiJ9.other.sig"}, Meta{}, ""},
		{"aws full pair", Finding{Type: "aws_access_key_id", Value: "AKIA1234567890ABCDEF12", Peers: []Peer{{Type: "aws_secret_access_key", Value: "orangesentinelvalue"}}}, Meta{AWSAccount: "209870515381"}, StatusNeedsBind},
		{"aws unpaired stays put", Finding{Type: "aws_access_key_id", Value: "AKIA1234567890ABCDEF12"}, Meta{AWSAccount: "209870515381"}, ""},
		{"presigned short", Finding{Type: "credential_in_url", Value: "https://s3.test/a.bin?X-Amz-Signature=ab&X-Amz-Expires=900"}, Meta{}, StatusDemoted},
		{"presigned long", Finding{Type: "credential_in_url", Value: "https://s3.test/a.bin?X-Amz-Signature=ab&X-Amz-Expires=6048000"}, Meta{}, StatusEscalated},
		{"presigned unknown", Finding{Type: "credential_in_url", Value: "https://s3.test/a.bin?token=xx"}, Meta{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(tc.f, tc.m)
			if tc.want == "" {
				if got.Status != StatusUnclassified && got.Status != "" {
					t.Fatalf("status=%s reason=%s want UNCLASSIFIED", got.Status, got.Reason)
				}
				return
			}
			if got.Status != tc.want {
				t.Fatalf("status=%s reason=%s want=%s", got.Status, got.Reason, tc.want)
			}
		})
	}
}

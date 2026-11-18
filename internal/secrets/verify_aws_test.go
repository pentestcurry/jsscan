package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The STS probe is the one verifier that cannot run against a plain table
// entry: it signs the request with SigV4. These tests pin the wire contract —
// the Authorization header shape, the live/dead verdicts and the
// missing-pair inconclusive path.
func TestAWSPairVerification(t *testing.T) {
	var sawAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		if !strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			t.Errorf("content type = %q", r.Header.Get("Content-Type"))
		}
		switch r.URL.Query().Get("Action") {
		case "":
			// form body, not query — check below
		}
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		if string(body) != awsPayload {
			t.Errorf("body = %q, want %q", body, awsPayload)
		}
		if strings.Contains(sawAuth, "AKIADEAD") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>`))
			return
		}
		_, _ = w.Write([]byte(`<GetCallerIdentityResponse><GetCallerIdentityResult><UserId>AIDAEXAMPLE</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`))
	}))
	defer srv.Close()

	orig := awsSTSEndpoint
	awsSTSEndpoint = srv.URL + "/"
	defer func() { awsSTSEndpoint = orig }()

	ok, detail := verifyAWSPair(context.Background(), srv.Client(), "AKIALOGOOD", "secret")
	if !ok {
		t.Fatalf("live pair not verified: %s", detail)
	}
	if !strings.Contains(sawAuth, "AWS4-HMAC-SHA256") ||
		!strings.Contains(sawAuth, "Credential=AKIALOGOOD/") ||
		!strings.Contains(sawAuth, "/sts/aws4_request") {
		t.Fatalf("Authorization header malformed: %s", sawAuth)
	}

	ok, _ = verifyAWSPair(context.Background(), srv.Client(), "AKIADEAD", "secret")
	if ok {
		t.Fatal("InvalidClientTokenId pair verified")
	}
}

func TestAWSAccessKeyWithoutSecretIsInconclusive(t *testing.T) {
	out := Verify(context.Background(), []Candidate{
		{Type: "aws_access_key_id", Value: "AKIAIOSFODNN7EXAMPLE"},
	})
	if len(out) != 1 {
		t.Fatalf("got %d results", len(out))
	}
	if out[0].Verified {
		t.Fatal("unpaired access key verified")
	}
	if !strings.Contains(out[0].Detail, "cannot verify without both parts") {
		t.Fatalf("detail = %q", out[0].Detail)
	}
}

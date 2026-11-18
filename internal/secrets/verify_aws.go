package secrets

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

// AWS verification is the one check that cannot work from a single value: an access key
// ID is public-ish (it identifies the account) and only means anything alongside its
// secret access key. The pair is signed with SigV4 for sts:GetCallerIdentity — a
// read-only call that returns the caller's own identity and changes nothing. Nothing is
// created, listed or deleted, and the response never echoes the credentials.

const (
	awsSTSHost = "sts.amazonaws.com"
	awsRegion  = "us-east-1"
	awsService = "sts"
	awsPayload = "Action=GetCallerIdentity&Version=2011-06-15"
)

// awsSTSEndpoint is a var so tests can point the signed probe at an httptest
// server; production always uses the const value below.
var awsSTSEndpoint = "https://sts.amazonaws.com/"

// verifyAWSPair signs and sends GetCallerIdentity. A 200 with the identity result means
// the pair is live; an explicit InvalidClientTokenId/SignatureDoesNotMatch means the
// provider refused it. Anything else is inconclusive and reported as not verified.
func verifyAWSPair(ctx context.Context, client *http.Client, accessKey, secretKey string) (bool, string) {
	if accessKey == "" || secretKey == "" {
		return false, "incomplete pair"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, awsSTSEndpoint, strings.NewReader(awsPayload))
	if err != nil {
		return false, "build error"
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	signAWSRequest(req, accessKey, secretKey, time.Now().UTC())

	code, body, err := doProbe(client, req)
	if err != nil {
		return false, "network error"
	}
	text := string(body)
	if code == http.StatusOK && strings.Contains(text, "GetCallerIdentityResult") {
		return true, "sts:GetCallerIdentity accepted the pair"
	}
	switch {
	case strings.Contains(text, "InvalidClientTokenId"), strings.Contains(text, "SignatureDoesNotMatch"):
		return false, "aws rejected the pair"
	case strings.Contains(text, "AccessDenied"):
		// Signed correctly, but this identity may not call STS — that still proves the
		// credentials exist, which is what a leakage report needs.
		return true, "signed but denied; the pair exists"
	}
	return false, probeNote(code)
}

// signAWSRequest applies SigV4 for the sts service. Kept to the minimum a single
// form-encoded POST needs: no query string, no session token, one signed header set.
func signAWSRequest(req *http.Request, accessKey, secretKey string, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	req.Header.Set("X-Amz-Date", amzDate)

	payloadHash := sha256Hex(awsPayload)
	canonicalHeaders := "content-type:application/x-www-form-urlencoded; charset=utf-8\n" +
		"host:" + awsSTSHost + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "content-type;host;x-amz-date"

	canonicalRequest := strings.Join([]string{
		http.MethodPost,
		"/",
		"", // no query string
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := dateStamp + "/" + awsRegion + "/" + awsService + "/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex(canonicalRequest),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, awsRegion)
	kService := hmacSHA256(kRegion, awsService)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

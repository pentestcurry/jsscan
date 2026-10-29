//go:build fuzz

package secrets

import (
	"testing"
)

func FuzzExtractSecrets(f *testing.F) {
	seeds := []string{
		`const apiKey = "sk_live_abc123";`,
		`const secret = "sk_test_abc123";`,
		`password = "secret123"`,
		`token = "ghp_abcdefghijklmnopqrstuvwxyz123456"`,
		`api_key = "AIzaSyABCDEFGHIJKLMNOPQRSTUVWXYZ123"`,
		`-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD...`,
		`{}`,
		``,
		`no secrets here`,
		`Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		secrets := ExtractSecrets([]byte(body), "https://example.com/test.js")
		_ = secrets
	})
}

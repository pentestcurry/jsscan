package secrets

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strconv"
	"strings"
	"testing"
	"time"
)

func b64urlJSON(v string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(v))
}

func makeJWT(payload string) string {
	hdr := b64urlJSON(`{"alg":"HS256","typ":"JWT"}`)
	return hdr + "." + b64urlJSON(payload) + "." + strings.Repeat("S", 12)
}

func findType(t *testing.T, secs []Secret, ty string) Secret {
	t.Helper()
	for _, s := range secs {
		if s.Type == ty {
			return s
		}
	}
	t.Fatalf("no %s finding in %v", ty, typesOf(secs))
	return Secret{}
}

// ---- Item 1: credential_in_url noise gate ----

func TestCredentialInURLNoiseGate(t *testing.T) {
	body := `var a = "https://x.test/cb?utm_token=abAB12abAB12";
var b = "https://x.test/cb?token=` + "ghp_" + strings.Repeat("aB3", 12) + `";
var c = "https://x.test/cb?api_key=A3fJ9kL2mN4pQ6r7sT8uV1wX";
var d = "https://x.test/cb?state=x7Kp2mN9qR4sT7uV1wXyZ&auth_token=abAB12abAB12";`
	secs := ExtractSecrets([]byte(body+"\n"), "https://x.test/app.js")
	var urls []Secret
	for _, s := range secs {
		if s.Type == "credential_in_url" {
			urls = append(urls, s)
		}
	}
	if len(urls) != 4 {
		t.Fatalf("got %d credential_in_url findings, want 4: %v", len(urls), typesOf(secs))
	}
	byVal := map[string]Secret{}
	for _, s := range urls {
		byVal[s.Value] = s
	}
	var utm, tok, key, state Secret
	for _, s := range urls {
		switch {
		case strings.Contains(s.Value, "utm_token"):
			utm = s
		case strings.Contains(s.Value, "token=ghp_"):
			tok = s
		case strings.Contains(s.Value, "api_key="):
			key = s
		case strings.Contains(s.Value, "state="):
			state = s
		}
	}
	if utm.Severity != "info" || !strings.Contains(utm.Description, "low-signal URL parameter") {
		t.Errorf("utm_token = sev %s desc %q, want info + note", utm.Severity, utm.Description)
	}
	if tok.Severity == "info" {
		t.Errorf("typed token param downgraded: %s", tok.Description)
	}
	if key.Severity == "info" {
		t.Errorf("known-name api_key param downgraded: %s", key.Description)
	}
	if state.Severity != "info" {
		t.Errorf("state+weak-auth_token = sev %s, want info", state.Severity)
	}
	_ = byVal
}

// ---- Item 3: JWT expiry + test-issuer classifier ----

func TestJWTClassifier(t *testing.T) {
	yesterday := time.Now().Add(-24 * time.Hour).Unix()
	tomorrow := time.Now().Add(24 * time.Hour).Unix()

	cases := []struct {
		name       string
		payload    string
		wantSev    string
		wantNote   string
		unexpected string
	}{
		{"expired", `{"role":"user","iss":"https://idp.example-corp.com","exp":` + itoa(yesterday) + `}`, "medium", "JWT expired at", ""},
		{"test issuer", `{"role":"user","iss":"http://localhost:8080","exp":` + itoa(tomorrow) + `}`, "info", "JWT from test/local issuer", "expired"},
		{"no expiry prod", `{"role":"user","iss":"https://idp.example-corp.com"}`, "high", "no expiry — permanent credential", ""},
		{"future exp prod", `{"role":"user","iss":"https://idp.example-corp.com","exp":` + itoa(tomorrow) + `}`, "high", "", "expired"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jwt := makeJWT(tc.payload)
			secs := ExtractSecrets([]byte(`token: "`+jwt+`"`+"\n"), "https://x.test/app.js")
			s := findType(t, secs, "jwt")
			if s.Severity != tc.wantSev {
				t.Errorf("severity = %s, want %s (desc %q)", s.Severity, tc.wantSev, s.Description)
			}
			if tc.wantNote != "" && !strings.Contains(s.Description, tc.wantNote) {
				t.Errorf("description %q missing %q", s.Description, tc.wantNote)
			}
			if tc.unexpected != "" && strings.Contains(s.Description, tc.unexpected) {
				t.Errorf("description %q unexpectedly contains %q", s.Description, tc.unexpected)
			}
		})
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

// ---- Item 4: private_key_pem key-type note ----

func TestPrivateKeyPEMNote(t *testing.T) {
	// Real RSA-2048 key so the modulus path is exercised.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}))

	if note := notePrivateKeyPEM("-----BEGIN RSA PRIVATE KEY-----"); !strings.Contains(note, "RSA private key") {
		t.Errorf("header-only RSA note = %q", note)
	}
	if note := notePrivateKeyPEM(rsaPEM); !strings.Contains(note, "RSA 2048-bit private key") {
		t.Errorf("full RSA note = %q, want bit length", note)
	}
	if note := notePrivateKeyPEM("-----BEGIN EC PRIVATE KEY-----\nMHQCAQEEI"); !strings.Contains(note, "EC private key") {
		t.Errorf("EC note = %q", note)
	}
	if note := notePrivateKeyPEM("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA"); !strings.Contains(note, "OpenSSH private key") {
		t.Errorf("OpenSSH note = %q", note)
	}
	if note := notePrivateKeyPEM("-----BEGIN PRIVATE KEY-----\nMIIEvg"); !strings.Contains(note, "PKCS#8 private key") {
		t.Errorf("PKCS8 note = %q", note)
	}
	// Malformed base64 body must not panic and must still name the type.
	if note := notePrivateKeyPEM("-----BEGIN RSA PRIVATE KEY-----\n!!!not-base64!!!"); !strings.Contains(note, "RSA private key") {
		t.Errorf("malformed RSA note = %q", note)
	}
	if !strings.Contains(notePrivateKeyPEM("-----BEGIN RSA PRIVATE KEY-----"), "rotate immediately") {
		t.Error("note missing rotation warning")
	}
}

func TestPrivateKeyPEMFindingCarriesNote(t *testing.T) {
	secs := ExtractSecrets([]byte("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7xYz9QwErTyUiOp12\n-----END RSA PRIVATE KEY-----\n"), "https://x.test/app.js")
	s := findType(t, secs, "private_key_pem")
	if !strings.Contains(s.Description, "RSA private key") || !strings.Contains(s.Description, "rotate immediately") {
		t.Errorf("description = %q", s.Description)
	}
}

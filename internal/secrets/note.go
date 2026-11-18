package secrets

import (
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// NoteFor returns a short caveat for values that are routinely shipped to browsers on
// purpose. A publishable or test key exists to be embedded in client code, so finding one
// is not the same as finding a credential, and the note says so rather than letting it
// read as one.
//
// It is advisory only. Nothing here changes a secret's stored severity — a credential the
// opt-in verification pass confirmed live stays critical regardless of what this returns.
func NoteFor(secretType, value string) string {
	v := strings.TrimSpace(value)
	switch {
	case strings.HasPrefix(v, "pk_test"):
		return "publishable/test key — confirm before treating it as a secret"
	case strings.HasPrefix(v, "pk_live"):
		return "publishable key (live mode) — designed for the browser, not a server secret"
	case secretType == "stripe_publishable_key", secretType == "stripe_publishable":
		return "publishable key — designed for the browser, not a server secret"
	case strings.HasPrefix(v, "pk_"):
		return "publishable key — designed for the browser, not a server secret"
	case strings.HasPrefix(v, "AIza"):
		return "Google API key — routinely shipped in client code; check its API restrictions before treating it as a secret"
	}
	return ""
}

// IsPublicByDesign reports whether a detected value is issued to browsers on
// purpose and cannot authenticate a principal, with a short reason. The sink
// suppresses it and counts what it dropped in a scan warning; the detector still
// reports it, because the bench measures detection, not policy.
//
// It is deliberately narrow. A Google/Firebase API key can authenticate when its
// API restrictions are open, so those keep the advisory note instead of being
// gated; only keys that cannot authenticate (Stripe/Mapbox publishable, the GA4
// measurement secret) are removed from the findings.
func IsPublicByDesign(secretType, value string) (string, bool) {
	switch {
	case secretType == "stripe_publishable_key", secretType == "stripe_publishable_key_test":
		return "publishable Stripe key", true
	case strings.HasPrefix(value, "pk_live_"), strings.HasPrefix(value, "pk_test_"):
		return "publishable Stripe key", true
	case strings.HasPrefix(value, "pk.") && len(value) > 30 && !strings.Contains(value, " "):
		return "publishable Mapbox key", true
	case secretType == "ga4_api_secret":
		return "GA4 Measurement Protocol secret", true
	case strings.HasPrefix(value, "phc_"):
		// PostHog project API key — the write-only key shipped to browsers.
		return "PostHog public project key", true
	case secretType == "clerk_publishable_key" && strings.HasPrefix(value, "pk_"):
		return "Clerk publishable key", true
	case secretType == "sentry_dsn":
		return "Sentry DSN — public by design", true
	case secretType == "jwt" && jwtClaimString(value, "role") == "anon" &&
		strings.Contains(jwtClaimString(value, "iss"), "supabase"):
		// The Supabase anon JWT is the public half of the project's keys; row
		// level security is what protects the data behind it.
		return "Supabase anon key — public by design", true
	}
	return "", false
}

// demoteSecretSeverity lowers a finding one tier. Low and info stay put — the
// classifiers that use it never push a finding below low.
func demoteSecretSeverity(severity string) string {
	switch severity {
	case "critical":
		return "high"
	case "high":
		return "medium"
	case "medium":
		return "low"
	default:
		return severity
	}
}

// jwtTestIssuerNeedles are the issuer fragments that mark a JWT as issued by a
// test or local deployment. Substring match, case-insensitive, per the
// classifier spec — "dev" also catches "development", which is the intent.
var jwtTestIssuerNeedles = []string{
	"localhost", "127.0.0.1", "example.com", "test", "testing", "dev",
	"staging", "local", "fake", "dummy", "placeholder", "yourapp", "myapp",
	"app.local",
}

func jwtTestIssuer(iss string) bool {
	l := strings.ToLower(iss)
	for _, needle := range jwtTestIssuerNeedles {
		if strings.Contains(l, needle) {
			return true
		}
	}
	return false
}

// classifyJWT applies the expiry and issuer rules to a detected JWT. Order
// matters: a test issuer is already noise at info, so expiry is not checked
// behind it. An expired token loses one severity tier (never below low); a
// token with no exp claim from a real issuer gets a permanence note only.
func classifyJWT(f *Secret) {
	if f.Type != "jwt" {
		return
	}
	iss := jwtClaimString(f.Value, "iss")
	if jwtTestIssuer(iss) {
		f.Severity = "info"
		f.Description += " — JWT from test/local issuer: " + iss
		return
	}
	if exp, ok := jwtClaimInt64(f.Value, "exp"); ok {
		if exp < time.Now().Unix() {
			f.Severity = demoteSecretSeverity(f.Severity)
			f.Description += " — JWT expired at " + time.Unix(exp, 0).UTC().Format(time.RFC3339)
		}
		return
	}
	f.Description += " — no expiry — permanent credential"
}

// pemHeaderType reads the key type out of a PEM armor header. The stored value
// is normally just the BEGIN line; a full block also parses.
func pemHeaderType(value string) string {
	rest := value
	if i := strings.Index(rest, "-----BEGIN "); i >= 0 {
		rest = rest[i+len("-----BEGIN "):]
	} else {
		return ""
	}
	if j := strings.Index(rest, "-----"); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimSpace(rest)
}

// notePrivateKeyPEM describes the armor type and, for RSA keys, the modulus
// size when the DER body is available. Any parse failure degrades to the
// type-only note — a note must never cost the finding.
func notePrivateKeyPEM(value string) string {
	header := pemHeaderType(value)
	if header == "" {
		return ""
	}
	switch {
	case strings.HasPrefix(header, "RSA"):
		if bits, ok := rsaPEMBitLength(value); ok {
			return fmt.Sprintf("RSA %d-bit private key — exposure is critical — rotate immediately", bits)
		}
		return "RSA private key — exposure is critical — rotate immediately"
	case strings.HasPrefix(header, "EC"):
		return "EC private key — exposure is critical — rotate immediately"
	case strings.HasPrefix(header, "OPENSSH"):
		return "OpenSSH private key — exposure is critical — rotate immediately"
	case strings.HasPrefix(header, "DSA"):
		return "DSA private key — exposure is critical — rotate immediately"
	case strings.HasPrefix(header, "ENCRYPTED"):
		return "encrypted private key — exposure is critical — rotate immediately"
	case strings.HasPrefix(header, "PGP"):
		return "PGP private key — exposure is critical — rotate immediately"
	default:
		return "PKCS#8 private key — exposure is critical — rotate immediately"
	}
}

// rsaPEMBitLength decodes a PKCS#1 RSA private key and returns the modulus bit
// length. Any parse failure reports false so the caller falls back to the
// type-only note.
func rsaPEMBitLength(value string) (int, bool) {
	block, _ := pem.Decode([]byte(value))
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		return 0, false
	}
	var key struct {
		Version int
		N       *big.Int
	}
	rest, err := asn1.Unmarshal(block.Bytes, &key)
	if err != nil || len(rest) != 0 || key.N == nil {
		return 0, false
	}
	// Guard against a mislabeled blob: a real RSA modulus is >= 512 bits.
	if key.N.BitLen() < 512 {
		return 0, false
	}
	return key.N.BitLen(), true
}

package tls

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// makeServerHelloRecord builds a TLS record carrying one ServerHello. The body
// is built by hand so the parser is pinned against the wire layout, not against
// Go's own encoder.
func makeServerHelloRecord(legacyVersion, cipher uint16, exts []struct {
	typ  uint16
	data []byte
}, alpn string) []byte {
	body := []byte{byte(legacyVersion >> 8), byte(legacyVersion)}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id length
	body = append(body, byte(cipher>>8), byte(cipher))
	body = append(body, 0) // compression
	ext := []byte{}
	for _, e := range exts {
		ext = append(ext, byte(e.typ>>8), byte(e.typ), byte(len(e.data)>>8), byte(len(e.data)))
		ext = append(ext, e.data...)
	}
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	hs := []byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{22, 3, 3, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func TestParseServerHelloJA4S(t *testing.T) {
	exts := []struct {
		typ  uint16
		data []byte
	}{
		{0x002b, []byte{0x03, 0x04}},                 // supported_versions: TLS 1.3
		{0x0010, []byte{0x00, 0x02, 0x02, 'h', '2'}}, // ALPN: h2
		{0x0033, []byte{0x00, 0x1d}},                 // key_share: x25519
	}
	rec := makeServerHelloRecord(0x0303, 0x1301, exts, "h2")
	sh, ok := parseServerHello(rec)
	if !ok {
		t.Fatal("parseServerHello missed the ServerHello")
	}
	if sh.version != 0x0304 || sh.cipher != 0x1301 || sh.alpn != "h2" {
		t.Fatalf("ServerHello = %+v, want 1.3/0x1301/h2", sh)
	}
	if len(sh.exts) != 3 || sh.exts[0] != 0x002b || sh.exts[2] != 0x0033 {
		t.Fatalf("extensions = %v, want [002b 0010 0033] in order", sh.exts)
	}

	h := sha256.Sum256([]byte("002b,0010,0033"))
	want := "t1303h2_1301_" + hex.EncodeToString(h[:])[:12]
	if got := ja4s(0x0304, 0x1301, sh.exts, "h2"); got != want {
		t.Errorf("ja4s = %q, want %q", got, want)
	}
	if got := ja4sFromCapture(rec); got != want {
		t.Errorf("ja4sFromCapture = %q, want %q", got, want)
	}
}

func TestJA4SNoExtensions(t *testing.T) {
	rec := makeServerHelloRecord(0x0303, 0xc030, nil, "")
	h := sha256.Sum256(nil)
	want := "t120000_c030_" + hex.EncodeToString(h[:])[:12]
	if got := ja4sFromCapture(rec); got != want {
		t.Errorf("ja4sFromCapture(no extensions) = %q, want %q", got, want)
	}
}

func TestCTQueryDomain(t *testing.T) {
	cases := []struct {
		name string
		host string
		cert *CertInfo
		want string
	}{
		{"no certificate", "api.example.com", nil, "api.example.com"},
		{"no SANs", "api.example.com", &CertInfo{}, "api.example.com"},
		{"exact SAN", "api.example.com", &CertInfo{DNSNames: []string{"api.example.com"}}, "api.example.com"},
		{"wildcard SAN", "api.example.com", &CertInfo{DNSNames: []string{"*.example.com"}}, "example.com"},
		{"arbitrary first SAN", "api.example.com", &CertInfo{DNSNames: []string{"www.example.com", "api.example.com"}}, "api.example.com"},
		{"unrelated SAN", "api.example.com", &CertInfo{DNSNames: []string{"other.example.net"}}, "api.example.com"},
	}
	for _, tc := range cases {
		if got := ctQueryDomain(tc.host, tc.cert); got != tc.want {
			t.Errorf("%s: ctQueryDomain(%q) = %q, want %q", tc.name, tc.host, got, tc.want)
		}
	}
}

// TestLegacyFingerprintDecode pins the storage migration: rows written with the
// old ja3/ja3s keys read back as the honest fields, and Normalise clears the
// legacy keys so a re-serialise does not keep the wrong name.
func TestLegacyFingerprintDecode(t *testing.T) {
	var info TLSInfo
	if err := json.Unmarshal([]byte(`{"ja3":"clienthash","ja3s":"serverhash"}`), &info); err != nil {
		t.Fatal(err)
	}
	info.Normalise()
	if info.ClientConfigHash != "clienthash" || info.ServerHelloHash != "serverhash" {
		t.Fatalf("legacy fields not folded: %+v", info)
	}
	if info.LegacyJA3 != "" || info.LegacyJA3S != "" {
		t.Errorf("legacy keys survive Normalise: %+v", info)
	}
}

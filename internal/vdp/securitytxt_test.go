package vdp

import "testing"

func TestParseSecurityTxtBasic(t *testing.T) {
	raw := "# Our disclosure policy\r\n" +
		"Contact: mailto:security@example.com\r\n" +
		"Contact: https://example.com/report\r\n" +
		"Expires: 2027-01-01T00:00:00Z\r\n" +
		"Policy: https://example.com/security/policy\r\n" +
		"Preferred-Languages: en, de\r\n"
	st := ParseSecurityTxt(raw)
	if st.Policy != "https://example.com/security/policy" {
		t.Fatalf("policy = %q", st.Policy)
	}
	if len(st.Contacts) != 2 || st.Contacts[0] != "mailto:security@example.com" || st.Contacts[1] != "https://example.com/report" {
		t.Fatalf("contacts = %#v", st.Contacts)
	}
	if st.Expires != "2027-01-01T00:00:00Z" {
		t.Fatalf("expires = %q", st.Expires)
	}
	if !st.Usable() {
		t.Fatal("Usable() = false for a complete file")
	}
	if st.Raw != raw {
		t.Fatal("raw must be stored verbatim")
	}
}

func TestParseSecurityTxtCaseInsensitiveKeys(t *testing.T) {
	st := ParseSecurityTxt("CONTACT: mailto:a@b.c\npOlIcY: https://b.c/vdp\n")
	if len(st.Contacts) != 1 || st.Policy != "https://b.c/vdp" {
		t.Fatalf("case-insensitive parse failed: %#v", st)
	}
}

func TestParseSecurityTxtClearsigned(t *testing.T) {
	raw := "-----BEGIN PGP SIGNED MESSAGE-----\n" +
		"Hash: SHA256\n" +
		"\n" +
		"Contact: mailto:sec@example.org\n" +
		"Policy: https://example.org/vdp\n" +
		"\n" +
		"-----BEGIN PGP SIGNATURE-----\n" +
		"\n" +
		"iQEzBAEBCAAdFiEE…\n" +
		"-----END PGP SIGNATURE-----\n"
	st := ParseSecurityTxt(raw)
	if len(st.Contacts) != 1 || st.Contacts[0] != "mailto:sec@example.org" {
		t.Fatalf("clearsigned contacts = %#v", st.Contacts)
	}
	if st.Policy != "https://example.org/vdp" {
		t.Fatalf("clearsigned policy = %q", st.Policy)
	}
	if st.Raw != raw {
		t.Fatal("raw must be stored verbatim")
	}
}

func TestParseSecurityTxtRejectsHTML(t *testing.T) {
	st := ParseSecurityTxt("<!doctype html><html><head><title>404</title></head><body>nope</body></html>")
	if st.Usable() {
		t.Fatal("HTML page must not count as a usable security.txt")
	}
}

func TestParseSecurityTxtMissingFields(t *testing.T) {
	st := ParseSecurityTxt("Expires: 2027-01-01T00:00:00Z\n")
	if !st.Usable() {
		t.Fatal("a lone Expires field is still a security.txt")
	}
	if len(st.Contacts) != 0 || st.Policy != "" {
		t.Fatalf("unexpected fields: %#v", st)
	}
}

func TestSecurityTxtCandidatesOrder(t *testing.T) {
	c := securityTxtCandidates("example.com")
	if len(c) != 4 {
		t.Fatalf("candidates = %d, want 4", len(c))
	}
	if c[0] != "https://example.com/.well-known/security.txt" {
		t.Fatalf("first candidate = %q", c[0])
	}
}

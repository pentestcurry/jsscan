package introspect

import "testing"

func TestDecodeJWT(t *testing.T) {
	// payload: {"iss":"https://abc.supabase.co","sub":"u1","role":"service_role","exp":4000000000}
	tok := "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJodHRwczovL2FiYy5zdXBhYmFzZS5jbyIsInN1YiI6InUxIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6NDAwMDAwMDAwMH0.sig"
	c, err := DecodeJWT(tok)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Valid || c.Role != "service_role" || c.Iss != "https://abc.supabase.co" || c.Expired {
		t.Fatalf("claims=%+v", c)
	}

	past := "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiIsImV4cCI6MTAwMH0.sig"
	c2, err := DecodeJWT(past)
	if err != nil {
		t.Fatal(err)
	}
	if !c2.Expired || c2.Exp != 1000 || c2.Role != "anon" {
		t.Fatalf("claims=%+v", c2)
	}

	if _, err := DecodeJWT("abc.sig.eyJhIjoxfQ"); err == nil {
		t.Fatal("expected error: payload segment is not base64url")
	}
	if _, err := DecodeJWT("eyJhIjoxfQ.sig"); err == nil {
		t.Fatal("expected error: two segments")
	}
}

func TestDecodeJWTFirebaseScope(t *testing.T) {
	// payload: {"aud":["proj-1"],"iss":"https://securetoken.google.com/proj-1"}
	tok := "eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOlsicHJvai0xIl0sImlzcyI6Imh0dHBzOi8vc2VjdXJldG9rZW4uZ29vZ2xlLmNvbS9wcm9qLTEifQ.sig"
	c, err := DecodeJWT(tok)
	if err != nil {
		t.Fatal(err)
	}
	if c.Aud != "proj-1" || c.Iss != "https://securetoken.google.com/proj-1" {
		t.Fatalf("claims=%+v", c)
	}
}

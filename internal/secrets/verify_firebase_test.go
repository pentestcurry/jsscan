package secrets

import "testing"

// A readable RTDB URL is the impact value. The trailing boundary is what stops
// a longer host from being reported as the provider domain.
func TestFirebaseDatabaseURLDetectionAndShape(t *testing.T) {
	found := ExtractSecrets(
		[]byte("const u = 'https://acme-default-rtdb.firebaseio.com';"),
		"https://app.test/a.js",
	)
	present := false
	for _, secret := range found {
		if secret.Type == "firebase_database_url" {
			present = true
			if secret.Value != "https://acme-default-rtdb.firebaseio.com" {
				t.Fatalf("value = %q", secret.Value)
			}
		}
	}
	if !present {
		t.Fatalf("not detected: %+v", found)
	}

	crafted := ExtractSecrets(
		[]byte("const u = 'https://acme.firebaseio.com.evil.test';"),
		"https://app.test/a.js",
	)
	for _, secret := range crafted {
		if secret.Type == "firebase_database_url" {
			t.Fatalf("crafted host detected: %+v", secret)
		}
	}

	check, ok := verifierByType["firebase_database_url"]
	if !ok {
		t.Fatal("missing verifier row")
	}
	if got := check.URLValue("https://acme-default-rtdb.firebaseio.com"); got != "https://acme-default-rtdb.firebaseio.com/.json?shallow=true" {
		t.Fatalf("url = %q", got)
	}
	if got := check.URLValue("https://acme.firebaseio.com.evil.test"); got != "" {
		t.Fatalf("a crafted host built %q", got)
	}
	if !check.FailureBodyUnpinned || check.DocURL == "" {
		t.Fatalf("row = %+v", check)
	}
}

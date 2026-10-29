package introspect

import "testing"

// encodeAWSKey mirrors the documented 80-bit layout: the 16 body characters
// decode to 80 bits where the LOW 48 bits are the AWS account number and the
// top 32 are row/scope bits. Only chars inside RFC4648 base32 appear.
func encodeAWSKey(account uint64) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	bits := uint64(0b1010010101100111)<<48 | account
	chars := make([]byte, 20)
	chars[0], chars[1], chars[2], chars[3] = 'A', 'K', 'I', 'A'
	for i := 19; i >= 4; i-- {
		chars[i] = alphabet[bits&0x1f]
		bits >>= 5
	}
	return string(chars)
}

func TestAWSAccountID(t *testing.T) {
	acc := uint64(209870515381)
	got, ok := AWSAccountID(encodeAWSKey(acc))
	if !ok || got != "209870515381" {
		t.Fatalf("got=%s ok=%v want=209870515381", got, ok)
	}
	// I and O are outside the RFC4648 base32 alphabet — decoder must refuse.
	if _, ok := AWSAccountID("AKIAIOSFODQJ1EXAMPLE"); ok {
		t.Fatal("expected ok=false when body chars sit outside base32")
	}
	if _, ok := AWSAccountID("AKIA0123456789ABCDEFZX"); ok {
		t.Fatal("expected ok=false for 0/1/8/9 digits in base32 positions")
	}
	if _, ok := AWSAccountID("short"); ok {
		t.Fatal("expected ok=false for wrong length")
	}
}

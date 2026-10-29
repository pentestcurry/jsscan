package introspect

import "fmt"

// AWSAccountID decodes the 48-bit account number embedded in an AWS access
// key id. AWS generates access key ids in RFC4648 base32: the 16 characters
// following the 4-char prefix (AKIA / ASIA / ABIA / ACCA) decode to 80 bits,
// of which the LOW 48 are the AWS account number — the published layout puts
// the row/scope bits in the top 32. Keys whose body characters sit outside
// A-Z2-7 cannot be decoded by this scheme; the function reports ok=false
// rather than guessing.
func AWSAccountID(v string) (string, bool) {
	if len(v) != 20 {
		return "", false
	}
	switch v[:4] {
	case "AKIA", "ASIA", "ABIA", "ACCA":
	default:
		return "", false
	}
	var bits uint64
	for i := 4; i < 20; i++ {
		idx := base32Index(v[i])
		if idx < 0 {
			return "", false
		}
		bits = bits<<5 | uint64(idx)
	}
	acc := bits & ((1 << 48) - 1)
	return fmt.Sprintf("%012d", acc), true
}

func base32Index(c byte) int {
	switch {
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	case c >= '2' && c <= '7':
		return int(c-'2') + 26
	}
	return -1
}

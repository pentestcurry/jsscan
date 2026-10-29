package introspect

import "strings"

// GHChecksumStatus reports the offline checksum state of a GitHub token.
//
// GitHub's 2021 blog ("Behind GitHub's new authentication token formats")
// describes a 32-bit CRC32 encoded Base62 in the last 6 characters of the
// 36-character body of classic gh-prefixed tokens. That scheme could NOT be
// reproduced offline against documented sample tokens: three CRC variants
// (IEEE/Castagnoli/Koopman) times five plausible Base62 digit alphabets times
// two digit orders all miss. Following the repo's standing rule that an
// inconclusive check is never evidence of anything, this family therefore
// always reports "unknown" — no INVALID_CHECKSUM demote is emitted, and
// changing that requires a pinned sample from a genuinely issued token.
//
// The fine-grained github_pat_ format is undocumented; no checksum claim is
// made for it either.
func GHChecksumStatus(v string) string {
	if len(v) < 4 || v[3] != '_' || !strings.HasPrefix(v, "gh") {
		return "unknown"
	}
	switch v[2] {
	case 'p', 'o', 'u', 's', 'r':
	default:
		return "unknown"
	}
	return "unknown" // checksum scheme unverified offline — see comment above
}

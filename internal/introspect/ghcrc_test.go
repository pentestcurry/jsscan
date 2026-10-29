package introspect

import "testing"

// GHChecksumStatus must stay inconclusive for every gh family token: the
// documented blog scheme does not reproduce offline against available samples
// (three CRC variants x five Base62 alphabets x two digit orders all missed),
// and a wrong demote here would silently drop live tokens at layer 1A.
const ghSample = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"

func TestGHChecksumStaysUnknown(t *testing.T) {
	if got := GHChecksumStatus(ghSample); got != "unknown" {
		t.Fatalf("status=%s want=unknown (must not claim a checksum we cannot verify)", got)
	}
	if GHChecksumStatus("github_pat_11ABCDEFG0_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456") != "unknown" {
		t.Fatal("fine-grained tokens must stay unknown (format undocumented)")
	}
	if s := GHChecksumStatus("ghp_" + "definitely-notbase62!!"); s == "invalid" {
		t.Fatal("no gh token may ever come back invalid under the current scheme")
	}
}

package platform

import (
	"testing"
	"time"

	"jsscan/internal/testtemp"
)

// A vdp record is discovery evidence: it must round-trip byte-for-byte, a
// re-lookup must overwrite rather than duplicate, and a domain never looked up
// must be distinguishable from one stored with an empty record.
func TestVDPRecordStoreRoundTrip(t *testing.T) {
	st, err := OpenStore(testtemp.Dir(t) + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, _, _, found, err := st.GetVDPRecord("never.test"); err != nil || found {
		t.Fatalf("unknown domain: found=%v err=%v", found, err)
	}

	body := []byte(`{"domain":"cleric.ai","notes":["verbatim ✓"]}`)
	at := time.Date(2026, 10, 19, 11, 0, 0, 0, time.UTC)
	if err := st.SaveVDPRecord("cleric.ai", "own", at, body); err != nil {
		t.Fatal(err)
	}
	got, verdict, gotAt, found, err := st.GetVDPRecord("cleric.ai")
	if err != nil || !found {
		t.Fatalf("stored record not found: found=%v err=%v", found, err)
	}
	if string(got) != string(body) {
		t.Fatalf("record not verbatim: %q", got)
	}
	if verdict != "own" {
		t.Fatalf("verdict = %q, want own", verdict)
	}
	if !gotAt.Equal(at) {
		t.Fatalf("fetched_at = %s, want %s", gotAt, at)
	}

	at2 := at.Add(time.Hour)
	if err := st.SaveVDPRecord("cleric.ai", "platform", at2, []byte(`{"domain":"cleric.ai","v2":true}`)); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListVDPRecords()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("records = %d, want 1 (re-lookup overwrites)", len(list))
	}
	if list[0].Domain != "cleric.ai" || list[0].Verdict != "platform" || !list[0].FetchedAt.Equal(at2) {
		t.Fatalf("summary = %+v", list[0])
	}
	if list[0].Bytes != int64(len(`{"domain":"cleric.ai","v2":true}`)) {
		t.Fatalf("summary bytes = %d", list[0].Bytes)
	}
}

package platform

import (
	"testing"

	"jsscan/internal/testtemp"
)

func TestSaveLivePersistsECH(t *testing.T) {
	dir := testtemp.Dir(t)
	st, err := OpenStore(dir + "/scans.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateScan("echscan", Options{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveLive("echscan", LiveSummary{}, []HostRow{
		{Host: "ech.example.com", Status: "alive", ECHAdvertised: true},
		{Host: "plain.example.com", Status: "alive"},
	}); err != nil {
		t.Fatal(err)
	}
	sc, err := st.GetScanSummary("echscan")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range sc.Hosts {
		got[h.Host] = h.ECHAdvertised
	}
	if !got["ech.example.com"] {
		t.Errorf("ech_adserved was not persisted: %+v", sc.Hosts)
	}
	if got["plain.example.com"] {
		t.Errorf("a host without ECH read back as advertised: %+v", sc.Hosts)
	}
}

package dns

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"testing"
)

func encodeName(name string) []byte {
	var b []byte
	for _, label := range splitLabels(name) {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0)
}

func splitLabels(name string) []string {
	var out []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return append(out, name[start:])
}

// httpsResponse builds a QD=1 answer for example.com type 65. withECH selects
// SvcParam key 5; otherwise key 3 (port) is present, which is not ECH.
func httpsResponse(withECH bool, answers int, rcode int) []byte {
	question := append(encodeName("example.com"), 0, 65, 0, 1)
	rdata := []byte{0, 1, 0} // priority, target root
	if withECH {
		rdata = append(rdata, 0, 5, 0, 2, 0, 0)
	} else {
		rdata = append(rdata, 0, 3, 0, 2, 0, 50)
	}
	rdlen := len(rdata)
	answer := []byte{0xC0, 0x0C, 0, 65, 0, 1, 0, 0, 0, 0, byte(rdlen >> 8), byte(rdlen)}
	answer = append(answer, rdata...)

	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[2:4], uint16(0x8180)|uint16(rcode&0x0f))
	binary.BigEndian.PutUint16(msg[4:6], 1)
	binary.BigEndian.PutUint16(msg[6:8], uint16(answers))
	msg = append(msg, question...)
	if answers > 0 {
		msg = append(msg, answer...)
	}
	return msg
}

func echServer(t *testing.T, msg []byte, fail bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("ECH lookup used %s, want GET", r.Method)
		}
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(msg)
	}))
}

func TestECHAdvertisedFromHTTPSRR(t *testing.T) {
	with := echServer(t, httpsResponse(true, 1, 0), false)
	defer with.Close()
	srv := echServer(t, httpsResponse(false, 1, 0), false)
	defer srv.Close()
	nodata := echServer(t, httpsResponse(false, 0, 0), false)
	defer nodata.Close()
	nx := echServer(t, httpsResponse(false, 0, 3), false)
	defer nx.Close()

	cases := []struct {
		name string
		url  string
		want bool
	}{
		{"ech param", with.URL, true},
		{"port only", srv.URL, false},
		{"no answer", nodata.URL, false},
		{"nxdomain", nx.URL, false},
	}
	for _, tc := range cases {
		got, err := ECHAdvertisedWith(context.Background(), "example.com", []string{tc.url})
		if err != nil || got != tc.want {
			t.Errorf("%s: ECHAdvertisedWith = %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
}

func TestECHAdvertisedTransportFailure(t *testing.T) {
	broken := echServer(t, nil, true)
	defer broken.Close()
	if _, err := ECHAdvertisedWith(context.Background(), "example.com", []string{broken.URL}); err == nil {
		t.Error("a failed DoH request was read as 'no ECH'")
	}
}

func TestParseDNSNameCompression(t *testing.T) {
	msg := append(make([]byte, 12), encodeName("example.com")...)
	name, next, err := parseDNSName(msg, 12)
	if err != nil || name != "example.com" || next != 12+13 {
		t.Fatalf("parseDNSName = %q, %d, %v", name, next, err)
	}
	// The answer name pointer points back to the question name at 12.
	ptr := append(append([]byte{}, msg...), 0xC0, 0x0C)
	name, _, err = parseDNSName(ptr, len(msg))
	if err != nil || name != "example.com" {
		t.Fatalf("pointer parse = %q, %v", name, err)
	}
}

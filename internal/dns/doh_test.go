package dns

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"testing"
)

func dnsMessage(rcode int) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], 0)
	binary.BigEndian.PutUint16(b[2:4], uint16(0x8180)|uint16(rcode&0x0f))
	return b
}

func dohServer(t *testing.T, rcode int, fail bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("DoH used %s, want GET", r.Method)
		}
		if r.URL.Query().Get("dns") == "" {
			t.Error("DoH request has no dns parameter")
		}
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(dnsMessage(rcode))
	}))
}

func TestDoHQuorumRequiresBothResolvers(t *testing.T) {
	nx1 := dohServer(t, 3, false)
	defer nx1.Close()
	nx2 := dohServer(t, 3, false)
	defer nx2.Close()
	if got := DoHQuorumWith(context.Background(), "gone.example.com", []string{nx1.URL, nx2.URL}); got != QuorumNXDOMAIN {
		t.Errorf("both NXDOMAIN = %q, want %q", got, QuorumNXDOMAIN)
	}

	ok := dohServer(t, 0, false)
	defer ok.Close()
	if got := DoHQuorumWith(context.Background(), "alive.example.com", []string{nx1.URL, ok.URL}); got != QuorumExists {
		t.Errorf("one NOERROR = %q, want %q", got, QuorumExists)
	}

	broken := dohServer(t, 0, true)
	defer broken.Close()
	if got := DoHQuorumWith(context.Background(), "unknown.example.com", []string{nx1.URL, broken.URL}); got != QuorumUnknown {
		t.Errorf("one transport failure = %q, want %q", got, QuorumUnknown)
	}

	if got := DoHQuorumWith(context.Background(), "x.example.com", []string{nx1.URL}); got != QuorumUnknown {
		t.Errorf("one resolver = %q, want %q (a quorum needs two)", got, QuorumUnknown)
	}
}

func TestBuildDNSQuery(t *testing.T) {
	q, err := buildDNSQuery("example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	// Header (12) + 7example3com0 + QTYPE(1) + QCLASS(1).
	if len(q) != 12+13+4 {
		t.Fatalf("query length = %d, want %d", len(q), 12+13+4)
	}
	if q[12] != 7 || string(q[13:20]) != "example" || q[20] != 3 || string(q[21:24]) != "com" {
		t.Errorf("QNAME encoding = %v", q[12:25])
	}
	if q[24] != 0 || q[25] != 0 || q[26] != 1 || q[27] != 0 || q[28] != 1 {
		t.Errorf("QTYPE/QCLASS encoding = %v", q[24:])
	}
	if _, err := buildDNSQuery("", 1); err == nil {
		t.Error("an empty name was accepted")
	}
}

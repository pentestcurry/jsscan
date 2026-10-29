package tls

import (
	"encoding/json"
	"testing"
)

// A nil []string marshals as JSON null, and a reader that joins it crashes — the scan
// page's TLS tab did exactly that on a scan carrying 117 certificates whose key usage
// was null. Rows written by an older build are still served, so the normalisation has
// to happen on the way out as well as on the way in.
func TestCertInfoNormalisesNullArrays(t *testing.T) {
	const stored = `{"host":"example.com","certificates":[
		{"subject":"CN=example.com","dns_names":null,"ip_addresses":null,
		 "key_usage":null,"ext_key_usage":null},
		{"subject":"CN=empty","dns_names":[],"ip_addresses":[],
		 "key_usage":[],"ext_key_usage":[]}
	],"alpn":null}`

	var info TLSInfo
	if err := json.Unmarshal([]byte(stored), &info); err != nil {
		t.Fatal(err)
	}
	// Before: the nulls are nil.
	if info.Certificates[0].KeyUsage != nil {
		t.Fatal("fixture did not decode as nil; the test proves nothing")
	}

	info.Normalise()

	for i, c := range info.Certificates {
		if c.DNSNames == nil || c.IPAddresses == nil || c.KeyUsage == nil || c.ExtKeyUsage == nil {
			t.Errorf("certificate %d still has a nil slice: %+v", i, c)
		}
	}
	if info.ALPN == nil {
		t.Error("ALPN is still nil")
	}

	// And the marshalled form carries [] rather than null, which is what a reader sees.
	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	var round map[string]any
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatal(err)
	}
	certs := round["certificates"].([]any)
	first := certs[0].(map[string]any)
	for _, key := range []string{"dns_names", "ip_addresses", "key_usage", "ext_key_usage"} {
		if first[key] == nil {
			t.Errorf("%s marshals as null after Normalise", key)
		}
	}
}

// A nil receiver is not a crash: the host may have no TLS info at all.
func TestNormaliseToleratesANilTLSInfo(t *testing.T) {
	var info *TLSInfo
	info.Normalise()
}

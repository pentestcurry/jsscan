package enum

import (
	"reflect"
	"testing"
)

// dnsrecon rows carry NS records, CNAME targets and ALB names alongside real
// hosts — only names at or under the scanned domain may survive.
func TestDNSReconDropsOutOfZoneNames(t *testing.T) {
	rows := []map[string]any{
		{"name": "a.example.com", "type": "A"},
		{"name": "example.com", "type": "NS"},
		{"name": "ns-123.awsdns-45.org", "type": "NS"},
		{"target": "sub.example.com.cdn.cloudflare.net", "type": "CNAME"},
		{"name": "abc.ap-south-1.elb.amazonaws.com", "type": "CNAME"},
		{"domain": "unrelated.test", "type": "A"},
	}
	got := dnsReconNames(rows, "example.com")
	want := []string{"a.example.com", "example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dnsReconNames = %v, want %v", got, want)
	}
}

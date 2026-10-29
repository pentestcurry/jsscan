package dns

import (
	"context"
	"net"
	"testing"
)

func TestLookupHost(t *testing.T) {
	resolver := NetResolver{}
	ctx := context.Background()
	ips, err := resolver.LookupHost(ctx, "localhost")
	if err != nil {
		t.Fatalf("LookupHost failed: %v", err)
	}
	if len(ips) == 0 {
		t.Fatal("expected at least one IP for localhost")
	}
	found := false
	for _, ip := range ips {
		if ip == "127.0.0.1" || ip == "::1" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected 127.0.0.1 or ::1, got %v", ips)
	}
}

func TestLookupHostNotFound(t *testing.T) {
	resolver := NetResolver{}
	ctx := context.Background()
	_, err := resolver.LookupHost(ctx, "nonexistent.invalid.tld")
	if err == nil {
		t.Fatal("expected error for nonexistent domain")
	}
	dnsErr, ok := err.(*net.DNSError)
	if !ok {
		t.Fatalf("expected *net.DNSError, got %T", err)
	}
	if !dnsErr.IsNotFound {
		t.Errorf("expected IsNotFound=true")
	}
}

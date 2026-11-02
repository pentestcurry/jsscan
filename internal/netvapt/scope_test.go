package netvapt

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestValidateCIDR(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr error
		want    string
	}{
		{"rfc1918 /24", "192.168.1.0/24", nil, "192.168.1.0/24"},
		{"host bits are masked", "192.168.1.77/24", nil, "192.168.1.0/24"},
		{"ten slash eight is too large", "10.0.0.0/8", ErrPrefixSize, ""},
		{"slash 21 is too large", "192.168.0.0/21", ErrPrefixSize, ""},
		{"a /31 pair is allowed", "192.168.1.0/31", nil, "192.168.1.0/31"},
		{"one device is allowed", "192.168.1.50/32", nil, "192.168.1.50/32"},
		{"public is refused", "8.8.8.0/24", ErrNotPrivate, ""},
		{"loopback is refused", "127.0.0.0/24", ErrNotPrivate, ""},
		{"link local is refused", "169.254.0.0/24", ErrNotPrivate, ""},
		{"garbage", "not-a-cidr", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateCIDR(tc.raw)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidateCIDR(%q) = %v, want %v", tc.raw, err, tc.wantErr)
				}
				return
			}
			if tc.want == "" {
				if err == nil {
					t.Fatalf("ValidateCIDR(%q) succeeded, want an error", tc.raw)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateCIDR(%q): %v", tc.raw, err)
			}
			if got.String() != tc.want {
				t.Fatalf("ValidateCIDR(%q) = %s, want %s", tc.raw, got, tc.want)
			}
		})
	}
}

// The attachment gate is what stops a run against a segment this host is not on.
// An unknown interface must fail closed, and it fails differently from "the
// interface exists but does not carry that network" — only the second is
// something routed mode can address.
func TestPrefixOnInterfaceFailsClosed(t *testing.T) {
	p := netip.MustParsePrefix("192.168.1.0/24")
	ok, err := PrefixOnInterface("definitely-not-an-interface", p)
	if ok {
		t.Fatal("unknown interface reported in scope")
	}
	if !errors.Is(err, ErrNoInterface) {
		t.Fatalf("err = %v, want ErrNoInterface", err)
	}
}

func TestPrefixOnInterfaceDistinguishesNotAttached(t *testing.T) {
	ifaces := Interfaces()
	if len(ifaces) == 0 {
		t.Skip("no interfaces on this host")
	}
	p := netip.MustParsePrefix("192.168.77.0/24")
	ok, err := PrefixOnInterface(ifaces[0].Name, p)
	if ok {
		t.Skipf("%s carries %s here; the not-attached path cannot be tested", ifaces[0].Name, p)
	}
	if !errors.Is(err, ErrNotOnInterface) {
		t.Fatalf("err = %v, want ErrNotOnInterface (the routed-mode case)", err)
	}
}

func TestInterfaceNamesSkipsLoopback(t *testing.T) {
	for _, name := range InterfaceNames() {
		if strings.Contains(strings.ToLower(name), "loopback") || name == "lo" {
			t.Fatalf("InterfaceNames returned a loopback interface: %q", name)
		}
	}
}

func TestHostCount(t *testing.T) {
	cases := map[string]int{
		"192.168.1.0/24":  254,
		"10.0.0.0/22":     1022,
		"192.168.1.4/31":  2,
		"192.168.1.50/32": 1,
		"not-a-cidr":      0,
	}
	for raw, want := range cases {
		if got := HostCount(raw); got != want {
			t.Errorf("HostCount(%q) = %d, want %d", raw, got, want)
		}
	}
}

func TestScannablePrefixes(t *testing.T) {
	cases := []struct {
		name string
		addr string
		ones int
		want []string
	}{
		{"already scannable /24", "192.168.1.23", 24, []string{"192.168.1.0/24"}},
		{"coarse /20 narrows to its /24", "172.25.219.16", 20, []string{"172.25.219.0/24"}},
		{"coarse /16 narrows to its /24", "172.17.0.1", 16, []string{"172.17.0.0/24"}},
		{"coarse /8 narrows to its /24", "10.1.2.3", 8, []string{"10.1.2.0/24"}},
		{"smallest useful /30 is kept", "192.168.1.5", 30, []string{"192.168.1.4/30"}},
		{"a /31 pair is kept", "192.168.1.4", 31, []string{"192.168.1.4/31"}},
		{"a single host /32 is kept", "192.168.1.50", 32, []string{"192.168.1.50/32"}},
		{"public yields nothing", "8.8.8.8", 24, nil},
		{"loopback yields nothing", "127.0.0.1", 8, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.addr)
			got := scannablePrefixes(addr, tc.ones)
			if len(got) != len(tc.want) {
				t.Fatalf("scannablePrefixes(%s/%d) = %v, want %v", tc.addr, tc.ones, got, tc.want)
			}
			for i := range got {
				if got[i].String() != tc.want[i] {
					t.Fatalf("scannablePrefixes(%s/%d)[%d] = %s, want %s", tc.addr, tc.ones, i, got[i], tc.want[i])
				}
			}
		})
	}
}

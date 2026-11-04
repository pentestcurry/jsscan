package netvapt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const fixture = `{"v":1,"event":"hello","iface":"eth0","cidr":"192.168.1.0/24","capable":true}
{"v":1,"event":"host","ip":"192.168.1.10","mac":"02:00:00:00:00:0a","hostnames":["DESKTOP-1"],"sources":["passive-arp"]}
{"v":1,"event":"host","ip":"192.168.1.9","hostnames":["nas"],"sources":["mdns"]}
{"v":1,"event":"host","ip":"192.168.1.10","hostnames":["DESKTOP-1","fs-01"],"sources":["mdns"],"ttl":64}
{"v":1,"event":"port","ip":"192.168.1.10","port":443,"state":"open","ttl":64}
{"v":1,"event":"port","ip":"192.168.1.10","port":22,"state":"closed","ttl":64}
{"v":1,"event":"progress","phase":"syn","done":0,"total":12,"hosts":2}
{"v":1,"event":"future-event","unknown":"field"}
{"v":1,"event":"done","hosts":2,"packets_sent":42,"duration_ms":61000}
`

func TestDecodeEventsMergesByIP(t *testing.T) {
	res, err := decodeEvents(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hosts) != 2 {
		t.Fatalf("hosts = %d, want 2 (two host events for .10 must merge)", len(res.Hosts))
	}
	// Numeric ordering: .9 before .10, which a string sort would get backwards.
	if res.Hosts[0].IP != "192.168.1.9" || res.Hosts[1].IP != "192.168.1.10" {
		t.Fatalf("order = %s, %s; want .9 then .10", res.Hosts[0].IP, res.Hosts[1].IP)
	}

	tenth := res.Hosts[1]
	if tenth.MAC != "02:00:00:00:00:0a" {
		t.Errorf("mac = %q, want the ARP value", tenth.MAC)
	}
	if tenth.TTL != 64 {
		t.Errorf("ttl = %d, want 64", tenth.TTL)
	}
	if got := strings.Join(tenth.Sources, ","); got != "passive-arp,mdns" {
		t.Errorf("sources = %q, want both observations merged", got)
	}
	if got := strings.Join(res.Hosts[0].Hostnames, ","); got != "nas" {
		t.Errorf("hostnames = %q, want the name from the mDNS host event", got)
	}
	if got := strings.Join(tenth.Hostnames, ","); got != "DESKTOP-1,fs-01" {
		t.Errorf("hostnames = %q, want the repeated name merged once", got)
	}
	if len(tenth.Ports) != 2 || tenth.Ports[0].Port != 22 || tenth.Ports[1].Port != 443 {
		t.Fatalf("ports = %+v, want 22 then 443 (sorted)", tenth.Ports)
	}
	if tenth.Ports[0].State != "closed" || tenth.Ports[1].State != "open" {
		t.Errorf("port states = %+v", tenth.Ports)
	}
	if res.Ports != 2 {
		t.Errorf("Ports = %d, want 2", res.Ports)
	}
	if res.PacketsSent != 42 || res.DurationMS != 61000 {
		t.Errorf("done fields = %d/%d, want 42/61000", res.PacketsSent, res.DurationMS)
	}
}

func TestDecodeEventsSkipsTruncatedTail(t *testing.T) {
	// A killed helper can leave the last line half-written.
	input := fixture + `{"v":1,"event":"host","ip":"192.168.1`
	res, err := decodeEvents(strings.NewReader(input))
	if err != nil {
		t.Fatalf("truncated tail must not fail the decode: %v", err)
	}
	if len(res.Hosts) != 2 {
		t.Fatalf("hosts = %d, want the two complete ones", len(res.Hosts))
	}
}

func TestDecodeEventsRejectsWrongProtocolVersion(t *testing.T) {
	_, err := decodeEvents(strings.NewReader(`{"v":2,"event":"hello"}`))
	if err == nil || !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("err = %v, want a protocol version complaint", err)
	}
}

func TestDecodeEventsMapsPermissionError(t *testing.T) {
	_, err := decodeEvents(strings.NewReader(
		`{"v":1,"event":"error","code":"perm","message":"raw socket: operation not permitted"}`))
	if !errors.Is(err, ErrPermission) {
		t.Fatalf("err = %v, want ErrPermission", err)
	}
}

func TestBinaryPathHonoursOverride(t *testing.T) {
	t.Setenv("JSSCAN_NETPROBE", "/tmp/definitely-not-netprobe")
	got, err := binaryPath()
	if err != nil {
		t.Fatal(err)
	}
	if got != "/tmp/definitely-not-netprobe" {
		t.Fatalf("binaryPath = %q, want the override", got)
	}
}

func TestProbeReportsMissingHelper(t *testing.T) {
	t.Setenv("JSSCAN_NETPROBE", filepath.Join(t.TempDir(), "absent"))
	_, err := Probe(context.Background(), Options{Iface: "eth0", CIDR: "192.168.1.0/24"})
	if !errors.Is(err, ErrHelperMissing) {
		t.Fatalf("err = %v, want ErrHelperMissing", err)
	}
}

// The end-to-end path runs a shell script standing in for the Rust helper, so
// the exec plumbing is exercised without a raw socket or root.
func TestProbeRunsHelper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake helper is a shell script; the exec path is covered on Unix")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "netprobe")
	script := "#!/bin/sh\ncat <<'JSON'\n" + fixture + "JSON\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JSSCAN_NETPROBE", path)

	res, err := Probe(context.Background(), Options{Iface: "eth0", CIDR: "192.168.1.0/24", PassiveMS: 30000})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(res.Hosts) != 2 {
		t.Fatalf("hosts = %d, want 2", len(res.Hosts))
	}
}

func TestProbeSurfacesCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake helper is a shell script; cancellation is covered on Unix")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "netprobe")
	script := "#!/bin/sh\nprintf '%s\\n' '{\"v\":1,\"event\":\"hello\"}'\nsleep 30\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JSSCAN_NETPROBE", path)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Probe(ctx, Options{Iface: "eth0", CIDR: "192.168.1.0/24"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("cancellation took %s; the process group was not killed", elapsed)
	}
}

func TestDecodeEventsMergesServiceCertificateAndIdentity(t *testing.T) {
	input := `{"v":1,"event":"host","ip":"192.168.1.10","identity":["mdns:model=Printer 9000"]}
{"v":1,"event":"host","ip":"192.168.1.10","identity":["mdns:model=Printer 9000","dhcp:vendor_class=MSFT 5.0"]}
{"v":1,"event":"port","ip":"192.168.1.10","port":443,"state":"open","ttl":64}
{"v":1,"event":"port","ip":"192.168.1.10","port":443,"state":"open","service":"tls","product":"Wazuh","product_version":"4.7","detail":"CN=wazuh","method":"app-probe","tls_subject":"CN=wazuh","tls_issuer":"CN=lab","tls_not_after":"2026-11-04T00:00:00Z"}
{"v":1,"event":"done","packets_sent":2,"duration_ms":10}
`
	res, err := decodeEvents(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hosts) != 1 || len(res.Hosts[0].Ports) != 1 {
		t.Fatalf("hosts/ports = %d/%d, want 1/1", len(res.Hosts), len(res.Hosts[0].Ports))
	}
	port := res.Hosts[0].Ports[0]
	if port.Service != "tls" || port.Product != "Wazuh" || port.Version != "4.7" {
		t.Errorf("service fields = %+v", port)
	}
	if port.TLSSubject != "CN=wazuh" || port.TLSIssuer != "CN=lab" || port.TLSNoteAfter != "2026-11-04T00:00:00Z" {
		t.Errorf("TLS fields = %+v", port)
	}
	if got := strings.Join(res.Hosts[0].Identity, ","); got != "mdns:model=Printer 9000,dhcp:vendor_class=MSFT 5.0" {
		t.Errorf("identity = %q", got)
	}
}

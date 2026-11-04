package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"jsscan/internal/netvapt"
)

func postJSON(t *testing.T, url, body string) (int, string) {
	t.Helper()
	res, err := http.Post(url, "application/json", bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

// The scope gate is the security boundary of this tool: a run must be refused
// before any packet exists, and the refusal must say why.
func TestNetvaptRejectsPublicCIDR(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	code, body := postJSON(t, srv.URL+"/api/m/netvapt/runs", `{"cidr":"8.8.8.0/24","iface":"eth0"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body %s)", code, body)
	}
	if !strings.Contains(body, "private") {
		t.Errorf("body = %s, want it to name the private-range rule", body)
	}
}

func TestNetvaptRejectsOversizedCIDR(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	code, body := postJSON(t, srv.URL+"/api/m/netvapt/runs", `{"cidr":"10.0.0.0/8","iface":"eth0"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body %s)", code, body)
	}
	if !strings.Contains(body, "prefix") {
		t.Errorf("body = %s, want it to name the prefix bound", body)
	}
}

// A network this host is not attached to is not a network it may enumerate.
func TestNetvaptRejectsCIDRNotOnInterface(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	code, body := postJSON(t, srv.URL+"/api/m/netvapt/runs", `{"cidr":"192.168.1.0/24","iface":"definitely-not-an-iface"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body %s)", code, body)
	}
	if !strings.Contains(body, "interface") {
		t.Errorf("body = %s, want it to name the interface", body)
	}
}

// A network behind the gateway is scannable only when the operator says so. The
// explicit flag is the gate: without it the request is refused with an
// instruction, with it the run is accepted and marked routed.
func TestNetvaptRoutedBypassesAttachment(t *testing.T) {
	ifaces := netvapt.Interfaces()
	if len(ifaces) == 0 {
		t.Skip("no interfaces on this host")
	}
	srv := testServer(t)
	defer srv.Close()

	body := fmt.Sprintf(`{"cidr":"192.168.77.0/24","iface":%q,"routed":true}`, ifaces[0].Name)
	code, resp := postJSON(t, srv.URL+"/api/m/netvapt/runs", body)
	if code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (body %s)", code, resp)
	}
}

func TestNetvaptRoutedStillNeedsARealInterface(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	code, resp := postJSON(t, srv.URL+"/api/m/netvapt/runs",
		`{"cidr":"192.168.77.0/24","iface":"definitely-not-an-iface","routed":true}`)
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body %s)", code, resp)
	}
}

func TestNetvaptRejectsBadPorts(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	code, body := postJSON(t, srv.URL+"/api/m/netvapt/runs", `{"cidr":"192.168.1.0/24","iface":"eth0","ports":[70000]}`)
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body %s)", code, body)
	}
}

func TestNetvaptInterfacesEndpoint(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	res, err := http.Get(srv.URL + "/api/m/netvapt/interfaces")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	if !strings.Contains(string(body), `"interfaces"`) {
		t.Errorf("body = %s", body)
	}
}

func TestNetvaptDeleteMissingRun(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodDelete, srv.URL+"/api/m/netvapt/runs/nope", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", res.StatusCode)
	}
}

func TestNetvaptStopMissingRun(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	code, body := postJSON(t, srv.URL+"/api/m/netvapt/runs/nope/stop", "")
	if code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body %s)", code, body)
	}
}

// Two sweeps that overlap would double the packet rate, so the claim compares
// the prefixes rather than their spelling.
func TestBeginNetRunRejectsOverlap(t *testing.T) {
	s := &server{}
	wide := netip.MustParsePrefix("192.168.1.0/24")
	narrow := netip.MustParsePrefix("192.168.1.5/32")
	other := netip.MustParsePrefix("192.168.2.0/24")

	if conflict, ok := s.beginNetRun("wide", wide); !ok || conflict != "" {
		t.Fatalf("first claim = %q, %v; want empty, true", conflict, ok)
	}
	if conflict, ok := s.beginNetRun("narrow", narrow); ok || conflict != "wide" {
		t.Fatalf("overlap = %q, %v; want wide, false", conflict, ok)
	}
	if _, ok := s.beginNetRun("other", other); !ok {
		t.Fatal("a disjoint segment must be claimable")
	}
	s.endNetRun("wide")
	if _, ok := s.beginNetRun("narrow", narrow); !ok {
		t.Fatal("the released claim must stop conflicting")
	}
}

func TestWaitNetRunTimesOutWhileClaimed(t *testing.T) {
	s := &server{}
	prefix := netip.MustParsePrefix("192.168.1.0/24")
	if _, ok := s.beginNetRun("wait-unit", prefix); !ok {
		t.Fatal("claim failed")
	}
	if s.waitNetRun("wait-unit", 50*time.Millisecond) {
		t.Fatal("a claimed run must not read as stopped")
	}
	s.endNetRun("wait-unit")
	if !s.waitNetRun("wait-unit", 50*time.Millisecond) {
		t.Fatal("a released run must read as stopped")
	}
}

func TestNetvaptRunMissing(t *testing.T) {
	srv := testServer(t)
	defer srv.Close()

	res, err := http.Get(srv.URL + "/api/m/netvapt/runs/nope")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", res.StatusCode)
	}
}

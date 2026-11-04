package platform

import (
	"strings"
	"testing"
	"time"
)

// A net run is not a scan: these tables carry no scan_id, so this test also
// proves the two lifecycles stay separate while the delete cascade stays
// scoped to one run.
func TestNetRunRoundTripAndCascade(t *testing.T) {
	st := openDeleteTestStore(t)

	for _, id := range []string{"run-a", "run-b"} {
		if err := st.CreateNetRun(NetRun{
			ID:        id,
			CIDR:      "192.168.1.0/24",
			Iface:     "eth0",
			Status:    "queued",
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
	}

	run, err := st.GetNetRun("run-a")
	if err != nil {
		t.Fatalf("GetNetRun: %v", err)
	}
	if run.CIDR != "192.168.1.0/24" || run.Iface != "eth0" || run.Status != "queued" {
		t.Fatalf("round trip = %+v", run)
	}

	for _, id := range []string{"run-a", "run-b"} {
		for _, h := range []NetHost{
			{RunID: id, IP: "192.168.1.10", MAC: "02:00:00:00:00:0a", Vendor: "Example", OSHint: "Linux/Unix", TTL: 64, Sources: "passive-arp,mdns", Identity: "mdns:model=Printer 9000"},
			{RunID: id, IP: "192.168.1.9", MAC: "02:00:00:00:00:09", Sources: "passive-arp"},
		} {
			if err := st.AddNetHost(h); err != nil {
				t.Fatalf("AddNetHost: %v", err)
			}
		}
		for _, p := range []NetPort{
			{RunID: id, IP: "192.168.1.10", Port: 443, Proto: "tcp", State: "open", Service: "tls", Product: "Wazuh", Version: "4.7", Extrainfo: "CN=wazuh", CPE: "cpe:/a:wazuh:wazuh", Tunnel: "ssl", Method: "app-probe", TLSSubject: "CN=wazuh", TLSIssuer: "CN=lab", TLSNoteAfter: "2026-11-04T00:00:00Z"},
			{RunID: id, IP: "192.168.1.10", Port: 22, State: "closed"},
			{RunID: id, IP: "192.168.1.9", Port: 80, State: "open"},
		} {
			if err := st.AddNetPort(p); err != nil {
				t.Fatalf("AddNetPort: %v", err)
			}
		}
	}

	hosts, err := st.NetHosts("run-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 {
		t.Fatalf("hosts = %d, want 2", len(hosts))
	}
	if hosts[0].IP != "192.168.1.10" || hosts[1].IP != "192.168.1.9" {
		t.Errorf("ordering = %s, %s (ordered by ip text)", hosts[0].IP, hosts[1].IP)
	}

	ports, err := st.NetPorts("run-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 3 {
		t.Fatalf("ports = %d, want 3", len(ports))
	}
	var tlsPort *NetPort
	for i := range ports {
		if ports[i].IP == "192.168.1.10" && ports[i].Port == 443 {
			tlsPort = &ports[i]
		}
	}
	if tlsPort == nil {
		t.Fatal("the 443 row is missing")
	}
	if tlsPort.Service != "tls" || tlsPort.Product != "Wazuh" || tlsPort.Version != "4.7" {
		t.Errorf("service fields = %+v", tlsPort)
	}
	if tlsPort.CPE != "cpe:/a:wazuh:wazuh" || tlsPort.Tunnel != "ssl" || tlsPort.Method != "app-probe" {
		t.Errorf("structured fields = %+v", tlsPort)
	}
	if tlsPort.TLSSubject != "CN=wazuh" || tlsPort.TLSIssuer != "CN=lab" || tlsPort.TLSNoteAfter != "2026-11-04T00:00:00Z" {
		t.Errorf("TLS fields = %+v", tlsPort)
	}
	if hosts[0].Identity != "mdns:model=Printer 9000" {
		t.Errorf("identity = %q", hosts[0].Identity)
	}

	if err := st.SetNetRunCounts("run-a", 2, 300, 7250); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNetRunStatus("run-a", "done", ""); err != nil {
		t.Fatal(err)
	}
	run, err = st.GetNetRun("run-a")
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "done" || run.HostCount != 2 || run.PacketsSent != 300 {
		t.Errorf("after finish = %+v", run)
	}
	if run.DurationMS != 7250 {
		t.Errorf("duration = %d, want 7250 (the helper's own runtime must survive the round trip)", run.DurationMS)
	}
	if run.FinishedAt.IsZero() {
		t.Error("terminal status must stamp finished_at")
	}

	runs, err := st.ListNetRuns(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 {
		t.Fatalf("runs = %d, want 2", len(runs))
	}

	if err := st.DeleteNetRun("run-a"); err != nil {
		t.Fatalf("DeleteNetRun: %v", err)
	}
	if _, err := st.GetNetRun("run-a"); err == nil {
		t.Fatal("run row survived the delete")
	}
	for _, table := range []string{"net_hosts", "net_ports"} {
		var gone int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE run_id=?`, "run-a").Scan(&gone); err != nil {
			t.Fatal(err)
		}
		if gone != 0 {
			t.Errorf("%s: %d rows survived the delete", table, gone)
		}
		var kept int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE run_id=?`, "run-b").Scan(&kept); err != nil {
			t.Fatal(err)
		}
		if table == "net_hosts" && kept != 2 {
			t.Errorf("%s: surviving run has %d rows, want 2 (delete was not scoped)", table, kept)
		}
		if table == "net_ports" && kept != 3 {
			t.Errorf("%s: surviving run has %d rows, want 3 (delete was not scoped)", table, kept)
		}
	}
	if err := st.DeleteNetRun("run-a"); err == nil {
		t.Fatal("deleting a missing run must report not found")
	}
}

func TestRecoverInterruptedNetRuns(t *testing.T) {
	st := openDeleteTestStore(t)
	for _, tc := range []struct{ id, status string }{
		{"r1", "running"},
		{"r2", "queued"},
		{"r3", "done"},
	} {
		if err := st.CreateNetRun(NetRun{
			ID:        tc.id,
			CIDR:      "10.0.0.0/30",
			Iface:     "eth0",
			Status:    "queued",
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("create %s: %v", tc.id, err)
		}
		if err := st.SetNetRunStatus(tc.id, tc.status, ""); err != nil {
			t.Fatalf("status %s: %v", tc.id, err)
		}
	}

	n, err := st.RecoverInterruptedNetRuns()
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("recovered = %d, want 2", n)
	}
	run, err := st.GetNetRun("r1")
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "cancelled" || !strings.Contains(run.Err, "server restart") || run.FinishedAt.IsZero() {
		t.Errorf("r1 after recovery = %+v", run)
	}
	done, err := st.GetNetRun("r3")
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != "done" {
		t.Errorf("a finished run was touched: %+v", done)
	}
	if again, err := st.RecoverInterruptedNetRuns(); err != nil || again != 0 {
		t.Errorf("second pass = %d, %v; want 0, nil", again, err)
	}
}

// The net_* tables must never gain a scan_id: if they did, DeleteScan's
// schema-derived coverage test would start demanding they join the cascade.
func TestNetTablesAreNotScanScoped(t *testing.T) {
	st := openDeleteTestStore(t)
	for _, name := range []string{"net_runs", "net_hosts", "net_ports"} {
		var cols int
		if err := st.db.QueryRow(
			`SELECT COUNT(*) FROM sqlite_master m JOIN pragma_table_info(m.name) p
			 WHERE m.type='table' AND m.name=? AND p.name='scan_id'`, name).Scan(&cols); err != nil {
			t.Fatal(err)
		}
		if cols != 0 {
			t.Errorf("%s has a scan_id column; it must stay run-scoped", name)
		}
	}
}

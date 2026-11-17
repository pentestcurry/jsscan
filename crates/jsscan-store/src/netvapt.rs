//! LAN discovery runs: `net_runs`, `net_hosts`, `net_ports`.
//!
//! Ported from `internal/platform/store_netvapt.go`. A net run is deliberately not a
//! scan — no stage pipeline, no `scan_id` — so nothing in the scan tables can mistake it
//! for one, and the scan delete cascade cannot reach it. The tables are keyed by
//! `run_id`, which is why this module carries its own cascade.

use anyhow::{anyhow, Result};
use jsscan_core::timeutil::now_rfc3339_nano;
use rusqlite::OptionalExtension;

use crate::store::Store;
use crate::text::read_text;

/// One discovery run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRun {
    pub id: String,
    pub cidr: String,
    pub iface: String,
    /// Which scanner produced the run: `netprobe` (built-in), `nmap` or `rustscan`.
    pub engine: String,
    /// `probe` (the default service-port set) or `full` (all 65535 TCP ports).
    pub profile: String,
    /// The VAPT engagement this run belongs to; empty for an ad-hoc run.
    pub engagement_id: String,
    /// The targets sat behind the gateway rather than on the interface's segment:
    /// discovered by SYN, with no MAC available.
    pub routed: bool,
    pub status: String,
    pub error: String,
    pub host_count: i64,
    pub packets_sent: i64,
    /// The helper's own probe time, excluding queue time and the reverse-DNS pass.
    pub duration_ms: i64,
    pub created_at: String,
    pub finished_at: String,
}

impl NetRun {
    /// A queued run for `cidr` on `iface`.
    pub fn queued(
        id: &str,
        cidr: &str,
        iface: &str,
        routed: bool,
        engine: &str,
        profile: &str,
    ) -> Self {
        Self {
            id: id.to_string(),
            cidr: cidr.to_string(),
            iface: iface.to_string(),
            engine: engine.to_string(),
            profile: profile.to_string(),
            engagement_id: String::new(),
            routed,
            status: "queued".to_string(),
            error: String::new(),
            host_count: 0,
            packets_sent: 0,
            duration_ms: 0,
            created_at: now_rfc3339_nano(),
            finished_at: String::new(),
        }
    }
}

/// One discovered device, with the evidence that found it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetHost {
    pub run_id: String,
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub hostnames: String,
    pub os_hint: String,
    pub ttl: i64,
    pub sources: String,
    /// Self-description facts (`source:key=value`, comma-separated) from DHCP,
    /// mDNS and SSDP. Facts the device published, never our inference.
    pub identity: String,
    /// The operator marked this device out of scope. It stays in the table as
    /// evidence, but "scan in-scope" and "select all" skip it.
    pub excluded: bool,
}

/// One TCP answer for a device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetPort {
    pub run_id: String,
    pub ip: String,
    pub port: i64,
    /// `tcp` or `udp`; older rows migrate to `tcp`.
    pub proto: String,
    pub state: String,
    /// Canonical service name from the version pass (`nginx`, `microsoft-ds`).
    pub service: String,
    pub product: String,
    pub version: String,
    pub extrainfo: String,
    /// CPE identifiers joined with commas, as nmap reports them.
    pub cpe: String,
    pub tunnel: String,
    pub method: String,
    pub tls_subject: String,
    pub tls_issuer: String,
    pub tls_not_after: String,
}

/// Whether `status` ends a run. Mirrors the scan lifecycle's terminal set, kept local so
/// the two lifecycles stay separate.
pub fn net_run_status_terminal(status: &str) -> bool {
    matches!(status, "done" | "error" | "cancelled")
}

impl Store {
    /// Insert a queued run.
    pub fn create_net_run(&self, run: &NetRun) -> Result<()> {
        let conn = self.db();
        conn.execute(
            "INSERT INTO net_runs
               (id, cidr, iface, engine, profile, routed, status, error, host_count,
                packets_sent, created_at, finished_at, engagement_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '', ?8, ?9, ?10, '', ?11)",
            rusqlite::params![
                run.id,
                run.cidr,
                run.iface,
                run.engine,
                run.profile,
                if run.routed { 1 } else { 0 },
                run.status,
                run.host_count,
                run.packets_sent,
                run.created_at,
                run.engagement_id,
            ],
        )?;
        Ok(())
    }

    /// Move a run to `status`. A terminal status stamps `finished_at`; reopening clears it.
    pub fn set_net_run_status(&self, id: &str, status: &str, error: &str) -> Result<()> {
        let finished = if net_run_status_terminal(status) {
            now_rfc3339_nano()
        } else {
            String::new()
        };
        let conn = self.db();
        conn.execute(
            "UPDATE net_runs SET status=?1, error=?2, finished_at=?3 WHERE id=?4",
            rusqlite::params![status, error, finished, id],
        )?;
        Ok(())
    }

    /// Record the outcome counters at the end of a run.
    pub fn set_net_run_counts(
        &self,
        id: &str,
        hosts: i64,
        packets: i64,
        duration_ms: i64,
    ) -> Result<()> {
        let conn = self.db();
        conn.execute(
            "UPDATE net_runs SET host_count=?1, packets_sent=?2, duration_ms=?3 WHERE id=?4",
            rusqlite::params![hosts, packets, duration_ms, id],
        )?;
        Ok(())
    }

    /// Startup recovery: the worker lives in the server process, so a restart
    /// leaves a `queued`/`running` row with nothing behind it — a run that would
    /// claim its segment forever. Mark it cancelled and say why.
    pub fn recover_interrupted_net_runs(&self) -> Result<usize> {
        let changed = self.db().execute(
            "UPDATE net_runs
             SET status='cancelled',
                 error='interrupted by server restart; start a new run',
                 finished_at=?1
             WHERE status IN ('queued','running')",
            rusqlite::params![now_rfc3339_nano()],
        )?;
        Ok(changed)
    }

    /// One run, or `None` when it does not exist.
    pub fn get_net_run(&self, id: &str) -> Result<Option<NetRun>> {
        let conn = self.read_db();
        let row = conn
            .query_row(
                "SELECT id, cidr, iface, engine, profile, routed, status, error, host_count,
                        packets_sent, duration_ms, created_at, finished_at, engagement_id
                 FROM net_runs WHERE id=?1",
                [id],
                |row| {
                    Ok(NetRun {
                        id: read_text(row, 0)?,
                        cidr: read_text(row, 1)?,
                        iface: read_text(row, 2)?,
                        engine: read_text(row, 3)?,
                        profile: read_text(row, 4)?,
                        routed: row.get::<_, i64>(5)? != 0,
                        status: read_text(row, 6)?,
                        error: read_text(row, 7)?,
                        host_count: row.get(8)?,
                        packets_sent: row.get(9)?,
                        duration_ms: row.get(10)?,
                        created_at: read_text(row, 11)?,
                        finished_at: read_text(row, 12)?,
                        engagement_id: read_text(row, 13)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Runs newest first. Go clamps to 50 by default and 200 at most.
    pub fn list_net_runs(&self, limit: usize) -> Result<Vec<NetRun>> {
        let limit = if limit == 0 || limit > 200 { 50 } else { limit };
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT id, cidr, iface, engine, profile, routed, status, error, host_count,
                    packets_sent, duration_ms, created_at, finished_at, engagement_id
             FROM net_runs ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            Ok(NetRun {
                id: read_text(row, 0)?,
                cidr: read_text(row, 1)?,
                iface: read_text(row, 2)?,
                engine: read_text(row, 3)?,
                profile: read_text(row, 4)?,
                routed: row.get::<_, i64>(5)? != 0,
                status: read_text(row, 6)?,
                error: read_text(row, 7)?,
                host_count: row.get(8)?,
                packets_sent: row.get(9)?,
                duration_ms: row.get(10)?,
                created_at: read_text(row, 11)?,
                finished_at: read_text(row, 12)?,
                engagement_id: read_text(row, 13)?,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// The runs that belong to one engagement, newest first.
    pub fn net_runs_for_engagement(&self, engagement_id: &str) -> Result<Vec<NetRun>> {
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT id, cidr, iface, engine, profile, routed, status, error, host_count,
                    packets_sent, duration_ms, created_at, finished_at, engagement_id
             FROM net_runs WHERE engagement_id=?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([engagement_id], |row| {
            Ok(NetRun {
                id: read_text(row, 0)?,
                cidr: read_text(row, 1)?,
                iface: read_text(row, 2)?,
                engine: read_text(row, 3)?,
                profile: read_text(row, 4)?,
                routed: row.get::<_, i64>(5)? != 0,
                status: read_text(row, 6)?,
                error: read_text(row, 7)?,
                host_count: row.get(8)?,
                packets_sent: row.get(9)?,
                duration_ms: row.get(10)?,
                created_at: read_text(row, 11)?,
                finished_at: read_text(row, 12)?,
                engagement_id: read_text(row, 13)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Attach a run to an engagement (or detach it with an empty id).
    pub fn set_net_run_engagement(&self, run_id: &str, engagement_id: &str) -> Result<()> {
        self.db().execute(
            "UPDATE net_runs SET engagement_id=?1 WHERE id=?2",
            rusqlite::params![engagement_id, run_id],
        )?;
        Ok(())
    }

    /// Upsert one device row.
    pub fn add_net_host(&self, host: &NetHost) -> Result<()> {
        let conn = self.db();
        conn.execute(
            "INSERT INTO net_hosts
               (run_id, ip, mac, vendor, hostnames, os_hint, ttl, sources, identity, excluded)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(run_id, ip) DO UPDATE SET
               mac=excluded.mac, vendor=excluded.vendor, hostnames=excluded.hostnames,
               os_hint=excluded.os_hint, ttl=excluded.ttl, sources=excluded.sources,
               identity=excluded.identity,
               excluded=(net_hosts.excluded OR excluded.excluded)",
            rusqlite::params![
                host.run_id,
                host.ip,
                host.mac,
                host.vendor,
                host.hostnames,
                host.os_hint,
                host.ttl,
                host.sources,
                host.identity,
                if host.excluded { 1 } else { 0 },
            ],
        )?;
        Ok(())
    }

    /// Upsert one port row.
    pub fn add_net_port(&self, port: &NetPort) -> Result<()> {
        let conn = self.db();
        conn.execute(
            "INSERT INTO net_ports
               (run_id, ip, port, proto, state, service, product, version, extrainfo, cpe,
                tunnel, method, tls_subject, tls_issuer, tls_not_after)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(run_id, ip, port, proto) DO UPDATE SET
               proto=excluded.proto,
               state=excluded.state, service=excluded.service,
               product=excluded.product, version=excluded.version,
               extrainfo=excluded.extrainfo, cpe=excluded.cpe,
               tunnel=excluded.tunnel, method=excluded.method,
               tls_subject=excluded.tls_subject,
               tls_issuer=excluded.tls_issuer, tls_not_after=excluded.tls_not_after",
            rusqlite::params![
                port.run_id,
                port.ip,
                port.port,
                if port.proto.is_empty() {
                    "tcp"
                } else {
                    port.proto.as_str()
                },
                port.state,
                port.service,
                port.product,
                port.version,
                port.extrainfo,
                port.cpe,
                port.tunnel,
                port.method,
                port.tls_subject,
                port.tls_issuer,
                port.tls_not_after,
            ],
        )?;
        Ok(())
    }

    /// A run's devices, ordered by address (SQLite compares the text form, as Go does).
    pub fn net_hosts(&self, run_id: &str) -> Result<Vec<NetHost>> {
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT run_id, ip, mac, vendor, hostnames, os_hint, ttl, sources, identity, excluded
             FROM net_hosts WHERE run_id=?1 ORDER BY ip",
        )?;
        let rows = stmt.query_map([run_id], |row| {
            Ok(NetHost {
                run_id: read_text(row, 0)?,
                ip: read_text(row, 1)?,
                mac: read_text(row, 2)?,
                vendor: read_text(row, 3)?,
                hostnames: read_text(row, 4)?,
                os_hint: read_text(row, 5)?,
                ttl: row.get(6)?,
                sources: read_text(row, 7)?,
                identity: read_text(row, 8)?,
                excluded: row.get::<_, i64>(9)? != 0,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Every port row of a run.
    pub fn net_ports(&self, run_id: &str) -> Result<Vec<NetPort>> {
        let conn = self.read_db();
        let mut stmt = conn.prepare(
            "SELECT run_id, ip, port, proto, state, service, product, version, extrainfo, cpe,
                    tunnel, method, tls_subject, tls_issuer, tls_not_after
             FROM net_ports WHERE run_id=?1 ORDER BY ip, port",
        )?;
        let rows = stmt.query_map([run_id], |row| {
            Ok(NetPort {
                run_id: read_text(row, 0)?,
                ip: read_text(row, 1)?,
                port: row.get(2)?,
                proto: read_text(row, 3)?,
                state: read_text(row, 4)?,
                service: read_text(row, 5)?,
                product: read_text(row, 6)?,
                version: read_text(row, 7)?,
                extrainfo: read_text(row, 8)?,
                cpe: read_text(row, 9)?,
                tunnel: read_text(row, 10)?,
                method: read_text(row, 11)?,
                tls_subject: read_text(row, 12)?,
                tls_issuer: read_text(row, 13)?,
                tls_not_after: read_text(row, 14)?,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Mark devices in scope or out of scope. Returns how many rows changed.
    /// Excluding a host is not a delete: the row stays as evidence.
    pub fn set_net_hosts_excluded(
        &self,
        run_id: &str,
        ips: &[String],
        excluded: bool,
    ) -> Result<usize> {
        let mut conn = self.db();
        let tx = conn.transaction()?;
        let mut changed = 0;
        for ip in ips {
            changed += tx.execute(
                "UPDATE net_hosts SET excluded=?1 WHERE run_id=?2 AND ip=?3",
                rusqlite::params![if excluded { 1 } else { 0 }, run_id, ip],
            )?;
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Remove a run and its devices in one transaction.
    pub fn delete_net_run(&self, id: &str) -> Result<()> {
        let mut conn = self.db();
        let exists: Option<i64> = conn
            .query_row("SELECT 1 FROM net_runs WHERE id=?1", [id], |row| row.get(0))
            .optional()?;
        if exists.is_none() {
            return Err(anyhow!("net run not found"));
        }

        let tx = conn.transaction()?;
        for table in ["net_ports", "net_hosts"] {
            tx.execute(&format!("DELETE FROM {table} WHERE run_id=?1"), [id])?;
        }
        tx.execute("DELETE FROM net_runs WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn open(dir: &TestDir) -> Store {
        Store::open(dir.db_path()).expect("open")
    }

    #[test]
    fn a_run_round_trips_with_its_devices_and_ports() {
        let dir = TestDir::new();
        let store = open(&dir);

        let run = NetRun::queued("r1", "192.168.1.0/24", "eth0", false, "netprobe", "probe");
        store.create_net_run(&run).expect("create");
        store.set_net_run_status("r1", "done", "").expect("status");
        store
            .set_net_run_counts("r1", 1, 2841, 61234)
            .expect("counts");

        store
            .add_net_host(&NetHost {
                run_id: "r1".into(),
                ip: "192.168.1.7".into(),
                mac: "aa:bb:cc:dd:ee:ff".into(),
                vendor: "Acme".into(),
                hostnames: "nas.local".into(),
                os_hint: "Linux".into(),
                ttl: 64,
                sources: "passive-arp,mdns".into(),
                identity: "dhcp vendor_class=MSFT 5.0,dhcp client_id=01aabb".into(),
                excluded: true,
            })
            .expect("host");
        // A second event for the same address must update the row, not add one.
        store
            .add_net_host(&NetHost {
                run_id: "r1".into(),
                ip: "192.168.1.7".into(),
                hostnames: "nas.local,nas".into(),
                identity: "dhcp vendor_class=MSFT 5.0,dhcp client_id=01aabb".into(),
                ..NetHost::default()
            })
            .expect("host upsert");
        store
            .add_net_port(&NetPort {
                run_id: "r1".into(),
                ip: "192.168.1.7".into(),
                port: 443,
                state: "open".into(),
                service: "nginx 1.24".into(),
                ..NetPort::default()
            })
            .expect("port");

        let loaded = store.get_net_run("r1").expect("get").expect("found");
        assert_eq!(loaded.status, "done");
        assert!(!loaded.routed, "on-link mode keeps the ARP path");
        assert_eq!(loaded.duration_ms, 61234);
        assert!(
            !loaded.finished_at.is_empty(),
            "a terminal status stamps it"
        );

        let hosts = store.net_hosts("r1").expect("hosts");
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].hostnames, "nas.local,nas");
        assert_eq!(
            hosts[0].identity, "dhcp vendor_class=MSFT 5.0,dhcp client_id=01aabb",
            "self-description facts survive the upsert"
        );
        assert!(
            hosts[0].excluded,
            "scope survives the upsert from a later event"
        );
        assert_eq!(
            store
                .set_net_hosts_excluded("r1", &["192.168.1.7".to_string()], false)
                .expect("scope"),
            1
        );
        assert!(!store.net_hosts("r1").expect("hosts")[0].excluded);

        let ports = store.net_ports("r1").expect("ports");
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].port, 443);
        assert_eq!(ports[0].proto, "tcp");
        assert_eq!(ports[0].service, "nginx 1.24");
    }

    #[test]
    fn tcp_and_udp_on_the_same_port_number_are_two_rows() {
        let dir = TestDir::new();
        let store = open(&dir);
        let run = NetRun::queued("r1", "10.0.0.0/30", "eth0", false, "nmap", "full");
        store.create_net_run(&run).expect("create");
        for (proto, state, service) in [
            ("tcp", "open", "domain"),
            ("udp", "open|filtered", "domain"),
        ] {
            store
                .add_net_port(&NetPort {
                    run_id: "r1".into(),
                    ip: "10.0.0.5".into(),
                    port: 53,
                    proto: proto.into(),
                    state: state.into(),
                    service: service.into(),
                    ..NetPort::default()
                })
                .expect("port");
        }
        let ports = store.net_ports("r1").expect("ports");
        assert_eq!(ports.len(), 2, "the protocol is part of the key: {ports:?}");
        let udp = ports
            .iter()
            .find(|port| port.proto == "udp")
            .expect("udp row");
        assert_eq!(udp.state, "open|filtered");
    }

    #[test]
    fn reopening_a_run_clears_the_finish_stamp() {
        let dir = TestDir::new();
        let store = open(&dir);
        store
            .create_net_run(&NetRun::queued(
                "r1",
                "10.0.0.0/30",
                "eth0",
                true,
                "netprobe",
                "probe",
            ))
            .expect("create");
        store
            .set_net_run_status("r1", "error", "boom")
            .expect("error");
        store
            .set_net_run_status("r1", "running", "")
            .expect("reopen");
        let run = store.get_net_run("r1").expect("get").expect("found");
        assert_eq!(run.status, "running");
        assert!(run.finished_at.is_empty());
    }

    #[test]
    fn deleting_one_run_leaves_the_other_and_its_rows() {
        let dir = TestDir::new();
        let store = open(&dir);
        for id in ["r1", "r2"] {
            store
                .create_net_run(&NetRun::queued(
                    id,
                    "10.0.0.0/30",
                    "eth0",
                    false,
                    "netprobe",
                    "probe",
                ))
                .expect("create");
            store
                .add_net_host(&NetHost {
                    run_id: id.into(),
                    ip: "10.0.0.1".into(),
                    ..NetHost::default()
                })
                .expect("host");
            store
                .add_net_port(&NetPort {
                    run_id: id.into(),
                    ip: "10.0.0.1".into(),
                    port: 80,
                    state: "open".into(),
                    ..NetPort::default()
                })
                .expect("port");
        }

        store.delete_net_run("r1").expect("delete");
        assert!(store.get_net_run("r1").expect("get").is_none());
        assert!(store.net_hosts("r1").expect("hosts").is_empty());
        assert!(store.net_ports("r1").expect("ports").is_empty());

        assert_eq!(store.net_hosts("r2").expect("hosts").len(), 1);
        assert_eq!(store.net_ports("r2").expect("ports").len(), 1);

        assert!(
            store.delete_net_run("r1").is_err(),
            "a missing run is an error, not a silent no-op"
        );
    }

    #[test]
    fn a_run_interrupted_by_a_restart_is_cancelled_not_left_running() {
        let dir = TestDir::new();
        let store = open(&dir);
        for (id, status) in [("r1", "running"), ("r2", "queued"), ("r3", "done")] {
            store
                .create_net_run(&NetRun::queued(
                    id,
                    "10.0.0.0/30",
                    "eth0",
                    false,
                    "netprobe",
                    "probe",
                ))
                .expect("create");
            store.set_net_run_status(id, status, "").expect("status");
        }

        assert_eq!(store.recover_interrupted_net_runs().expect("recover"), 2);
        let r1 = store.get_net_run("r1").expect("get").expect("found");
        assert_eq!(r1.status, "cancelled");
        assert!(r1.error.contains("server restart"), "{:?}", r1.error);
        assert!(!r1.finished_at.is_empty(), "the terminal stamp is set");
        assert_eq!(
            store.get_net_run("r2").expect("get").expect("found").status,
            "cancelled"
        );
        assert_eq!(
            store.get_net_run("r3").expect("get").expect("found").status,
            "done",
            "a finished run is not touched"
        );
        assert_eq!(
            store.recover_interrupted_net_runs().expect("second pass"),
            0,
            "recovery is idempotent"
        );
    }

    #[test]
    fn terminal_statuses_are_the_three_the_helper_reports() {
        assert!(net_run_status_terminal("done"));
        assert!(net_run_status_terminal("error"));
        assert!(net_run_status_terminal("cancelled"));
        assert!(!net_run_status_terminal("running"));
        assert!(!net_run_status_terminal("queued"));
    }
}

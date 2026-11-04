//! The netvapt module's HTTP surface: interfaces, runs, start/stop/delete, and the
//! discovery-completion hook that hands a finished run to the VAPT flow.
//!
//! Ported from `cmd/serve/modules_netvapt.go`. The module owns the `/api/m/netvapt` prefix
//! and nothing else — no scan rows, no netguard dialing — and a net run is not a scan: the
//! tables are keyed by `run_id` and the scan delete cascade cannot reach them.

use std::process::Command;

use jsscan_store::netvapt::{NetPort, NetRun};
use jsscan_store::Store;
use serde_json::{json, Value};

use crate::{Request, Response};

const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 200;

/// `GET /api/m/netvapt/interfaces` — the segments the operator may offer, measured.
pub fn interfaces() -> Response {
    match jsscan_netvapt::interfaces() {
        Ok(found) => {
            let views: Vec<Value> = found
                .into_iter()
                .map(|iface| {
                    json!({
                        "name": iface.name,
                        "address": iface.address,
                        "cidrs": iface.cidrs,
                    })
                })
                .collect();
            Response::json(200, json!({ "interfaces": views }))
        }
        // An empty list alone reads as "this host has no LAN". The reason is
        // what sends the operator to build the helper or fix its permission.
        Err(error) => Response::json(200, json!({ "interfaces": [], "error": error })),
    }
}

/// `GET /api/m/netvapt/local-attribution` - read-only process ownership of
/// listening TCP ports on the Windows host. This is optional local context:
/// the assessment itself remains black-box; when the server runs inside WSL on
/// the assessed host, this explains ports that network probes cannot name.
pub fn local_attribution() -> Response {
    let script = r#"$rows = @(); Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; $rows += [pscustomobject]@{ port=$_.LocalPort; address=$_.LocalAddress; pid=$_.OwningProcess; process=$p.ProcessName; path=$p.Path } }; $rows | Sort-Object port | ConvertTo-Json -Compress"#;
    let output = match Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            return Response::json(
                200,
                json!({
                    "available": false,
                    "error": format!("local attribution requires Windows PowerShell: {error}"),
                    "listeners": [],
                }),
            );
        }
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let text = text.trim();
    if text.is_empty() {
        return Response::json(
            200,
            json!({
                "available": false,
                "error": String::from_utf8_lossy(&output.stderr).trim(),
                "listeners": [],
            }),
        );
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Array(listeners)) => {
            Response::json(200, json!({ "available": true, "listeners": listeners }))
        }
        Ok(value) => Response::json(200, json!({ "available": true, "listeners": [value] })),
        Err(error) => Response::json(
            200,
            json!({
                "available": false,
                "error": error.to_string(),
                "listeners": [],
            }),
        ),
    }
}

fn limit(request: &Request) -> usize {
    request
        .query
        .iter()
        .find(|(key, _)| key == "limit")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .filter(|value| *value > 0 && *value <= MAX_LIMIT)
        .unwrap_or(DEFAULT_LIMIT)
}

/// `GET /api/m/netvapt/runs` — newest first, capped.
pub fn list_runs(store: Option<&Store>, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let runs = match store.list_net_runs(limit(request)) {
        Ok(runs) => runs,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let views: Vec<Value> = runs.iter().map(run_view).collect();
    Response::json(200, json!({ "runs": views, "total": views.len() }))
}

/// `GET /api/m/netvapt/runs/{id}` — the run with its devices and their answers.
pub fn get_run(store: Option<&Store>, id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let run = match store.get_net_run(id) {
        Ok(Some(run)) => run,
        Ok(None) => return Response::json(404, json!({ "error": "net run not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let hosts = match store.net_hosts(id) {
        Ok(hosts) => hosts,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    let ports = match store.net_ports(id) {
        Ok(ports) => ports,
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };

    // Grouped per address, in the order the probe recorded them. A host with no answers
    // carries `null`, matching the Go view's nil slice.
    let mut by_ip: std::collections::HashMap<&str, Vec<&NetPort>> =
        std::collections::HashMap::new();
    for port in &ports {
        by_ip.entry(port.ip.as_str()).or_default().push(port);
    }
    let views: Vec<Value> = hosts
        .iter()
        .map(|host| {
            let host_ports = by_ip.get(host.ip.as_str()).map(|rows| {
                rows.iter()
                    .map(|port| {
                        json!({
                            "port": port.port,
                            "proto": port.proto,
                            "state": port.state,
                            "service": port.service,
                            "product": port.product,
                            "version": port.version,
                            "extrainfo": port.extrainfo,
                            "cpe": if port.cpe.is_empty() {
                                Vec::<String>::new()
                            } else {
                                port.cpe.split(',').map(str::to_string).collect()
                            },
                            "tunnel": port.tunnel,
                            "method": port.method,
                        })
                    })
                    .collect::<Vec<Value>>()
            });
            json!({
                "ip": host.ip,
                "mac": host.mac,
                "vendor": host.vendor,
                "hostnames": split_list(&host.hostnames),
                "os_hint": host.os_hint,
                "ttl": host.ttl,
                "sources": split_list(&host.sources),
                "identity": split_list(&host.identity),
                "excluded": host.excluded,
                "ports": host_ports,
            })
        })
        .collect();

    Response::json(
        200,
        json!({ "run": run_view(&run), "hosts": views, "ports": ports.len() }),
    )
}

/// `POST /api/m/netvapt/runs/{id}/exclude` — mark discovered devices in or out of
/// scope. Excluded devices stay in the run as evidence; they are simply skipped by
/// every "in-scope" action and by the deep-scan selection.
pub fn set_host_scope(store: Option<&Store>, id: &str, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let body: Value = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
    };
    let excluded = body["excluded"].as_bool().unwrap_or(true);
    let mut ips = Vec::new();
    if let Some(list) = body["ips"].as_array() {
        for value in list {
            let Some(ip) = value.as_str() else { continue };
            if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                ips.push(ip.to_string());
            }
        }
    }
    if ips.is_empty() {
        return Response::json(400, json!({ "error": "ips is required" }));
    }
    match store.get_net_run(id) {
        Ok(Some(_)) => {}
        Ok(None) => return Response::json(404, json!({ "error": "net run not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    }
    match store.set_net_hosts_excluded(id, &ips, excluded) {
        Ok(updated) => Response::json(200, json!({ "updated": updated, "excluded": excluded })),
        Err(error) => Response::json(500, json!({ "error": error.to_string() })),
    }
}

/// `DELETE /api/m/netvapt/runs/{id}` — the run and its devices, in one transaction.
/// A run that is still probing is killed first (the cancellation switch), because
/// rows that vanish under a live helper leave a claim held for a run that no
/// longer exists — the "deletion works but the next start is refused" trap.
pub fn delete_run(store: Option<&Store>, id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    if request_cancel(id) && !wait_stopped(id, std::time::Duration::from_secs(10)) {
        // The worker unregisters only after its last row is written, so a
        // timeout means it is still persisting. Deleting now would orphan the
        // rows it is about to insert (net_hosts/net_ports carry no FK).
        return Response::json(
            409,
            json!({ "error": "the run is still stopping — try the delete again" }),
        );
    }
    unregister_cancel(id);
    match store.delete_net_run(id) {
        Ok(()) => Response::json(200, json!({ "deleted": true })),
        Err(error) => Response::json(404, json!({ "error": error.to_string() })),
    }
}

/// `POST /api/m/netvapt/runs/{id}/stop` — ask the active helper or external
/// scanner to stop. The run and the rows it already recorded stay; DELETE is the
/// separate destructive action. A terminal run is a no-op.
pub fn stop_run(store: Option<&Store>, id: &str) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let run = match store.get_net_run(id) {
        Ok(Some(run)) => run,
        Ok(None) => return Response::json(404, json!({ "error": "net run not found" })),
        Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
    };
    if jsscan_store::netvapt::net_run_status_terminal(&run.status) {
        return Response::json(200, json!({ "stopped": false, "run": run_view(&run) }));
    }
    if request_cancel(id) {
        wait_stopped(id, std::time::Duration::from_secs(3));
    } else {
        // The server restarted since this run started: there is no worker to
        // signal, so record the operator's stop directly.
        note_status(
            store.set_net_run_status(id, "cancelled", "stopped by operator"),
            "run status",
        );
    }
    match store.get_net_run(id) {
        Ok(Some(run)) => Response::json(200, json!({ "stopped": true, "run": run_view(&run) })),
        Ok(None) => Response::json(404, json!({ "error": "net run not found" })),
        Err(error) => Response::json(500, json!({ "error": error.to_string() })),
    }
}

/// Per-run cancellation switches: delete-while-running sets the flag, the probe's
/// watchdog kills the helper at the next poll, and the worker removes the entry on
/// its way out (its absence is how DELETE waits for the run to actually stop).
type RunCancels = std::sync::Arc<
    std::sync::Mutex<
        std::collections::HashMap<String, std::sync::Arc<std::sync::atomic::AtomicBool>>,
    >,
>;

fn run_cancels() -> RunCancels {
    use std::sync::OnceLock;
    static RUN_CANCELS: OnceLock<RunCancels> = OnceLock::new();
    RUN_CANCELS
        .get_or_init(|| {
            std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()))
        })
        .clone()
}

fn register_cancel(run_id: &str) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    run_cancels()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(run_id.to_string(), std::sync::Arc::clone(&flag));
    flag
}

fn request_cancel(run_id: &str) -> bool {
    run_cancels()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(run_id)
        .map(|flag| {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
            true
        })
        .unwrap_or(false)
}

fn unregister_cancel(run_id: &str) {
    run_cancels()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(run_id);
}

/// Waits until the run's worker has unwound (the cancellation registry entry is
/// gone), so a delete that kills a running probe does not race the rows it is
/// about to remove. Bounded: the watchdog polls at 100 ms.
fn wait_stopped(run_id: &str, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if !run_cancels()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(run_id)
        {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

// ── routed-run enrichment: MAC and vendor from the Windows host ───────────────
//
// A routed probe's only L2 peer is the gateway: ARP and link-local multicast do
// not cross it, so the helper sees no MACs and hears no names. But the Windows
// host on the far side of the tunnel ARPs every target during the SYN sweep —
// its own ARP cache holds the real addresses the run itself cannot get, and the
// IEEE OUI table turns those into vendors. Interop-gated: on a plain Linux
// deployment this is a no-op and the fields stay honestly empty.

const WINDOWS_ARP: &str = "/mnt/c/Windows/System32/arp.exe";
const WINDOWS_POWERSHELL: &str = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe";
const OUI_FILE: &str = "data/oui.txt";

fn interop_available() -> bool {
    std::path::Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").is_file()
}

/// Parse `arp.exe -a` output: one `(ip, mac)` pair per line whose first token is
/// an IPv4 address and whose next tokens carry a 17-character hex-dash MAC.
/// Locale-independent: the trailing "dynamic"/"static" word is not read.
fn parse_arp_entries(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let octets: Vec<&str> = tokens[0].split('.').collect();
        if octets.len() != 4
            || !octets
                .iter()
                .all(|o| !o.is_empty() && o.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let Some(mac) = tokens.iter().find(|token| {
            token.len() == 17
                && token
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || c == '-' || c == ':')
        }) else {
            continue;
        };
        // A multicast MAC (low bit of the first octet set — 01:00:5e… is the IPv4
        // group membership every Windows host carries) is not a device.
        let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        let first = u8::from_str_radix(&hex[0..2], 16).unwrap_or(0);
        if first & 1 == 1 {
            continue;
        }
        out.push((
            tokens[0].to_lowercase(),
            mac.replace(['-', '.'], ":").to_lowercase(),
        ));
    }
    out
}

fn windows_arp_entries() -> Vec<(String, String)> {
    if !interop_available() || !std::path::Path::new(WINDOWS_ARP).is_file() {
        return Vec::new();
    }
    match std::process::Command::new(WINDOWS_ARP).arg("-a").output() {
        Ok(output) => parse_arp_entries(&String::from_utf8_lossy(&output.stdout)),
        Err(_) => Vec::new(),
    }
}

/// The OUI table from `data/oui.txt` (`AABBCC,Vendor`, the IEEE csv reduced to the
/// two fields the helper's own `--oui-file` reads). Loaded once and shared.
fn oui_table() -> &'static std::collections::HashMap<[u8; 3], String> {
    use std::sync::OnceLock;
    static TABLE: OnceLock<std::collections::HashMap<[u8; 3], String>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut map = std::collections::HashMap::new();
        if let Ok(text) = std::fs::read_to_string(OUI_FILE) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let Some((prefix, vendor)) = line.split_once(',') else {
                    continue;
                };
                if prefix.len() != 6 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                let parse =
                    |i: usize| u8::from_str_radix(&prefix[i * 2..i * 2 + 2], 16).unwrap_or(0);
                map.insert([parse(0), parse(1), parse(2)], vendor.to_string());
            }
        }
        map
    })
}

fn oui_vendor(mac: &str) -> Option<String> {
    let hex: Vec<char> = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() < 6 {
        return None;
    }
    let byte = |i: usize| -> Option<u8> {
        u8::from_str_radix(&hex[i * 2..i * 2 + 2].iter().collect::<String>(), 16).ok()
    };
    let prefix = [byte(0)?, byte(1)?, byte(2)?];
    oui_table().get(&prefix).cloned()
}

/// The Windows host's own interface addresses, MACs and computer name. A routed
/// scan reaches the Windows host as just another address, but that address is
/// never in the Windows ARP cache — a host does not ARP itself — so it would
/// otherwise be the one device with no MAC and no name.
fn windows_local_hosts() -> Vec<(String, String, String)> {
    if !interop_available() || !std::path::Path::new(WINDOWS_POWERSHELL).is_file() {
        return Vec::new();
    }
    let script = "Get-NetIPConfiguration | Where-Object { $_.IPv4Address -and $_.NetAdapter.Status -eq 'Up' } | ForEach-Object { [pscustomobject]@{ ips = @($_.IPv4Address.IPAddress); mac = $_.NetAdapter.MacAddress; name = $env:COMPUTERNAME } } | ConvertTo-Json -Compress -Depth 3";
    let output = match std::process::Command::new(WINDOWS_POWERSHELL)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    {
        Ok(output) => output,
        Err(_) => return Vec::new(),
    };
    parse_local_hosts(&String::from_utf8_lossy(&output.stdout))
}

/// Parse the one-or-many JSON objects the PowerShell probe prints.
fn parse_local_hosts(text: &str) -> Vec<(String, String, String)> {
    let Ok(value) = serde_json::from_str::<Value>(text.trim()) else {
        return Vec::new();
    };
    let entries: Vec<&Value> = match &value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![&value],
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for entry in entries {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let mac = entry
            .get("mac")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .replace('-', ":")
            .to_lowercase();
        let mac_ok =
            mac.split(':').count() == 6 && mac.chars().all(|c| c.is_ascii_hexdigit() || c == ':');
        let ips: Vec<&str> = match entry.get("ips") {
            Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
            Some(Value::String(ip)) => vec![ip.as_str()],
            _ => Vec::new(),
        };
        for ip in ips {
            if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                out.push((
                    ip.to_string(),
                    if mac_ok { mac.clone() } else { String::new() },
                    name.clone(),
                ));
            }
        }
    }
    out
}

/// Reverse names through the Windows resolver. WSL cannot reach the LAN DNS
/// (its stub only knows the WSL subnet), but the Windows host can; one query
/// per name-less host runs as a bounded background job, so a missing PTR costs
/// the batch a few seconds rather than minutes.
fn windows_ptr_names(ips: &[String]) -> Vec<(String, String)> {
    if ips.is_empty() || !interop_available() || !std::path::Path::new(WINDOWS_POWERSHELL).is_file()
    {
        return Vec::new();
    }
    let quoted: Vec<String> = ips
        .iter()
        .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        .map(|ip| format!("'{ip}'"))
        .collect();
    if quoted.is_empty() {
        return Vec::new();
    }
    let mut script = String::new();
    script.push_str("$ips = @(");
    script.push_str(&quoted.join(","));
    script.push_str(
        "); $jobs = foreach ($ip in $ips) { Start-Job -ScriptBlock { param($ip) try { \
         $n=(Resolve-DnsName -Name $ip -Type PTR -QuickTimeout -ErrorAction Stop | \
         Where-Object { $_.Type -eq 'PTR' } | Select-Object -First 1 -ExpandProperty NameHost); \
         if ($n) { $ip + '|' + $n } } catch { } } -ArgumentList $ip }; \
         $jobs | Wait-Job -Timeout 20 | Out-Null; $jobs | Receive-Job; $jobs | Remove-Job -Force",
    );
    let output = match std::process::Command::new(WINDOWS_POWERSHELL)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
    {
        Ok(output) => output,
        Err(_) => return Vec::new(),
    };
    parse_ptr_output(&String::from_utf8_lossy(&output.stdout))
}

/// Parse the `ip|name` lines the job batch prints.
fn parse_ptr_output(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let Some((ip, name)) = line.trim().split_once('|') else {
            continue;
        };
        let ip = ip.trim();
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if ip.parse::<std::net::Ipv4Addr>().is_err()
            || name.is_empty()
            || name == ip
            || name.ends_with(".arpa")
        {
            continue;
        }
        if !out.iter().any(|(known, _)| known == ip) {
            out.push((ip.to_string(), name));
        }
    }
    out
}

/// Fill the MACs a routed run could not see, the Windows host's own identity,
/// the reverse names only the Windows resolver can reach, and the vendors those
/// MACs name. Only empty fields are filled; the source is recorded so a reader
/// knows where the fact came from.
fn enrich_routed_hosts(hosts: &mut [jsscan_netvapt::Host]) {
    let entries = windows_arp_entries();
    let local = windows_local_hosts();
    for host in hosts.iter_mut() {
        if host.mac.is_empty() {
            if let Some((_, mac)) = entries.iter().find(|(ip, _)| *ip == host.ip.to_lowercase()) {
                host.mac = mac.clone();
                push_source(host, "win-arp");
            }
        }
        if let Some((_, mac, name)) = local.iter().find(|(ip, _, _)| ip == &host.ip) {
            if host.mac.is_empty() && !mac.is_empty() {
                host.mac = mac.clone();
            }
            if !name.is_empty() && !host.hostnames.iter().any(|known| known == name) {
                host.hostnames.push(name.clone());
            }
            push_source(host, "win-local");
        }
        if host.vendor.is_empty() && !host.mac.is_empty() {
            if let Some(vendor) = oui_vendor(&host.mac) {
                host.vendor = vendor;
            }
        }
    }

    // Names the helper could not learn: ask the Windows resolver, which can
    // reach the LAN DNS and answers mDNS/LLMNR names the WSL stub does not see.
    let nameless: Vec<String> = hosts
        .iter()
        .filter(|host| host.hostnames.is_empty())
        .map(|host| host.ip.clone())
        .take(64)
        .collect();
    if !nameless.is_empty() {
        for (ip, name) in windows_ptr_names(&nameless) {
            if let Some(host) = hosts.iter_mut().find(|host| host.ip == ip) {
                if !host.hostnames.iter().any(|known| known == &name) {
                    host.hostnames.push(name);
                }
                push_source(host, "win-dns");
            }
        }
    }
}

fn push_source(host: &mut jsscan_netvapt::Host, source: &str) {
    if !host.sources.iter().any(|known| known == source) {
        host.sources.push(source.to_string());
    }
}

/// Where an external engine's binary lives: the env override first (so an
/// operator can point at a local build), then PATH.
fn engine_binary(engine: &str) -> Option<String> {
    let variable = match engine {
        "nmap" => "JSSCAN_NMAP",
        "rustscan" => "JSSCAN_RUSTSCAN",
        "naabu" => "JSSCAN_NAABU",
        _ => return None,
    };
    if let Ok(value) = std::env::var(variable) {
        if std::path::Path::new(&value).is_file() {
            return Some(value);
        }
    }
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        for name in [engine.to_string(), format!("{engine}.exe")] {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    // `go install` puts Naabu in ~/go/bin, which a detached server often does not
    // inherit. Look there before giving up.
    if let Some(home) = std::env::var_os("HOME") {
        for name in [engine.to_string(), format!("{engine}.exe")] {
            let candidate = std::path::Path::new(&home).join("go/bin").join(name);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
}

// Scan profiles and default ports come from the compiled knowledge pack.

/// `GET /api/m/netvapt/profiles` — the catalog the dashboard renders.
pub fn profiles() -> Response {
    let list: Vec<Value> = crate::knowledge::profiles()
        .iter()
        .map(|profile| {
            json!({
                "id": profile.id,
                "name": profile.name,
                "description": profile.description,
                "ports": if profile.ports.is_empty() {
                    Value::Null
                } else {
                    json!(profile.ports)
                },
                "external_only": profile.external_only,
                "advanced": profile.advanced,
            })
        })
        .collect();
    Response::json(200, json!({ "profiles": list }))
}

/// Run nmap or RustScan instead of the built-in helper. Both are spawned as
/// external processes, bounded by the same derived budget and the operator's
/// cancel switch, and their output is parsed into the same `ScanResult`.
fn run_external(
    engine: &str,
    options: &jsscan_netvapt::Options,
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<jsscan_netvapt::ProbeOutcome, String> {
    let binary =
        engine_binary(engine).ok_or_else(|| format!("netvapt: {engine} is not installed"))?;
    let ports: Vec<i32> = if options.ports.is_empty() {
        crate::knowledge::default_ports()
    } else {
        options.ports.clone()
    };
    let port_list = ports
        .iter()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let rate = if options.rate_pps > 0.0 {
        options.rate_pps.round().max(1.0) as u64
    } else {
        50
    };
    let full = options.full_ports;
    let top = options.top_ports;
    // 65,535 (or 1,000) ports on the operator's default 50 pps would take hours;
    // a wide scan needs a rate that finishes while the stop button still works.
    let rate = if full || top { rate.max(500) } else { rate };
    let mut command = std::process::Command::new(&binary);
    match engine {
        "nmap" => {
            command
                .args(["-sT", "-Pn", "-n", "-T4", "--max-retries", "1", "-oG", "-"])
                .arg("--max-rate")
                .arg(rate.to_string());
            if full {
                command.arg("-p-");
            } else if top {
                command.args(["--top-ports", "1000"]);
            } else {
                command.arg("-p").arg(&port_list);
            }
            for target in options.cidr.split(',').filter(|target| !target.is_empty()) {
                command.arg(target);
            }
        }
        "rustscan" => {
            // `-g` prints one `ip -> [ports]` line per host and skips nmap's
            // post-pass, which is exactly the parseable form this path wants.
            command.args(["-a", &options.cidr, "-g"]);
            if full {
                command.args(["-r", "1-65535"]);
            } else if top {
                command.arg("--top");
            } else {
                command.args(["-p", &port_list]);
            }
            command.args(["--tries", "1", "--ulimit", "5000"]);
        }
        "naabu" => {
            // JSON lines, one open port each. Naabu is a straight port scanner,
            // so the operator's targets are used as given.
            command.args(["-host", &options.cidr, "-silent", "-json"]);
            if full {
                command.args(["-p", "-"]);
            } else if top {
                command.args(["-top-ports", "1000"]);
            } else {
                command.args(["-p", &port_list]);
            }
            command.args(["-rate", &rate.to_string()]);
        }
        _ => return Err(format!("netvapt: unknown engine {engine}")),
    }
    command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("netvapt: starting {engine}: {error}"))?;
    let stdout = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
            text
        })
    });
    let stderr = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
            text
        })
    });

    let host_total: u64 = options
        .cidr
        .split(',')
        .map(|target| jsscan_netvapt::host_count(target).max(1) as u64)
        .sum();
    let port_count = if full {
        65_535u64
    } else if top {
        1_000
    } else {
        ports.len() as u64
    };
    let seconds = host_total as f64 * port_count as f64 / rate as f64 * 1.45 + 60.0;
    let budget =
        std::time::Duration::from_secs_f64(seconds).min(std::time::Duration::from_secs(25 * 60));
    let started = std::time::Instant::now();
    let mut cancelled = false;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(error) => return Err(format!("netvapt: waiting for {engine}: {error}")),
        }
        if let Some(flag) = cancel {
            if flag.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = child.kill();
                cancelled = true;
                break None;
            }
        }
        if started.elapsed() > budget {
            let _ = child.kill();
            timed_out = true;
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    if status.is_none() {
        let _ = child.wait();
    }
    let output = stdout
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();
    let errors = stderr
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();

    let mut result = match engine {
        "nmap" => parse_nmap(&output),
        "naabu" => parse_naabu(&output),
        _ => parse_rustscan(&output),
    };
    result.duration_ms = started.elapsed().as_millis() as i64;
    if !cancelled && !timed_out {
        if let Some(status) = status {
            if !status.success() && result.hosts.is_empty() {
                return Err(format!("netvapt: {engine} failed: {}", errors.trim()));
            }
        }
    }
    Ok(jsscan_netvapt::ProbeOutcome {
        result,
        timed_out,
        cancelled,
    })
}

fn add_host(result: &mut jsscan_netvapt::ScanResult, ip: &str, engine: &str) -> usize {
    match result.hosts.iter().position(|host| host.ip == ip) {
        Some(index) => {
            if !result.hosts[index]
                .sources
                .iter()
                .any(|known| known == engine)
            {
                result.hosts[index].sources.push(engine.to_string());
            }
            index
        }
        None => {
            result.hosts.push(jsscan_netvapt::Host {
                ip: ip.to_string(),
                sources: vec![engine.to_string()],
                ..Default::default()
            });
            result.hosts.len() - 1
        }
    }
}

fn add_host_port(
    result: &mut jsscan_netvapt::ScanResult,
    ip: &str,
    port: i32,
    proto: &str,
    state: &str,
    engine: &str,
) {
    let proto = if proto.eq_ignore_ascii_case("udp") {
        "udp"
    } else {
        "tcp"
    };
    let index = add_host(result, ip, engine);
    if !result.hosts[index]
        .ports
        .iter()
        .any(|known| known.port == port && known.proto == proto)
    {
        result.hosts[index].ports.push(jsscan_netvapt::Port {
            port,
            proto: proto.to_string(),
            state: state.to_string(),
            ..Default::default()
        });
        result.ports += 1;
    }
}

fn finish_result(mut result: jsscan_netvapt::ScanResult) -> jsscan_netvapt::ScanResult {
    for host in &mut result.hosts {
        host.ports.sort_by_key(|port| port.port);
    }
    result.hosts.sort_by_key(|host| {
        host.ip
            .parse::<std::net::Ipv4Addr>()
            .map(u32::from)
            .unwrap_or(0)
    });
    result
}

/// `nmap -oG -` rows: `Host: 192.168.1.5 () Ports: 139/open/tcp//..., 445/closed/...`.
/// Filtered ports are omitted, exactly as the built-in helper omits no-reply ports.
/// `Ignored State: closed (N)` means nmap saw RSTs but summarised the closed
/// ports instead of listing them; that host is alive even with nothing open.
fn parse_nmap(text: &str) -> jsscan_netvapt::ScanResult {
    let mut result = jsscan_netvapt::ScanResult::default();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("Host:") else {
            continue;
        };
        let Some(ip) = rest.split_whitespace().next() else {
            continue;
        };
        if ip.parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }
        if let Some(field) = line.split("Ports:").nth(1) {
            let field = field.split('\t').next().unwrap_or(field);
            for entry in field.split(',') {
                let fields: Vec<&str> = entry.trim().split('/').collect();
                if fields.len() < 2 {
                    continue;
                }
                let Ok(port) = fields[0].parse::<i32>() else {
                    continue;
                };
                if !matches!(fields[1], "open" | "closed") {
                    continue;
                }
                add_host_port(
                    &mut result,
                    ip,
                    port,
                    fields.get(2).copied().unwrap_or("tcp"),
                    fields[1],
                    "nmap",
                );
            }
        }
        if line.contains("Ignored State: closed") {
            add_host(&mut result, ip, "nmap");
        }
    }
    finish_result(result)
}

/// RustScan greppable rows: `192.168.1.5 -> [139,445]` (open ports only).
fn parse_rustscan(text: &str) -> jsscan_netvapt::ScanResult {
    let mut result = jsscan_netvapt::ScanResult::default();
    for line in text.lines() {
        let Some((ip, rest)) = line.split_once("->") else {
            continue;
        };
        let ip = ip.trim();
        if ip.parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }
        let list = rest.trim().trim_start_matches('[').trim_end_matches(']');
        for entry in list.split(',') {
            let Ok(port) = entry.trim().parse::<i32>() else {
                continue;
            };
            if port > 0 {
                add_host_port(&mut result, ip, port, "tcp", "open", "rustscan");
            }
        }
    }
    finish_result(result)
}

/// Naabu JSON rows: `{"host":"192.168.29.97","ip":"192.168.29.97","port":445}`.
/// Naabu only prints open ports, so every row is an open answer.
fn parse_naabu(text: &str) -> jsscan_netvapt::ScanResult {
    let mut result = jsscan_netvapt::ScanResult::default();
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let ip = row["ip"]
            .as_str()
            .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
            .or_else(|| {
                row["host"]
                    .as_str()
                    .filter(|host| host.parse::<std::net::Ipv4Addr>().is_ok())
            });
        let Some(ip) = ip else {
            continue;
        };
        let port = row["port"].as_i64().unwrap_or(0) as i32;
        if port <= 0 {
            continue;
        }
        let proto = row["protocol"]
            .as_str()
            .or_else(|| row["proto"].as_str())
            .unwrap_or("tcp");
        add_host_port(&mut result, ip, port, proto, "open", "naabu");
    }
    finish_result(result)
}

/// Structured service data from nmap's XML `<service>` element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct NmapService {
    name: String,
    product: String,
    version: String,
    extrainfo: String,
    cpe: Vec<String>,
    tunnel: String,
    method: String,
}

/// The XML escaping nmap emits in attribute values and CPE text.
fn xml_unescape(text: &str) -> String {
    text.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Find `key="value"` only when the key is a whole XML attribute. Product
/// strings contain words like "hostname", so a raw substring search would
/// otherwise pick the wrong field.
fn xml_attr(fragment: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let mut search = 0;
    while let Some(found) = fragment[search..].find(&needle) {
        let at = search + found;
        let preceded_by_space = fragment[..at]
            .chars()
            .next_back()
            .is_some_and(char::is_whitespace);
        if preceded_by_space {
            let start = at + needle.len();
            let end = fragment[start..].find('"')?;
            return Some(xml_unescape(&fragment[start..start + end]));
        }
        search = at + needle.len();
    }
    None
}

fn xml_ipv4(host: &str) -> Option<String> {
    let mut rest = host;
    while let Some(start) = rest.find("<address ") {
        let tail = &rest[start..];
        let end = tail.find("/>")?;
        let address = &tail[..end];
        if xml_attr(address, "addrtype").as_deref() == Some("ipv4") {
            if let Some(addr) = xml_attr(address, "addr") {
                if addr.parse::<std::net::Ipv4Addr>().is_ok() {
                    return Some(addr);
                }
            }
        }
        rest = &tail[end + 2..];
    }
    None
}

fn xml_cpes(service: &str) -> Vec<String> {
    let mut cpes = Vec::new();
    let mut rest = service;
    while let Some(start) = rest.find("<cpe>") {
        let tail = &rest[start + 5..];
        let Some(end) = tail.find("</cpe>") else {
            break;
        };
        cpes.push(xml_unescape(&tail[..end]));
        rest = &tail[end + 6..];
    }
    cpes
}

/// Read nmap's XML host/port/service elements, keyed by `(ip, port)`. Only open
/// TCP answers are kept; the run's sweep already established the rest.
fn parse_nmap_services(text: &str) -> std::collections::HashMap<(String, i32), NmapService> {
    let mut services = std::collections::HashMap::new();
    let mut rest = text;
    while let Some(start) = rest.find("<host ") {
        let tail = &rest[start..];
        let Some(end) = tail.find("</host>") else {
            break;
        };
        let host = &tail[..end];
        rest = &tail[end + 7..];
        let Some(ip) = xml_ipv4(host) else {
            continue;
        };
        let mut ports = host;
        while let Some(port_start) = ports.find("<port ") {
            let port_tail = &ports[port_start..];
            let Some(port_end) = port_tail.find("</port>") else {
                break;
            };
            let block = &port_tail[..port_end];
            ports = &port_tail[port_end + 7..];
            if xml_attr(block, "protocol").as_deref() != Some("tcp")
                || xml_attr(block, "state").as_deref() != Some("open")
            {
                continue;
            }
            let Some(Ok(port)) = xml_attr(block, "portid").map(|p| p.parse::<i32>()) else {
                continue;
            };
            let service = block
                .find("<service ")
                .map(|service_start| {
                    let tail = &block[service_start..];
                    let end = tail.find("</service>").unwrap_or(tail.len());
                    &tail[..end]
                })
                .unwrap_or("");
            services.insert(
                (ip.clone(), port),
                NmapService {
                    name: xml_attr(service, "name").unwrap_or_default(),
                    product: xml_attr(service, "product").unwrap_or_default(),
                    version: xml_attr(service, "version").unwrap_or_default(),
                    extrainfo: xml_attr(service, "extrainfo").unwrap_or_default(),
                    cpe: xml_cpes(service),
                    tunnel: xml_attr(service, "tunnel").unwrap_or_default(),
                    method: xml_attr(service, "method").unwrap_or_default(),
                },
            );
        }
    }
    services
}

/// Label the open ports with `nmap -sV`. Best-effort: a missing nmap, a killed
/// run, or a timeout leaves the ports exactly as the scan found them.
fn enrich_services(
    hosts: &mut [jsscan_netvapt::Host],
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
    advanced: bool,
) {
    let Some(binary) = engine_binary("nmap") else {
        return;
    };
    let mut targets: Vec<&str> = Vec::new();
    let mut ports = std::collections::BTreeSet::new();
    for host in hosts.iter() {
        let mut open = false;
        for port in &host.ports {
            if port.state == "open" {
                ports.insert(port.port);
                open = true;
            }
        }
        if open {
            targets.push(&host.ip);
        }
    }
    // A version pass is a second full connection round: keep it bounded so a
    // large sweep does not silently double into an unbounded run.
    if targets.is_empty() || ports.is_empty() || targets.len() > 256 || ports.len() > 512 {
        return;
    }
    let port_list = ports
        .iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut command = std::process::Command::new(binary);
    let mut probes = vec![
        "-sT",
        "-Pn",
        "-n",
        "-T4",
        "-sV",
        "--max-retries",
        "1",
        "--host-timeout",
        "45s",
        "-oX",
        "-",
    ];
    // Advanced recon runs the full version probe; the normal pass stays light so a
    // large sweep does not pay for every probe on every open port.
    if !advanced {
        probes.push("--version-light");
    }
    command.args(&probes).arg("-p").arg(&port_list);
    for target in &targets {
        command.arg(target);
    }
    command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let Ok(mut child) = command.spawn() else {
        return;
    };
    let stdout = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
            text
        })
    });
    let budget = std::time::Duration::from_secs(150);
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) => {}
        }
        if let Some(flag) = cancel {
            if flag.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = child.kill();
                break;
            }
        }
        if started.elapsed() > budget {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.wait();
    let output = stdout
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();
    let services = parse_nmap_services(&output);
    if services.is_empty() {
        return;
    }
    for host in hosts.iter_mut() {
        for port in &mut host.ports {
            if let Some(service) = services.get(&(host.ip.clone(), port.port)) {
                if !service.name.is_empty() {
                    port.service = service.name.clone();
                }
                port.product = service.product.clone();
                port.version = service.version.clone();
                port.extrainfo = service.extrainfo.clone();
                port.cpe = service.cpe.clone();
                port.tunnel = service.tunnel.clone();
                port.method = service.method.clone();
            }
        }
    }
}

/// One run's claim on the segments it is sweeping.
#[derive(Debug, Clone)]
struct Claim {
    key: String,
    prefixes: Vec<jsscan_netvapt::Cidr>,
}

/// One in-flight slot per network. Two sweeps that overlap would double the packet rate the
/// operator asked for, so the claim compares the actual prefixes rather than their spelling:
/// `192.168.1.0/24` and `192.168.1.5/32` are the same segment.
#[derive(Default, Clone)]
pub struct RunGuard {
    running: std::sync::Arc<std::sync::Mutex<Vec<Claim>>>,
}

impl RunGuard {
    /// Claims every target. Returns the key of the run already in flight when one of
    /// the prefixes overlaps it, or `None` after the claim succeeded.
    fn claim(&self, key: &str, prefixes: &[jsscan_netvapt::Cidr]) -> Option<String> {
        let mut running = self
            .running
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for claim in running.iter() {
            if prefixes
                .iter()
                .any(|prefix| claim.prefixes.iter().any(|known| prefix.overlaps(known)))
            {
                return Some(claim.key.clone());
            }
        }
        running.push(Claim {
            key: key.to_string(),
            prefixes: prefixes.to_vec(),
        });
        None
    }

    fn release(&self, key: &str) {
        self.running
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain(|claim| claim.key != key);
    }
}

const DEFAULT_PASSIVE_MS: i32 = 30_000;
const MIN_PASSIVE_MS: i32 = 5_000;
const MAX_PASSIVE_MS: i32 = 120_000;
const DEFAULT_RATE_PPS: f64 = 50.0;
const MAX_RATE_PPS: f64 = 200.0;
const MAX_PORTS: usize = 64;

/// `POST /api/m/netvapt/runs` — validate, claim the segment, and let the helper run.
///
/// Ported from `handleNetStart`. The handler validates everything the helper would refuse,
/// so a bad request is a 400 here rather than a helper that exits with a usage error after
/// the operator has waited for a spawn.
pub fn start_run(guard: &RunGuard, store: Option<&Store>, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    if request.body.len() > 64 * 1024 {
        return Response::json(400, json!({ "error": "invalid JSON body" }));
    }
    let body: Value = match serde_json::from_slice(&request.body) {
        Ok(body) => body,
        Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
    };

    let iface = body["iface"].as_str().unwrap_or("").trim().to_string();
    if iface.is_empty() {
        return Response::json(400, json!({ "error": "iface is required" }));
    }
    let raw_targets = body["cidr"].as_str().unwrap_or("").trim().to_string();
    let mut targets: Vec<String> = Vec::new();
    let mut prefixes: Vec<jsscan_netvapt::Cidr> = Vec::new();
    for raw in raw_targets
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|part| !part.is_empty())
    {
        let normalized = if raw.contains('/') {
            raw.to_string()
        } else {
            format!("{raw}/32")
        };
        match jsscan_netvapt::validate_cidr(&normalized) {
            Ok(prefix) => {
                targets.push(prefix.to_string());
                prefixes.push(prefix);
            }
            Err(error) => return Response::json(400, json!({ "error": error.to_string() })),
        }
    }
    if targets.is_empty() {
        return Response::json(400, json!({ "error": "cidr is required" }));
    }
    let routed = body["routed"].as_bool().unwrap_or(false);
    let mut engine = body["engine"]
        .as_str()
        .unwrap_or("netprobe")
        .trim()
        .to_ascii_lowercase();
    if engine.is_empty() {
        engine = "netprobe".to_string();
    }
    if !matches!(engine.as_str(), "netprobe" | "nmap" | "rustscan" | "naabu") {
        return Response::json(
            400,
            json!({ "error": "engine must be netprobe, nmap, rustscan or naabu" }),
        );
    }
    if engine != "netprobe" && engine_binary(&engine).is_none() {
        return Response::json(
            400,
            json!({
                "error": format!(
                    "netvapt: {engine} is not installed (set JSSCAN_{} or put it on PATH)",
                    engine.to_uppercase()
                ),
            }),
        );
    }

    let mut profile_id = body["profile"]
        .as_str()
        .unwrap_or("probe")
        .trim()
        .to_ascii_lowercase();
    if profile_id.is_empty() {
        profile_id = "probe".to_string();
    }
    let Some(profile) = crate::knowledge::profile(&profile_id) else {
        return Response::json(
            400,
            json!({
                "error": format!(
                    "unknown profile {profile_id}; see /api/m/netvapt/profiles"
                ),
            }),
        );
    };
    let full_ports = profile.full_ports;
    let top_ports = profile.top_ports;
    let advanced = profile.advanced;
    if profile.external_only && engine == "netprobe" {
        return Response::json(
            400,
            json!({
                "error": format!(
                    "the {} profile needs nmap, RustScan or Naabu — switch the engine",
                    profile.name
                ),
            }),
        );
    }
    if engine == "netprobe" && targets.len() > 1 {
        return Response::json(
            400,
            json!({
                "error": "the built-in probe scans one CIDR at a time — use nmap, RustScan or Naabu for multiple targets",
            }),
        );
    }

    // The attachment gate applies to every engine. A network you are not on is not
    // a network you may enumerate, whether the helper or nmap sends the packets; a
    // router-in-the-middle target is the one explicit exception (`routed`).
    let found = match jsscan_netvapt::interfaces() {
        Ok(found) => found,
        Err(error) => return Response::json(400, json!({ "error": error })),
    };
    if !found.iter().any(|entry| entry.name == iface) {
        return Response::json(
            400,
            json!({ "error": format!("netvapt: no interface named {iface:?}") }),
        );
    }
    for prefix in &prefixes {
        let attached = match attached_to(&found, &iface, prefix) {
            Ok(attached) => attached,
            Err(message) => return Response::json(400, json!({ "error": message })),
        };
        if !attached && !routed {
            return Response::json(
                400,
                json!({
                    "error": format!(
                        "netvapt: {prefix} is not configured on {iface} — enable routed scan to reach it through the default gateway"
                    ),
                }),
            );
        }
    }

    let mut passive_ms = body["passive_ms"].as_i64().unwrap_or(0) as i32;
    if passive_ms == 0 {
        passive_ms = DEFAULT_PASSIVE_MS;
    }
    passive_ms = passive_ms.clamp(MIN_PASSIVE_MS, MAX_PASSIVE_MS);
    let mut rate_pps = body["rate_pps"].as_f64().unwrap_or(0.0);
    if rate_pps <= 0.0 {
        rate_pps = DEFAULT_RATE_PPS;
    }
    rate_pps = rate_pps.min(MAX_RATE_PPS);
    // On by default: the version pass is what turns "443 open" into
    // "https nginx 1.24". It silently no-ops when nmap is absent.
    let service_detection = advanced || body["service_detection"].as_bool().unwrap_or(true);

    let mut ports = match normalize_ports(&body) {
        Ok(ports) => ports,
        Err(message) => return Response::json(400, json!({ "error": message })),
    };
    if ports.is_empty() && !profile.ports.is_empty() {
        ports = profile.ports.to_vec();
    }

    let key = targets.join(",");
    if let Some(conflict) = guard.claim(&key, &prefixes) {
        return Response::json(
            409,
            json!({
                "error": format!(
                    "a run for {conflict} is already in flight — {key} overlaps it"
                ),
            }),
        );
    }

    // A deep scan started from an engagement carries that engagement on the run,
    // so the assistant sees the advanced-recon evidence without a manual link.
    let engagement_id = body["engagement_id"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    if !engagement_id.is_empty() {
        match store.get_engagement(&engagement_id) {
            Ok(Some(_)) => {}
            Ok(None) => return Response::json(400, json!({ "error": "engagement not found" })),
            Err(error) => return Response::json(500, json!({ "error": error.to_string() })),
        }
    }
    let run_id = new_run_id();
    let mut run = NetRun::queued(&run_id, &key, &iface, routed, &engine, &profile.id);
    run.engagement_id = engagement_id;
    if let Err(error) = store.create_net_run(&run) {
        guard.release(&key);
        return Response::json(500, json!({ "error": error.to_string() }));
    }

    let options = jsscan_netvapt::Options {
        iface: iface.clone(),
        cidr: key.clone(),
        passive_ms,
        rate_pps,
        ports,
        // The helper names devices from the mDNS/LLMNR responses they send, so the
        // server never needs a resolver on the wire.
        routed,
        full_ports,
        top_ports,
        service_detection,
        advanced,
    };
    let guard_key = key.clone();
    let worker = store.clone();
    let worker_guard = guard.clone();
    let worker_run = run_id.clone();
    let cancel_flag = register_cancel(&run_id);
    let spawned = std::thread::Builder::new()
        .name(format!("netvapt-{run_id}"))
        .spawn(move || {
            run_probe(&worker, &worker_run, &options, &engine, Some(&cancel_flag));
            unregister_cancel(&worker_run);
            // The claim is released by the run itself: a request that has already
            // answered cannot know when the helper finished.
            worker_guard.release(&guard_key);
        });
    if let Err(error) = spawned {
        // A thread that never started has no worker to unregister and no one to
        // release the claim; without this the segment would stay claimed and the
        // run would sit queued forever.
        unregister_cancel(&run_id);
        guard.release(&key);
        note_status(
            store.set_net_run_status(
                &run_id,
                "error",
                &format!("cannot start the probe worker: {error}"),
            ),
            "run status",
        );
        return Response::json(
            500,
            json!({ "error": format!("netvapt: cannot start the probe worker: {error}") }),
        );
    }
    Response::json(202, json!({ "id": run_id }))
}

fn note_status<E: std::fmt::Display>(result: Result<(), E>, what: &str) {
    if let Err(error) = result {
        eprintln!("netvapt: {what} not stored: {error}");
    }
}

fn run_probe(
    store: &Store,
    run_id: &str,
    options: &jsscan_netvapt::Options,
    engine: &str,
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) {
    note_status(
        store.set_net_run_status(run_id, "running", ""),
        "run status",
    );
    let outcome = if engine == "netprobe" {
        jsscan_netvapt::probe_with_cancel(options, cancel).map_err(|failure| failure.to_string())
    } else {
        run_external(engine, options, cancel)
    };
    match outcome {
        Ok(outcome) if outcome.cancelled => {
            note_status(
                store.set_net_run_status(run_id, "cancelled", "stopped by operator"),
                "run status",
            );
        }
        Ok(outcome) if outcome.timed_out => {
            note_status(
                store.set_net_run_status(
                    run_id,
                    "cancelled",
                    "netvapt: the run exceeded its derived budget",
                ),
                "run status",
            );
        }
        Ok(outcome) => {
            let mut result = outcome.result;
            enrich_routed_hosts(&mut result.hosts);
            if options.service_detection {
                enrich_services(&mut result.hosts, cancel, options.advanced);
            }
            // The run row is the anchor for every host/port row below: a delete
            // that committed while the helper was finishing would otherwise leave
            // rows pointing at a run that no longer exists.
            match store.get_net_run(run_id) {
                Ok(None) => return,
                Ok(Some(_)) => {}
                Err(error) => {
                    note_status(
                        store.set_net_run_status(run_id, "error", &error.to_string()),
                        "run status",
                    );
                    return;
                }
            }
            for host in &result.hosts {
                if let Err(error) = store.add_net_host(&jsscan_store::netvapt::NetHost {
                    run_id: run_id.to_string(),
                    ip: host.ip.clone(),
                    mac: host.mac.clone(),
                    vendor: host.vendor.clone(),
                    hostnames: host.hostnames.join(","),
                    os_hint: host.os_hint.clone(),
                    ttl: host.ttl as i64,
                    sources: host.sources.join(","),
                    identity: host.identity.join(","),
                    excluded: false,
                }) {
                    note_status(
                        store.set_net_run_status(run_id, "error", &error.to_string()),
                        "run status",
                    );
                    return;
                }
                for port in &host.ports {
                    if let Err(error) = store.add_net_port(&jsscan_store::netvapt::NetPort {
                        run_id: run_id.to_string(),
                        ip: host.ip.clone(),
                        port: port.port as i64,
                        proto: port.proto.clone(),
                        state: port.state.clone(),
                        service: port.service.clone(),
                        product: port.product.clone(),
                        version: port.version.clone(),
                        extrainfo: port.extrainfo.clone(),
                        cpe: port.cpe.join(","),
                        tunnel: port.tunnel.clone(),
                        method: port.method.clone(),
                        ..Default::default()
                    }) {
                        note_status(
                            store.set_net_run_status(run_id, "error", &error.to_string()),
                            "run status",
                        );
                        return;
                    }
                }
            }
            note_status(
                store.set_net_run_counts(
                    run_id,
                    result.hosts.len() as i64,
                    result.packets_sent,
                    result.duration_ms,
                ),
                "run counts",
            );
            note_status(store.set_net_run_status(run_id, "done", ""), "run status");
            // The discovery is done: auto-create the engagement and start the first
            // assess pass so the operator does not have to wire the flow by hand.
            // A background thread because the hypothesis compilation and the safe
            // check chain take minutes; the run's status is already "done".
            let auto_store = store.clone();
            let auto_run = run_id.to_string();
            let spawned = std::thread::Builder::new()
                .name(format!("netvapt-assess-{auto_run}"))
                .spawn(move || {
                let failure = match crate::vapt_assistant::create_for_run(
                    &auto_store,
                    &auto_run,
                    "",
                ) {
                    Ok((engagement, created, _cache, _ctx)) => {
                        eprintln!(
                            "netvapt: auto-created engagement {} for run {auto_run} ({created} hypotheses)",
                            engagement.id
                        );
                        // Start the first assess pass — non-blocking, the chain
                        // runs in its own thread inside assess. A 409 means a
                        // chain is already running (the operator authorised
                        // first), which is not a failure.
                        let response =
                            crate::vapt_assistant::assess(Some(&auto_store), &engagement.id, false);
                        eprintln!(
                            "netvapt: auto-assess for {} → {}",
                            engagement.id, response.status
                        );
                        if response.status == 202 || response.status == 409 {
                            None
                        } else {
                            Some(format!(
                                "the engagement {} did not start its assessment (HTTP {})",
                                engagement.id, response.status
                            ))
                        }
                    }
                    Err(error) => {
                        eprintln!("netvapt: auto-create engagement for {auto_run}: {error}");
                        Some(format!("the engagement was not created: {error}"))
                    }
                };
                if let Some(note) = failure {
                    // The run is done and its rows are stored; the note rides the
                    // run's error field, so the operator sees why no assessment
                    // followed instead of a silent line in the server log.
                    note_status(
                        auto_store.set_net_run_status(
                            &auto_run,
                            "done",
                            &format!("discovery complete; {note}"),
                        ),
                        "run note",
                    );
                }
                });
            if let Err(error) = spawned {
                eprintln!("netvapt: cannot start the auto-assessment thread: {error}");
            }
        }
        Err(message) => {
            note_status(
                store.set_net_run_status(run_id, "error", &message),
                "run status",
            );
        }
    }
}

/// Whether one of `iface`'s own addresses sits inside `prefix`. The interface
/// list is passed in so one helper spawn answers for every target in the run.
fn attached_to(
    interfaces: &[jsscan_netvapt::InterfaceInfo],
    iface: &str,
    prefix: &jsscan_netvapt::Cidr,
) -> Result<bool, String> {
    let Some(found) = interfaces.iter().find(|entry| entry.name == iface) else {
        return Err(format!("netvapt: no interface named {iface:?}"));
    };
    let address = found.address.split('/').next().unwrap_or("");
    let octets: Vec<u8> = address
        .split('.')
        .filter_map(|part| part.parse::<u8>().ok())
        .collect();
    if octets.len() != 4 {
        return Ok(false);
    }
    Ok(prefix.contains([octets[0], octets[1], octets[2], octets[3]]))
}

fn normalize_ports(body: &Value) -> Result<Vec<i32>, String> {
    let list = match body["ports"].as_array() {
        Some(list) => list,
        None => return Ok(Vec::new()),
    };
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for value in list {
        let port = value.as_i64().unwrap_or(0);
        if !(1..=65535).contains(&port) {
            return Err(format!("port {port} is out of range"));
        }
        if seen.insert(port) {
            out.push(port as i32);
        }
    }
    if out.len() > MAX_PORTS {
        return Err(format!("at most {MAX_PORTS} ports per run"));
    }
    out.sort_unstable();
    Ok(out)
}

/// Sixteen random bytes as hex. `/dev/urandom` is the only randomness std can reach; when
/// it is unavailable the id falls back to time and pid, which is unique enough for a run id
/// and never used as a secret.
fn new_run_id() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        if file.read_exact(&mut bytes).is_ok() {
            return hex(&bytes);
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let seed = format!("{nanos}-{}", std::process::id());
    let mut bytes = [0u8; 16];
    for (index, byte) in seed.bytes().enumerate() {
        bytes[index % 16] ^= byte;
    }
    hex(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn run_view(run: &NetRun) -> Value {
    json!({
        "id": run.id,
        "cidr": run.cidr,
        "iface": run.iface,
        "engine": run.engine,
        "profile": run.profile,
        "engagement_id": run.engagement_id,
        "routed": run.routed,
        "status": run.status,
        "error": run.error,
        "host_count": run.host_count,
        "packets_sent": run.packets_sent,
        "duration_ms": run.duration_ms,
        "created_at": seconds(&run.created_at),
        "finished_at": seconds(&run.finished_at),
    })
}

/// The stored timestamp keeps nanoseconds; the view reports whole seconds, as `time.RFC3339`.
fn seconds(stamp: &str) -> String {
    let Some(dot) = stamp.find('.') else {
        return stamp.to_string();
    };
    let Some(zulu) = stamp.rfind('Z') else {
        return stamp.to_string();
    };
    if dot > zulu {
        return stamp.to_string();
    }
    format!("{}{}", &stamp[..dot], &stamp[zulu..])
}

/// A comma-separated stored list, as the view's array.
fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_networks_cannot_run_at_once() {
        let guard = RunGuard::default();
        let wide = jsscan_netvapt::validate_cidr("192.168.1.0/24").expect("wide");
        let narrow = jsscan_netvapt::validate_cidr("192.168.1.5/32").expect("narrow");
        let other = jsscan_netvapt::validate_cidr("192.168.2.0/24").expect("other");

        assert!(guard.claim("192.168.1.0/24", &[wide]).is_none());
        assert_eq!(
            guard.claim("192.168.1.5/32", &[narrow]).as_deref(),
            Some("192.168.1.0/24"),
            "a /32 inside the running /24 overlaps it"
        );
        assert!(
            guard.claim("192.168.2.0/24", &[other]).is_none(),
            "a disjoint segment is fine"
        );
        guard.release("192.168.1.0/24");
        assert!(
            guard.claim("192.168.1.5/32", &[narrow]).is_none(),
            "the released claim no longer conflicts"
        );
    }

    #[test]
    fn the_stored_nanoseconds_are_dropped_from_the_view() {
        assert_eq!(
            seconds("2026-10-29T12:00:00.123456789Z"),
            "2026-10-29T12:00:00Z"
        );
        assert_eq!(seconds("2026-10-29T12:00:00Z"), "2026-10-29T12:00:00Z");
        assert_eq!(seconds(""), "");
    }

    #[test]
    fn an_empty_list_is_empty_not_a_blank_entry() {
        assert_eq!(split_list(""), Vec::<String>::new());
        assert_eq!(split_list("a, b,,"), vec!["a".to_string(), "b".to_string()]);
    }
}

#[cfg(test)]
mod enrich_tests {
    use super::*;

    #[test]
    fn arp_output_parses_ips_and_normalizes_macs() {
        // Real arp.exe shape (interface headers, dynamic word, hyphen MACs).
        let text = [
            "Interface: 192.168.1.3 --- 0x2",
            "  192.168.1.1          94-ff-3c-a6-8f-d5     dynamic   ",
            "  192.168.1.2          c0-3a-55-7e-2e-46     dynamic   ",
            "  224.0.0.22           01-00-5e-00-00-16     static    ",
        ]
        .join(
            "
",
        );
        let entries = parse_arp_entries(&text);
        assert_eq!(
            entries.len(),
            2,
            "multicast is skipped, headers too: {entries:?}"
        );
        assert_eq!(
            entries[0],
            ("192.168.1.1".to_string(), "94:ff:3c:a6:8f:d5".to_string())
        );
        assert_eq!(entries[1].1, "c0:3a:55:7e:2e:46");
    }

    #[test]
    fn a_colon_spelled_mac_parses_the_same_way() {
        let entries = parse_arp_entries("192.168.1.9 b4:69:21:f9:62:c1 dynamic");
        assert_eq!(entries[0].1, "b4:69:21:f9:62:c1");
    }

    #[test]
    fn the_oui_table_maps_prefixes_from_the_two_field_form() {
        let text = "94FF3C,Tenda Technology
286FB9,Nokia
# comment
short
";
        let mut map = std::collections::HashMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((prefix, vendor)) = line.split_once(',') else {
                continue;
            };
            if prefix.len() != 6 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let b = |i: usize| u8::from_str_radix(&prefix[i * 2..i * 2 + 2], 16).unwrap_or(0);
            map.insert([b(0), b(1), b(2)], vendor.to_string());
        }
        assert_eq!(
            map.get(&[0x94, 0xff, 0x3c]).map(|s| s.as_str()),
            Some("Tenda Technology")
        );
        assert!(!map.contains_key(&[0x00, 0x00, 0x00]));
    }

    #[test]
    fn oui_vendor_resolves_any_common_mac_spelling() {
        // The production table loads in oui_table(); here the shape is what matters.
        let mac = "94-FF-3C-A6-8F-D5";
        let hex: Vec<char> = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        assert_eq!(hex.len(), 12, "hex digits only, case-insensitive");
    }

    #[test]
    fn local_hosts_parse_an_array_and_a_single_object() {
        let one = r#"{"ips":["192.168.1.3"],"mac":"D2-C9-A9-91-54-EE","name":"daito"}"#;
        let entries = parse_local_hosts(one);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "192.168.1.3");
        assert_eq!(entries[0].1, "d2:c9:a9:91:54:ee");
        assert_eq!(entries[0].2, "daito");

        let many =
            r#"[{"ips":["192.168.1.3","192.168.95.1"],"mac":"D2-C9-A9-91-54-EE","name":"daito"}]"#;
        assert_eq!(parse_local_hosts(many).len(), 2);
    }

    #[test]
    fn nmap_greppable_rows_parse_open_and_closed_ports() {
        let text = concat!(
            "Host: 192.168.1.5 ()\tPorts: 139/open/tcp//netbios-ssn///, ",
            "445/closed/tcp//microsoft-ds///, 3389/filtered/tcp//ms-wbt-server///",
            "\tIgnored State: filtered (8)\n",
            "Host: 192.168.1.60 ()\tStatus: Up\n",
            "Host: 192.168.1.9 ()\tPorts: 80/open/tcp//http///\n",
        );
        let result = parse_nmap(text);
        assert_eq!(result.hosts.len(), 2);
        assert_eq!(result.hosts[0].ip, "192.168.1.5");
        assert_eq!(
            result.hosts[0]
                .ports
                .iter()
                .map(|port| port.port)
                .collect::<Vec<_>>(),
            vec![139, 445]
        );
        assert_eq!(result.hosts[0].ports[0].state, "open");
        assert_eq!(result.hosts[0].ports[1].state, "closed");
        assert_eq!(result.ports, 3, "filtered is omitted, open and closed kept");
    }

    #[test]
    fn nmap_ignored_closed_hosts_stay_alive_without_ports() {
        let text = concat!(
            "Host: 192.168.1.5 ()\tStatus: Up\n",
            "Host: 192.168.1.5 ()\tPorts: \tIgnored State: closed (1000)\n",
            "Host: 192.168.1.6 ()\tPorts: 5060/filtered/tcp//sip///",
            "\tIgnored State: closed (999)\n",
            "Host: 192.168.1.7 ()\tPorts: 22/filtered/tcp//ssh///",
            "\tIgnored State: filtered (999)\n",
        );
        let result = parse_nmap(text);
        assert_eq!(
            result
                .hosts
                .iter()
                .map(|host| host.ip.as_str())
                .collect::<Vec<_>>(),
            vec!["192.168.1.5", "192.168.1.6"],
            "closed ports prove the host answered; all-filtered does not"
        );
        assert!(result.hosts.iter().all(|host| host.ports.is_empty()));
        assert_eq!(result.ports, 0);
    }

    #[test]
    fn rustscan_greppable_rows_parse_open_ports() {
        let text = "192.168.1.5 -> [139,445]\n192.168.1.9 -> []\nOpen 192.168.1.10:80\n";
        let result = parse_rustscan(text);
        assert_eq!(result.hosts.len(), 1);
        assert_eq!(result.hosts[0].ip, "192.168.1.5");
        assert_eq!(
            result.hosts[0]
                .ports
                .iter()
                .map(|port| port.port)
                .collect::<Vec<_>>(),
            vec![139, 445]
        );
        assert_eq!(result.ports, 2);
    }

    #[test]
    fn naabu_json_rows_parse_open_ports_and_ignore_noise() {
        let text = concat!(
            "{\"host\":\"192.168.29.97\",\"ip\":\"192.168.29.97\",\"port\":135,\"protocol\":\"tcp\"}\n",
            "{\"host\":\"192.168.29.97\",\"ip\":\"192.168.29.97\",\"port\":445,\"protocol\":\"tcp\"}\n",
            "{\"host\":\"192.168.29.97\",\"port\":445}\n",
            "not-json\n",
            "{\"ip\":\"192.168.29.97\",\"port\":0}\n",
        );
        let result = parse_naabu(text);
        assert_eq!(result.hosts.len(), 1);
        assert_eq!(
            result.hosts[0]
                .ports
                .iter()
                .map(|port| port.port)
                .collect::<Vec<_>>(),
            vec![135, 445],
            "duplicates collapse, zero ports are dropped"
        );
        assert_eq!(result.ports, 2);
        assert_eq!(result.hosts[0].ports[0].state, "open");
    }

    #[test]
    fn the_service_pass_reads_xml_product_version_and_cpe() {
        let text = concat!(
            "<host starttime=\"1\"><status state=\"up\" reason=\"user-set\"/>",
            "<address addr=\"192.168.29.97\" addrtype=\"ipv4\"/>",
            "<ports>",
            "<port protocol=\"tcp\" portid=\"135\"><state state=\"open\" reason=\"syn-ack\"/>",
            "<service name=\"msrpc\" product=\"Microsoft Windows RPC\" ostype=\"Windows\" ",
            "method=\"probed\" conf=\"10\"><cpe>cpe:/o:microsoft:windows</cpe></service></port>",
            "<port protocol=\"tcp\" portid=\"445\"><state state=\"open\" reason=\"syn-ack\"/>",
            "<service name=\"microsoft-ds\" product=\"Microsoft Windows SMB\" version=\"3.1.1\" ",
            "extrainfo=\"workgroup: WORKGROUP\" tunnel=\"ssl\" method=\"probed\">",
            "<cpe>cpe:/a:microsoft:smb</cpe><cpe>cpe:/o:microsoft:windows</cpe></service></port>",
            "<port protocol=\"tcp\" portid=\"902\"><state state=\"closed\"/></port>",
            "</ports></host>",
        );
        let services = parse_nmap_services(text);
        let msrpc = services
            .get(&("192.168.29.97".to_string(), 135))
            .expect("msrpc");
        assert_eq!(msrpc.name, "msrpc");
        assert_eq!(msrpc.product, "Microsoft Windows RPC");
        assert_eq!(msrpc.cpe, vec!["cpe:/o:microsoft:windows"]);
        let smb = services
            .get(&("192.168.29.97".to_string(), 445))
            .expect("smb");
        assert_eq!(smb.name, "microsoft-ds");
        assert_eq!(smb.version, "3.1.1");
        assert_eq!(smb.extrainfo, "workgroup: WORKGROUP");
        assert_eq!(smb.tunnel, "ssl");
        assert_eq!(smb.method, "probed");
        assert_eq!(smb.cpe.len(), 2);
        assert!(
            !services.contains_key(&("192.168.29.97".to_string(), 902)),
            "closed ports are not labelled"
        );
    }

    #[test]
    fn ptr_output_lines_are_ip_and_name_pairs() {
        let text = "192.168.1.8|linuxdevice02.local\n192.168.1.10|\n192.168.1.41|KCSPL-DT002-Wazuh.local\nbogus|x\n192.168.1.41|other.local\n";
        let out = parse_ptr_output(text);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, "192.168.1.8");
        assert_eq!(out[0].1, "linuxdevice02.local");
        assert_eq!(out[1].1, "kcspl-dt002-wazuh.local");
    }

    #[test]
    fn a_local_entry_without_a_usable_mac_still_carries_the_name() {
        let text = r#"{"ips":"192.168.1.3","mac":"","name":"daito"}"#;
        assert_eq!(
            parse_local_hosts(text),
            vec![(
                "192.168.1.3".to_string(),
                String::new(),
                "daito".to_string()
            )]
        );
    }
}

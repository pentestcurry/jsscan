//! Windows-host enrichment for routed runs: ARP/MAC, OUI vendors, PTR names.

use serde_json::Value;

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
pub(super) fn parse_arp_entries(text: &str) -> Vec<(String, String)> {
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
pub(super) fn parse_local_hosts(text: &str) -> Vec<(String, String, String)> {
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
pub(super) fn parse_ptr_output(text: &str) -> Vec<(String, String)> {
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
///
/// The ARP/OUI half is routed-only — an on-link run already got its MACs from
/// the helper, and the Windows table describes a different segment. The PTR
/// batch runs for both: WSL's stub resolver does not know the LAN's names.
pub(super) fn enrich_routed_hosts(hosts: &mut [jsscan_netvapt::Host], routed: bool) {
    if routed {
        let entries = windows_arp_entries();
        let local = windows_local_hosts();
        for host in hosts.iter_mut() {
            if host.mac.is_empty() {
                if let Some((_, mac)) = entries.iter().find(|(ip, _)| *ip == host.ip.to_lowercase())
                {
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

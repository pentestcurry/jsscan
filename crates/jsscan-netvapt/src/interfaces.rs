//! This host's interfaces, as the LAN module may offer them.
//!
//! The server cannot enumerate interfaces itself: `getifaddrs` needs libc, and the port
//! forbids `unsafe`. The raw-socket helper answers instead — it already links the crate that
//! can — and the scoping rules stay here, where the rest of them live.

use std::process::Command;

use crate::{binary_path, scannable_prefixes};

/// One up, non-loopback interface carrying at least one private IPv4 address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    /// The first private address with its prefix length, `ip/ones`.
    pub address: String,
    /// Every network this interface can be scanned as.
    pub cidrs: Vec<String>,
}

/// Ask the helper for its addresses and apply the scan scope to them.
///
/// The failure is returned rather than folded into an empty list: a caller that is
/// about to refuse a run has to be able to say *why* — "the helper is not built"
/// and "this interface has no private address" are different operator actions,
/// and an empty list made the first read as the second.
pub fn interfaces() -> Result<Vec<InterfaceInfo>, String> {
    let helper = binary_path()?;
    // A resolved path that does not exist (an override pointing at nothing) is the
    // same condition as no helper at all, and must read that way: "not found" sends
    // the operator to install it, "did not run" suggests the tool is broken. The
    // probe spawner maps the same error the same way.
    let output = match Command::new(&helper).arg("--interfaces").output() {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(crate::ERR_HELPER_MISSING.to_string());
        }
        Err(error) => {
            return Err(format!(
                "netvapt: cannot run the netprobe helper {helper:?}: {error}"
            ));
        }
    };
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        return Err(if detail.is_empty() {
            format!("netvapt: the netprobe helper exited with {}", output.status)
        } else {
            format!(
                "netvapt: the netprobe helper exited with {}: {detail}",
                output.status
            )
        });
    }
    Ok(from_helper(&String::from_utf8_lossy(&output.stdout)))
}

/// Parse `name<TAB>ip<TAB>ones` lines into the interface view.
pub fn from_helper(text: &str) -> Vec<InterfaceInfo> {
    let mut out: Vec<InterfaceInfo> = Vec::new();
    for line in text.lines() {
        let mut fields = line.split('\t');
        let (Some(name), Some(ip), Some(ones)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Ok(address) = ip.parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        let Ok(ones) = ones.trim().parse::<u8>() else {
            continue;
        };
        let octets = address.octets();
        if !crate::is_private(octets) {
            continue;
        }
        let cidrs: Vec<String> = scannable_prefixes(octets, ones)
            .into_iter()
            .map(|cidr| cidr.to_string())
            .collect();
        if cidrs.is_empty() {
            continue;
        }
        match out.iter_mut().find(|entry| entry.name == name) {
            Some(entry) => {
                for cidr in cidrs {
                    if !entry.cidrs.contains(&cidr) {
                        entry.cidrs.push(cidr);
                    }
                }
            }
            None => out.push(InterfaceInfo {
                name: name.to_string(),
                address: format!("{address}/{ones}"),
                cidrs,
            }),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_private_addresses_become_scan_targets() {
        let text =
            "eth0\t10.1.2.3\t16\ndocker0\t172.17.0.1\t16\nwlan0\t8.8.8.8\t24\nlo\t127.0.0.1\t8\n";
        let found = from_helper(text);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].name, "eth0");
        assert_eq!(found[0].address, "10.1.2.3/16");
        assert_eq!(found[0].cidrs, vec!["10.1.2.0/24"]);
        assert_eq!(found[1].cidrs, vec!["172.17.0.0/24"]);
    }

    #[test]
    fn a_second_address_on_the_same_interface_adds_a_network() {
        let text = "eth0\t192.168.1.10\t24\neth0\t10.0.0.5\t30\n";
        let found = from_helper(text);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].address, "192.168.1.10/24",
            "the first address wins"
        );
        assert_eq!(found[0].cidrs, vec!["192.168.1.0/24", "10.0.0.4/30"]);
    }
}

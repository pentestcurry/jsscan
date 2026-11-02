//! Gateway discovery for routed mode.
//!
//! When the target CIDR is not on-link, ARP cannot reach it: an ARP request is
//! link-local and dies at the router. Routed mode instead sends the same crafted
//! SYN to the gateway's MAC with the target's IP, which is exactly what a routed
//! SYN scan does — the SYN-ACK or RST still proves the host is there.

use std::net::Ipv4Addr;

/// default_gateway_for returns the default gateway configured on iface, or None
/// when that interface carries no default route.
pub fn default_gateway_for(iface: &str) -> Option<Ipv4Addr> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_default_gateway(&table, iface)
}

/// parse_default_gateway reads the table at /proc/net/route (Linux only).
///
/// Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
/// The destination and gateway are 32-bit values printed as hex in host byte
/// order, so the gateway value must be byte-swapped to read as an address.
pub fn parse_default_gateway(table: &str, iface: &str) -> Option<Ipv4Addr> {
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        if fields[0] != iface {
            continue;
        }
        if fields[1] != "00000000" {
            continue; // not the default route
        }
        let flags = u32::from_str_radix(fields[3], 16).ok()?;
        if flags & 0x2 == 0 {
            continue; // RTF_GATEWAY is not set: a device route, not a gateway
        }
        let gateway = u32::from_str_radix(fields[2], 16).ok()?;
        if gateway == 0 {
            continue;
        }
        return Some(Ipv4Addr::from(gateway.swap_bytes()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t01D019AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
eth0\t000019AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";

    #[test]
    fn reads_the_default_gateway_and_swaps_byte_order() {
        // 01D019AC little-endian is 172.25.208.1
        assert_eq!(
            parse_default_gateway(TABLE, "eth0"),
            Some(Ipv4Addr::new(172, 25, 208, 1))
        );
    }

    #[test]
    fn ignores_other_interfaces() {
        assert_eq!(parse_default_gateway(TABLE, "eth1"), None);
    }

    #[test]
    fn ignores_non_default_and_device_routes() {
        let no_default = "Iface\tDestination\tGateway \tFlags\neth0\t000019AC\t00000000\t0001\n";
        assert_eq!(parse_default_gateway(no_default, "eth0"), None);
    }
}

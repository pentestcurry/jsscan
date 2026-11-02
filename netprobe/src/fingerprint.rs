//! Device fingerprinting that does not need a packet: TTL to OS family, and MAC
//! prefix to vendor from an optional operator-supplied OUI file.
//!
//! The OUI file is deliberately external. Vendors change weekly and an embedded
//! table would either rot or bloat the binary; `--oui-file` accepts the IEEE
//! `oui.csv` form or a plain `AA:BB:CC Vendor` list.

use std::collections::HashMap;
use std::fs;

pub struct Oui {
    map: HashMap<[u8; 3], String>,
}

impl Oui {
    pub fn empty() -> Oui {
        Oui {
            map: HashMap::new(),
        }
    }

    pub fn load(path: &str) -> Result<Oui, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let mut oui = Oui::empty();
        for line in text.lines() {
            if let Some((prefix, vendor)) = parse_oui_line(line) {
                oui.map.entry(prefix).or_insert(vendor);
            }
        }
        Ok(oui)
    }

    pub fn lookup(&self, mac: &str) -> Option<String> {
        let prefix = mac_prefix(mac)?;
        self.map.get(&prefix).cloned()
    }
}

/// mac_prefix takes the first three octets of a MAC in any of the common
/// spellings (`aa:bb:cc:...`, `aa-bb-cc-...`, `aabbcc...`).
pub fn mac_prefix(mac: &str) -> Option<[u8; 3]> {
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() < 6 {
        return None;
    }
    let parse = |i: usize| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok();
    Some([parse(0)?, parse(1)?, parse(2)?])
}

/// parse_oui_line accepts `AABBCC,Vendor` (IEEE oui.csv), `AA:BB:CC Vendor`,
/// and `AA-BB-CC   (hex) Vendor`. Anything else yields None.
pub fn parse_oui_line(line: &str) -> Option<([u8; 3], String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut split = line.splitn(2, [',', ' ', '\t']);
    let first = split.next()?.trim();
    let mut rest = split.next()?.trim();
    if rest.starts_with("(hex)") {
        rest = rest.trim_start_matches("(hex)").trim();
    }
    if rest.is_empty() {
        return None;
    }
    let hex: String = first.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 6 {
        return None;
    }
    let parse = |i: usize| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok();
    Some(([parse(0)?, parse(1)?, parse(2)?], rest.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ieee_csv_and_colon_forms() {
        let (p, v) = parse_oui_line("AABBCC,Example Networks").expect("csv form");
        assert_eq!(p, [0xaa, 0xbb, 0xcc]);
        assert_eq!(v, "Example Networks");

        let (p, v) = parse_oui_line("AA:BB:CC Some Vendor").expect("colon form");
        assert_eq!(p, [0xaa, 0xbb, 0xcc]);
        assert_eq!(v, "Some Vendor");

        let (p, _) = parse_oui_line("AA-BB-CC   (hex) Dash Vendor").expect("dash form");
        assert_eq!(p, [0xaa, 0xbb, 0xcc]);
    }

    #[test]
    fn rejects_lines_without_a_vendor_or_prefix() {
        assert!(parse_oui_line("").is_none());
        assert!(parse_oui_line("# comment").is_none());
        assert!(parse_oui_line("AABBCC").is_none());
        assert!(parse_oui_line("XYZ Vendor").is_none());
    }

    #[test]
    fn mac_prefix_accepts_common_spellings() {
        assert_eq!(mac_prefix("aa:bb:cc:dd:ee:ff"), Some([0xaa, 0xbb, 0xcc]));
        assert_eq!(mac_prefix("AA-BB-CC-DD-EE-FF"), Some([0xaa, 0xbb, 0xcc]));
        assert_eq!(mac_prefix("aabbccddeeff"), Some([0xaa, 0xbb, 0xcc]));
        assert_eq!(mac_prefix("aa:bb"), None);
    }
}

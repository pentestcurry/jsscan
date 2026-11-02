//! The SSRF guard's classification table.
//!
//! Every entry here is a range the Go implementation refuses, plus the public
//! addresses that must survive. A guard is only as good as the list it checks, and
//! this list is the whole control: one missing prefix means a scanner that will
//! happily crawl a metadata endpoint.
#![allow(clippy::expect_used)]

use std::net::IpAddr;

use jsscan_net::netguard::is_public;

fn blocked(address: &str) {
    let ip: IpAddr = address.parse().expect("test address");
    assert!(!is_public(ip), "{address} must be refused");
}

fn allowed(address: &str) {
    let ip: IpAddr = address.parse().expect("test address");
    assert!(is_public(ip), "{address} must be allowed");
}

#[test]
fn blocked_prefixes_are_refused() {
    // CGNAT, the three TEST-NETs, benchmarking, and the reserved block — the ones
    // `is_private()` does not cover.
    for address in [
        "100.64.0.1",
        "100.127.255.254",
        "192.0.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "198.19.255.254",
        "198.51.100.1",
        "203.0.113.1",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        blocked(address);
    }
}

#[test]
fn private_and_special_v4_are_refused() {
    for address in [
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
    ] {
        blocked(address);
    }
}

#[test]
fn public_v4_is_allowed() {
    for address in ["8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1"] {
        allowed(address);
    }
}

#[test]
fn special_v6_is_refused() {
    for address in [
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "2001:db8::1",
        "ff02::1",
    ] {
        blocked(address);
    }
}

#[test]
fn public_v6_is_allowed() {
    allowed("2606:4700:4700::1111");
    allowed("2001:4860:4860::8888");
}

#[test]
fn a_v4_mapped_v6_address_is_judged_as_its_v4_address() {
    // ::ffff:127.0.0.1 is loopback wearing a v6 hat. Judging it as v6 would pass.
    blocked("::ffff:127.0.0.1");
    blocked("::ffff:192.168.1.1");
    allowed("::ffff:8.8.8.8");
}

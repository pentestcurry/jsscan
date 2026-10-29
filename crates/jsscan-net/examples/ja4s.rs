//! Print the JA4S for a synthesized TLS 1.3 ServerHello, for the Go diff.
//!
//!   cargo run -q -p jsscan-net --example ja4s

use jsscan_net::ja4s::{ja4s, parse_server_hello};

fn main() {
    let extensions: Vec<u8> = vec![
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions
        0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2', // ALPN h2
    ];

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0x00);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = vec![0x02];
    handshake.extend_from_slice(&[
        (body.len() >> 16) as u8,
        (body.len() >> 8) as u8,
        body.len() as u8,
    ]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x03];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);

    let hex: String = record.iter().map(|byte| format!("{byte:02x}")).collect();
    println!("HEX={hex}");

    match parse_server_hello(&record) {
        Some(hello) => println!("RUST_JA4S={}", ja4s(&hello)),
        None => println!("RUST_JA4S=<unparsed>"),
    }
}

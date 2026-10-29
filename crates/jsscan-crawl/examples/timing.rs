//! Where the time goes in one fetch.
//!
//! Run: `cargo run --release --example timing -- https://www.iana.org/`
//!
//! Deliberately not a test: it needs the network, and a timing assertion in CI is a
//! flake generator. It measures three things that could each explain a slow crawl —
//! the guarded connect (which includes DNS), the whole fetch, and the gap between
//! them, which is TLS plus the request plus the body read.

use std::time::Instant;

use jsscan_net::client::{profile, Stage};

fn main() {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://www.iana.org/".to_string());
    let crawl = profile(Stage::Crawl, 20);
    let user_agent = "jsscan/0.1 (timing)";

    println!("url: {url}");

    for attempt in 1..=3 {
        let start = Instant::now();
        let connected = jsscan_crawl::connect::connect(&url);
        let connect_time = start.elapsed();

        let start = Instant::now();
        let fetched = jsscan_crawl::fetch(&url, &crawl, user_agent);
        let fetch_time = start.elapsed();

        let detail = match &fetched {
            Ok(response) => format!(
                "status {} body {} bytes",
                response.status,
                response.body.len()
            ),
            Err(error) => format!("error {error}"),
        };
        println!(
            "attempt {attempt}: connect {:>8.1?} (ok={}) full {:>8.1?} — {detail}",
            connect_time,
            connected.is_ok(),
            fetch_time
        );
    }

    // Five distinct pages, to see whether per-request cost changes with a warm resolver.
    let pages = [
        "https://www.iana.org/about",
        "https://www.iana.org/domains",
        "https://www.iana.org/protocols",
        "https://www.iana.org/numbers",
        "https://www.iana.org/help",
    ];
    let start = Instant::now();
    let mut ok = 0;
    for page in pages {
        if jsscan_crawl::fetch(page, &crawl, user_agent).is_ok() {
            ok += 1;
        }
    }
    let total = start.elapsed();
    println!(
        "five pages: {:?} total, {ok} ok, {:?} each",
        total,
        total / 5
    );
}

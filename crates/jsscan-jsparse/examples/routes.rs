//! Print the route candidates the walk finds in one JavaScript file.
//!
//!   cargo run -q -p jsscan-jsparse --example routes -- internal/crawl/testdata/bundle.js [host]

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .unwrap_or_else(|| "internal/crawl/testdata/bundle.js".to_string());
    let host = args.next().unwrap_or_else(|| "example.com".to_string());

    let source = std::fs::read_to_string(&path)?;
    let source_url = format!("https://{host}/app.js");
    let in_scope = vec![host.clone()];

    let routes = jsscan_jsparse::walk::extract_routes(&source, &source_url, &host, &in_scope);
    println!("{} candidates from {path}", routes.len());
    for route in routes.iter().take(40) {
        println!(
            "  {:12} {:6} {:18} {}",
            route.candidate_type,
            if route.method.is_empty() {
                "-"
            } else {
                &route.method
            },
            route.host,
            route.url
        );
    }
    Ok(())
}

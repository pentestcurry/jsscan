//! The self-bench corpus, run against the Rust engine.
//!
//! Reproduces `TestSelfBenchCorpus` from `internal/secrets/secrets_selfbench_test.go`:
//! the CSV's `context` column selects the lexical wrapper for that row, the engine
//! scans the wrapped body, and a hit counts when `benchValueMatch` accepts it —
//! exact, or a credential-ish capture inside the row (DB-URL detectors capture the
//! password, not the URL), or the row captured longer than it reported.
//!
//!   cargo run -q -p jsscan-secrets --example corpus -- crates/jsscan-secrets/testdata/bench_self.csv

use std::collections::BTreeMap;

use jsscan_secrets::extract;

/// Stands in for real key material: base64, mixed character classes.
const PEM_BODY: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDk9x2LmQ\n\
pR3Kx7TqWv2LbF9mZ4cNi6YhJsEoU1DgXcv8zQW0mXa5";

fn main() -> std::io::Result<()> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "crates/jsscan-secrets/testdata/bench_self.csv".to_string());
    let text = std::fs::read_to_string(&path)?;

    let (mut tp, mut fp, mut fn_, mut tn) = (0usize, 0usize, 0usize, 0usize);
    let mut unknown_contexts: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();
    let mut rows = 0usize;

    for line in text.lines().skip(1) {
        let fields = split_csv(line);
        if fields.len() < 4 {
            continue;
        }
        let label = fields[0].trim().to_string();
        let category = fields[1].trim().to_string();
        let context = fields[2].trim().to_string();
        let secret = fields[3].trim().to_string();
        if secret.is_empty() {
            continue;
        }
        rows += 1;

        let body = wrap(&context, &secret);
        if body == wrap_fallback(&secret) && !matches!(context.as_str(), "plain" | "dburl") {
            *unknown_contexts.entry(context.clone()).or_insert(0) += 1;
        }

        let hits = extract(body.as_bytes(), "https://example.com/selfbench.js");
        let reported = hits.iter().any(|hit| value_match(&hit.value, &secret));
        let truth = label == "true";

        match (reported, truth) {
            (true, true) => tp += 1,
            (true, false) => {
                fp += 1;
                failures.push(format!("FP [{category}/{context}]: {secret}"));
            }
            (false, true) => {
                fn_ += 1;
                failures.push(format!("FN [{category}/{context}]: {secret}"));
            }
            (false, false) => tn += 1,
        }
    }

    let precision = if tp + fp > 0 {
        tp as f64 / (tp + fp) as f64
    } else {
        1.0
    };
    let recall = if tp + fn_ > 0 {
        tp as f64 / (tp + fn_) as f64
    } else {
        1.0
    };

    println!("rows={rows}  TP={tp}  FP={fp}  FN={fn_}  TN={tn}");
    println!("precision={precision:.4}  recall={recall:.4}");
    if !unknown_contexts.is_empty() {
        println!("contexts with no wrapper (used plain): {unknown_contexts:?}");
    }
    for failure in &failures {
        println!("  {failure}");
    }
    Ok(())
}

/// The wrapper each row's `context` column names.
fn wrap(context: &str, secret: &str) -> String {
    match context {
        "plain" | "dburl" => format!(r#"var k0 = "{secret}";"#),
        "signcall" => format!(r#"jwt.sign(payload, "{secret}");"#),
        "bearer" => format!(r#"headers = {{ Authorization: "Bearer {secret}" }}"#),
        "envfall" => format!(r#"apiKey = process.env.API_KEY || "{secret}";"#),
        "inurl" => format!(r#"fetch("https://api.example.com/auth?{secret}")"#),
        "kwsecret" => format!(r#"key_secret: "{secret}";"#),
        "pem" => format!("{secret}\n{PEM_BODY}"),
        "pemheader" => secret.to_string(),
        "pemplaceholder" => format!("{secret}\nXXXXXXXXXXXXXXXXXXXXXXXXXXXX"),
        "kw:npmrc" => format!("//registry.npmjs.org/:_authToken={secret}"),
        "kw:basicauth" => format!(r#"headers = {{ Authorization: "Basic {secret}" }}"#),
        "kw:autodesksecret" => format!(r#"autodeskSecret: "{secret}";"#),
        "kw:monday" => format!(r#"mondayToken: "{secret}";"#),
        other => match other.strip_prefix("kw:") {
            Some(provider) => format!(r#"{provider}: "{secret}";"#),
            None => wrap_fallback(secret),
        },
    }
}

fn wrap_fallback(secret: &str) -> String {
    format!(r#"var k0 = "{secret}";"#)
}

/// Accept the exact value, a capture inside the row, or a row inside the capture.
fn value_match(found: &str, secret: &str) -> bool {
    if found == secret {
        return true;
    }
    if found.len() >= 8 && secret.contains(found) {
        return true;
    }
    secret.len() >= 12 && found.contains(secret)
}

/// Comma-separated with optional double quotes.
fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut current)),
            other => current.push(other),
        }
    }
    out.push(current);
    out
}

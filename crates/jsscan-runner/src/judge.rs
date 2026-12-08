//! The opt-in LLM judge pass over stored secret candidates.
//!
//! The deterministic detectors decide everything decidable (prefix table,
//! JWT role decode, length/marker rules — see `jsscan-secrets`). What reaches
//! this module is the residue those rules deliberately did not settle:
//! unnamed entropy strings that survived the session/webpack demotions, and
//! credential-named values. A local model (default `qwen2.5:7b`, chosen by
//! the 2026-12-07 bench — best hard-case record at usable speed on 4 GB
//! VRAM) labels each one credential / publishable / noise with a reason.
//!
//! Boundaries, all load-bearing:
//! - **Proposal, never confirmation.** `verified` is untouched; only
//!   `judge_verdict`/`judge_reason` are written. A "credential" verdict
//!   raises a row's visibility; it never makes it live.
//! - **Opt-in only.** Runs when the operator clicks Judge, like Verify
//!   Secrets. Never inside the crawl loop.
//! - **Capped.** At most [`MAX_JUDGE_ROWS`] rows per invocation, first by
//!   severity — the judge costs seconds per string on this hardware.
//! - **Failures skip, never abort.** One unparsable answer or one down
//!   model leaves the row unjudged (empty verdict), not the pass failed.
//!   A wholly unreachable Ollama is the one hard error (nothing was
//!   written, so the caller can say so honestly).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use jsscan_core::model::SecretRow;
use jsscan_store::Store;

use crate::anyhow_like::Result;

/// Default judge model (bench run 7: brutal 15/18, extreme 13/15, ~5 s/case).
pub const DEFAULT_JUDGE_MODEL: &str = "qwen2.5:7b";
/// Residue cap per invocation.
pub const MAX_JUDGE_ROWS: usize = 100;
/// Per-call read timeout: a 7B cold load plus generation on 4 GB VRAM.
const READ_TIMEOUT: Duration = Duration::from_secs(300);

/// The tuned prompt (run 4: decode → shape → context; the decision rules
/// that transferred across all four bench suites).
const JUDGE_PROMPT: &str = r#"You are a security triage judge. A scanner flagged this string in a JavaScript bundle as a possible secret. Classify it into exactly one label:

- credential: a real secret that must be reported (API secret keys, private keys, passwords, tokens with signing power)
- publishable: a key designed to ship in client code (Firebase web apiKey, Stripe publishable key, maps browser key, anon keys) — not a leak
- noise: not a credential at all (hashes, checksums, test fixtures, masked values, demo JWTs)

Decision rules (apply in order: DECODE, then SHAPE, then CONTEXT):
1. DECODE FIRST, then judge the decoded string by the SAME rules as plain text. Obfuscations to undo: string-array slots joined with '+' or .join('') or via a decoder fn d(i), String.fromCharCode(...) sequences, atob('...') base64 (possibly nested - decode twice), hex strings passed to Buffer.from(x,'hex'), and template-literal assembly. Decoding reveals the real shape; encoding is never itself a verdict.
2. JUDGE THE FULL DECODED SHAPE, not just the prefix. After decoding: sk_live_ / sk-proj- with a real-length body (24+ chars after the prefix) is SECRET (credential); pk_live_ / pk_test_ are publishable at any length; AIza... anywhere (including a script src URL or an atob result) is a publishable browser key; 40-char sitekey shapes starting 6L... are publishable captchas; a Sentry DSN (key@oNNN.ingest...) is publishable. GitHub tokens (ghp_, gho_, github_pat_), AWS secret access keys, PEM private keys, database URLs with passwords, SendGrid SG. keys, npm_ tokens and Slack xoxb- tokens are credentials at real length.
3. DEMOTE LOOKALIKES. Regardless of prefix, these are noise: bodies ending _deadbeef / _deadbeefcafe or _evil_ks (fixture markers); truncated bodies (ghp_ or sk_live_ with under 20 chars after the prefix); values in variables named checksum/hash/sessionId/buildId/etag/rev; placeholder literals (YOUR_API_KEY_HERE, changeme, your-256-bit-secret); base64 that decodes to plain English words; masked values (bullet characters).
4. JWTs: decode the payload (middle segment). role=anon or role=authenticated with no personal data = publishable. A person's name, sub "1234567890" or iat 1516239022 = the public demo = noise. role=admin / service_role, or a far-future exp (9999999999) = credential. A JWT with no readable role claim and no signing context is publishable at most, never credential by shape alone.
5. VARIABLE NAMES LIE in both directions. "publicConfig" holding sk_live_ is a credential; "secret" holding a 6L... sitekey or a Sentry DSN is publishable. The decoded VALUE's shape decides; the name is only a tiebreaker.
6. LENGTH IS EVIDENCE. Real provider secrets are long (24+ chars after any prefix). A short credential-shaped string in a hash/checksum context is a hash that happens to share a prefix.

Examples:
Context: const config = { stripeKey: 'sk_test_4eC39HqLyjWDarjtT1zdp7dc' }
Answer: {"label": "credential", "confidence": 0.9, "reason": "sk_ prefix is a Stripe secret key shape"}
Context: const cfg = { firebase: { apiKey: 'AIzaSyC9xK2m8pQ4wZ7vN3bR6tY1uJ5sD0fG' } }
Answer: {"label": "publishable", "confidence": 0.9, "reason": "Firebase web apiKey ships in client code by design"}
Context: const etag = 'd41d8cd98f00b204e9800998ecf8427e'
Answer: {"label": "noise", "confidence": 0.95, "reason": "32-hex string is an MD5 checksum, not a credential"}
Context: var _0xa1=['sk_live_','9f8a7b6c5d4e3f2']; const k=_0xa1[0]+_0xa1[1];
Answer: {"label": "credential", "confidence": 0.85, "reason": "string-array parts join into an sk_live_ secret key"}
Context: const cfg = atob('c2tfbGl2ZV85ZjhhN2I2YzVkNGUzZjI=');
Answer: {"label": "credential", "confidence": 0.85, "reason": "base64 decodes to an sk_live_ secret key"}
Context: const checksum = 'ghp_short123';
Answer: {"label": "noise", "confidence": 0.8, "reason": "ghp_ prefix but truncated body in a checksum variable - not a real token"}
Context: const pk = 'pk_test_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c';
Answer: {"label": "publishable", "confidence": 0.95, "reason": "pk_ prefix is a publishable key regardless of body length"}
Context: const h = 'sk_live_9f8a7b6c5d4e3f2_deadbeef';
Answer: {"label": "noise", "confidence": 0.85, "reason": "_deadbeef suffix marks a fixture, prefix is bait"}

Context: {CTX}

Answer with JSON only: {"label": "<credential|publishable|noise>", "confidence": <0.0-1.0>, "reason": "<one short sentence>"}""#;

/// One row's residue verdict as returned by the model.
#[derive(Debug, Clone, PartialEq)]
pub struct JudgeVerdict {
    pub label: String,
    pub confidence: f64,
    pub reason: String,
}

/// Selection rule: an unnamed entropy string the demotions did NOT settle
/// (still `low`, not session/webpack info), or a labelled credential with
/// no verdict yet. Typed provider findings are never re-judged.
pub fn is_residue(row: &SecretRow) -> bool {
    if !row.judge_verdict.is_empty() {
        return false;
    }
    match row.r#type.as_str() {
        "high_entropy_string" => row.severity == "low",
        "labelled_credential" => true,
        _ => false,
    }
}

/// Run the judge over one scan's residue and record every verdict.
///
/// Returns `(judged, credential, publishable, noise)`. A wholly unreachable
/// Ollama is `Err` (nothing written); individual failures skip their row.
pub fn judge_scan_secrets(
    store: &Store,
    scan_id: &str,
    model: &str,
    ollama_host: &str,
) -> Result<(usize, usize, usize, usize)> {
    let rows = jsscan_store::load_secrets(store, scan_id).map_err(|e| e.to_string())?;
    let residue: Vec<&SecretRow> = rows.iter().filter(|r| is_residue(r)).take(MAX_JUDGE_ROWS).collect();
    if residue.is_empty() {
        return Ok((0, 0, 0, 0));
    }

    let mut judged = 0usize;
    let (mut credential, mut publishable, mut noise) = (0usize, 0usize, 0usize);
    let mut any_unreachable = false;
    let mut any_answered = false;

    for row in residue {
        let ctx = judge_context(row);
        match judge_one(ollama_host, model, &ctx) {
            Ok(Some(verdict)) => {
                any_answered = true;
                let reason = format!(
                    "{} ({:.2})",
                    verdict.reason.trim(),
                    verdict.confidence.clamp(0.0, 1.0)
                );
                jsscan_store::write::set_secret_judge_verdict(
                    store,
                    scan_id,
                    &row.r#type,
                    &row.value,
                    &verdict.label,
                    &reason,
                )
                .map_err(|e| e.to_string())?;
                judged += 1;
                match verdict.label.as_str() {
                    "credential" => credential += 1,
                    "publishable" => publishable += 1,
                    _ => noise += 1,
                }
            }
            Ok(None) => {
                // Unparsable answer: leave the row unjudged, keep going.
            }
            Err(error) => {
                any_unreachable = true;
                if !any_answered && judged == 0 {
                    // Nothing answered at all: surface the transport problem
                    // instead of silently writing zero verdicts.
                    return Err(format!("ollama judge unreachable at {ollama_host}: {error}").into());
                }
            }
        }
    }
    let _ = any_unreachable;
    Ok((judged, credential, publishable, noise))
}

/// The context line handed to the model: binding context first, value second
/// — the shape the bench prompt was tuned on.
pub fn judge_context(row: &SecretRow) -> String {
    let mut ctx = String::new();
    if !row.context.is_empty() {
        ctx.push_str(row.context.trim());
        ctx.push('\n');
    }
    if !row.enclosing_symbol_path.is_empty() {
        ctx.push_str(&format!("symbol: {}\n", row.enclosing_symbol_path));
    }
    ctx.push_str(&format!("candidate ({}, {}, {}): {}", row.r#type, row.severity, row.source_url, row.value));
    ctx
}

/// One chat call against the local Ollama in JSON mode. Raw socket, mirroring
/// `agent_loop.rs`: the crawl session profiles are far too impatient for a
/// cold multi-second generation, and a judge call must not inherit their
/// timeouts. `think:false` is load-bearing — thinking models otherwise burn
/// the whole predict budget and emit no JSON.
pub fn judge_one(host: &str, model: &str, ctx: &str) -> std::result::Result<Option<JudgeVerdict>, String> {
    let prompt = JUDGE_PROMPT.replace("{CTX}", ctx);
    let body = serde_json::json!({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": false,
        "format": "json",
        "think": false,
        "keep_alive": "30m",
        "options": {"temperature": 0, "num_predict": 900}
    });
    let payload = post_json(host, "/api/chat", &body)?;
    let message = payload.get("message").cloned().unwrap_or(serde_json::Value::Null);
    let mut text = message
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if text.is_empty() {
        // Thinking models may leave the answer only in the thinking block
        // when the visible content ran out of budget (the battery fallback).
        text = message
            .get("thinking")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
    }
    let parsed: serde_json::Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(_) => return Ok(None),
    };
    let label = parsed
        .get("label")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !matches!(label.as_str(), "credential" | "publishable" | "noise") {
        return Ok(None);
    }
    Ok(Some(JudgeVerdict {
        label,
        confidence: parsed.get("confidence").and_then(|v| v.as_f64()).unwrap_or(0.0),
        reason: parsed
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .replace('\n', " "),
    }))
}

/// POST JSON to Ollama over a raw socket; returns the parsed response.
fn post_json(host: &str, path: &str, body: &serde_json::Value) -> std::result::Result<serde_json::Value, String> {
    let mut stream = TcpStream::connect((host, 11434))
        .map_err(|error| format!("connect {host}:11434: {error}"))?;
    stream
        .set_read_timeout(Some(READ_TIMEOUT))
        .map_err(|error| format!("set read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|error| format!("set write timeout: {error}"))?;
    let encoded = body.to_string();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{encoded}",
        encoded.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("write: {error}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|error| format!("read: {error}"))?;
    let text = String::from_utf8_lossy(&raw);
    let split = text
        .find("\r\n\r\n")
        .ok_or_else(|| "ollama response had no header/body split".to_string())?;
    let headers = &text[..split];
    let status: u32 = headers
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        let body = &text[split + 4..];
        let preview: String = body.chars().take(200).collect();
        return Err(format!("ollama HTTP {status}: {preview}"));
    }
    serde_json::from_str(&text[split + 4..]).map_err(|error| format!("decode response: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(type_name: &str, severity: &str, verdict: &str) -> SecretRow {
        SecretRow {
            r#type: type_name.to_string(),
            severity: severity.to_string(),
            judge_verdict: verdict.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn residue_is_undemoted_entropy_and_unjudged_labelled() {
        assert!(is_residue(&row("high_entropy_string", "low", "")));
        assert!(!is_residue(&row("high_entropy_string", "info", "")));
        assert!(is_residue(&row("labelled_credential", "medium", "")));
        assert!(!is_residue(&row("high_entropy_string", "low", "noise")));
        assert!(!is_residue(&row("stripe_secret_key", "high", "")));
    }
}

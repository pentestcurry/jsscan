//! Go's detection tests, ported. This batch covers the core extraction, the
//! feature/precision rules, base64 and the decode pass, the note/filter helpers
//! and the corpus claims — the P0 suites that need no fixtures or network.

use std::collections::BTreeMap;

use base64::Engine;

use crate::contextlabel::{extract_with_labels, HIGH_ENTROPY_TYPE, LABELLED_CREDENTIAL_TYPE};
use crate::engine::{extract, extract_typed, Hit};
use crate::{is_public_by_design, looks_like_identifier, note_for};

const CORPUS_KEY: &str = "aB3xK9mQ7pR2wT8zL4vN6sY1";
const URL: &str = "https://example.com/app.js";

fn scan(body: &str) -> Vec<Hit> {
    extract(body.as_bytes(), URL)
}

fn has_type(hits: &[Hit], ty: &str) -> bool {
    hits.iter().any(|hit| hit.type_name == ty)
}

fn has_value(hits: &[Hit], value: &str) -> bool {
    hits.iter().any(|hit| hit.value == value)
}

fn types_for<'a>(hits: &'a [Hit], value: &str) -> Vec<&'a str> {
    hits.iter()
        .filter(|hit| hit.value == value)
        .map(|hit| hit.type_name)
        .collect()
}

fn b64(value: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(value.as_bytes())
}

#[test]
fn test_extract_secrets() {
    let found = scan(r#"const secret = "sk_live_abcdefghijklmnopqrstuvwxyz";"#);
    assert!(!found.is_empty(), "expected at least one secret");
}

#[test]
fn test_false_positive_scoped_to_value() {
    let body = r#"const id="550e8400-e29b-41d4-a716-446655440000";const k="sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUAA";"#;
    let found = scan(body);
    assert!(
        has_type(&found, "anthropic_api_key"),
        "anthropic key suppressed by an unrelated UUID: {found:?}"
    );
}

#[test]
fn test_new_detector_patterns() {
    let cases = [
        (
            "openai",
            r#"x="sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd";"#,
            "openai_api_key",
        ),
        (
            "anthropic",
            r#"x="sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUAA";"#,
            "anthropic_api_key",
        ),
        (
            "shopify",
            r#"t="shpat_0123456789abcdef0123456789abcdef";"#,
            "shopify_access_token",
        ),
        (
            "npm",
            r#"n="npm_0123456789abcdefghijklmnopqrstuvwxyz";"#,
            "npm_token",
        ),
        (
            "stripe_webhook",
            r#"s="whsec_0123456789abcdef0123456789abcdef";"#,
            "stripe_webhook_secret",
        ),
        (
            "google",
            r#"g="AIzaSyA0123456789abcdefghijklmnopqrstuvw";"#,
            "google_api_key",
        ),
    ];
    for (name, body, want) in cases {
        let found = scan(body);
        assert!(
            has_type(&found, want),
            "{name}: missing {want} in {found:?}"
        );
    }
}

#[test]
fn test_common_word_junk_rejected() {
    for junk in ["myApiKeyForTestingUserAccount", "s3cRETsampLEvaluE12345x"] {
        let found = scan(&format!(r#"var k="{junk}";"#));
        assert!(
            found.is_empty(),
            "sample-style value {junk:?} reported: {found:?}"
        );
    }
    let real = "Xk7Bp2Qr9WmT5NvJ3HzLd4Fq";
    let found = scan(&format!(r#"var k="{real}";"#));
    assert!(
        has_value(&found, real),
        "real random value not reported: {found:?}"
    );
}

#[test]
fn test_high_entropy_escapes_word_filter() {
    let value = "grQ9mT4kZ7xWpNbR2vJcLd5Yh8sF3uE6token1qA0zB";
    let found = scan(&format!(r#"var k="{value}";"#));
    assert!(
        has_value(&found, value),
        "high-entropy value containing a word was dropped: {found:?}"
    );
}

#[test]
fn test_placeholder_additions() {
    for placeholder in [
        "SAMPLE_KEY_12345",
        "NOTAREALKEY000001",
        "REPLACE_WITH_YOURS",
    ] {
        let found = scan(&format!(r#"db_password: "{placeholder}""#));
        assert!(
            found.is_empty(),
            "placeholder {placeholder:?} reported: {found:?}"
        );
    }
}

#[test]
fn test_env_fallback_default_detected() {
    let found = scan(r#"apiKey = process.env.API_KEY || "j83Kd92LmZqOs01AvTc4Wn5E";"#);
    assert!(
        has_type(&found, "env_fallback_secret"),
        "env fallback not reported: {found:?}"
    );
    for hit in &found {
        if hit.type_name == "env_fallback_secret" {
            assert_eq!(hit.severity, "high", "env fallback severity");
        }
    }
}

#[test]
fn test_signing_call_static_key_detected() {
    let found = scan(r#"jwt.sign(payload, "zK83mQz9LrTbVnXp4WhSdJv");"#);
    // A static key passed to jwt.sign is a signing secret: the retype upgrades
    // the sensitive_call_arg claim to jwt_signing_secret at critical.
    assert!(
        has_type(&found, "jwt_signing_secret"),
        "signing-call key not reported: {found:?}"
    );
}

#[test]
fn test_bearer_literal_detected() {
    let found = scan(r#"headers = { Authorization: "Bearer Bx83kQht94Lm2ZbWxMvN1Ck5" }"#);
    assert!(
        has_type(&found, "bearer_token"),
        "inlined bearer token not reported: {found:?}"
    );
}

#[test]
fn test_keyword_adjacent_literal_detected() {
    let found = scan(r#"var runtimeCfg = { token: "Sn83kQht94Lm2ZbWx7cVfPd" };"#);
    assert!(
        has_type(&found, "credential_context_string"),
        "keyword-adjacent literal not reported: {found:?}"
    );
}

#[test]
fn test_design_tokens_and_encoded_labels_not_credential_context() {
    let body = r#"var chartCfg = {
        token: "Nifty%2050",
        secret: "NIFTY%20MID%20SELECT",
        apikey: "bottom-left",
        bearer: "cryptoOptsSignJwt",
        password: "3413275019",
        refreshToken: "Sn83kQht94Lm2ZbWx7cVfPd"
    };"#;
    let found = scan(body);
    for hit in &found {
        assert_ne!(
            hit.type_name, "credential_context_string",
            "data value {:?} reported as a credential",
            hit.value
        );
    }
    assert!(
        has_value(&found, "Sn83kQht94Lm2ZbWx7cVfPd"),
        "the real mixed-alphabet value was dropped: {found:?}"
    );
}

#[test]
fn test_context_detector_does_not_steal_claimed_values() {
    let found = scan(&format!(r#"apiKey: "{CORPUS_KEY}""#));
    let types = types_for(&found, CORPUS_KEY);
    assert_eq!(types, vec!["api_key"], "context detector changed the claim");
}

#[test]
fn test_google_key_capped_as_public_by_design() {
    let value = "AIzaSyBCuw6jnw5EEPX-01lPcuAPXQxJzdzdP8E";
    let found = scan(&format!(r#"google_api_key="{value}";"#));
    assert!(
        has_type(&found, "google_api_key"),
        "Google key missing: {found:?}"
    );
    for hit in &found {
        if hit.value == value {
            assert_eq!(hit.severity, "low", "public-by-design severity");
            assert!(
                hit.description.contains("public-by-design"),
                "description missing the note: {hit:?}"
            );
        }
    }
}

#[test]
fn test_sentry_dsn_detected_low() {
    let found = scan(r#"dsn = "https://0123456789abcdef0123456789abcdef@sentry.io/1234";"#);
    assert!(
        has_type(&found, "sentry_dsn"),
        "Sentry DSN not reported: {found:?}"
    );
    for hit in &found {
        if hit.type_name == "sentry_dsn" {
            assert_eq!(hit.severity, "low", "Sentry DSN severity");
        }
    }
}

#[test]
fn test_config_like_source_lowers_entropy_floor() {
    let weak = "gghhiijjkkmmooppGGHHII00";
    let body = format!(r#"cfg="{weak}";"#);
    let from_config = extract(body.as_bytes(), "https://example.com/app/config.env");
    assert!(
        !from_config.is_empty(),
        "weak key in a config file not reported"
    );
    assert!(
        from_config[0].description.contains("from config-like file"),
        "finding not labelled with its source: {:?}",
        from_config[0]
    );
    assert!(
        scan(&body).is_empty(),
        "weak key from a plain JS chunk reported: {:?}",
        scan(&body)
    );
}

#[test]
fn test_value_inside_url_noted() {
    let found = scan(r#"fetch("https://api.example.com/auth?api_token=Sn83kQht94Lm2ZbWx7cVfPd")"#);
    assert!(
        has_type(&found, "credential_in_url"),
        "token-in-URL not reported: {found:?}"
    );
    for hit in &found {
        if hit.type_name == "credential_in_url" {
            assert_eq!(hit.severity, "medium", "credential-in-URL severity");
        }
    }
}

#[test]
fn test_slack_detector_requires_xox_prefix() {
    let junk = [
        "https://www.airship.com/blog/the-deliverator-slack-bot-building-on-top-of-urban-commuters",
        "const postEventsDisabledTarget = document.querySelector('#slack-integration-post-events');",
        "Slack-SaaS-Ops-Integration-Guide",
    ];
    for body in junk {
        let found = extract(body.as_bytes(), "https://example.com/sitemap.xml");
        assert!(
            found.is_empty(),
            "slug phrase reported as Slack token: {found:?}"
        );
    }
    let found = scan(r#"window.SLACK_TOKEN="xoxb-421196540459-729948633185-ab1c2d3e4f5g"?"#);
    assert!(
        has_type(&found, "slack_token"),
        "real xoxb token not reported: {found:?}"
    );
}

#[test]
fn test_react_prop_types_secret_not_claimed() {
    let body = r#"module.exports.requirebras = ReactPropTypesSecret;
/** @type {string} */
var ReactPropTypesSecret = 'SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED';
"#;
    let found = extract(body.as_bytes(), "https://example.com/react.js");
    assert!(
        found.is_empty(),
        "React PropTypes constant reported: {found:?}"
    );
}

#[test]
fn test_aws_access_key_id_shape_is_case_sensitive() {
    for body in [
        r#"awsAccessKeyId: "AKiAdEDZ0MWQnPO8""#,
        r#"AWS_ACCESS_KEY_ID="AKIAqgCyALoAYABoAGAA""#,
    ] {
        let found = scan(body);
        assert!(found.is_empty(), "mixed-case AWS ID reported: {found:?}");
    }
    let found = scan(r#"awsAccessKeyId: "AKIAIOSFODNN7EXAMPLE""#);
    assert!(
        has_type(&found, "aws_access_key_id"),
        "true-shape AWS ID not reported: {found:?}"
    );
}

#[test]
fn test_base64_wrapped_secrets_are_found() {
    let inner = format!(r#"{{"apiKey":"{CORPUS_KEY}"}}"#);
    let body = format!(r#"var cfg=atob("{}");"#, b64(&inner));
    let found = scan(&body);
    let hit = found
        .iter()
        .find(|hit| hit.value == CORPUS_KEY)
        .unwrap_or_else(|| panic!("key inside the base64 blob not reported: {found:?}"));
    assert_eq!(hit.type_name, "api_key", "decoded key type");
    assert!(
        hit.description.contains("base64-decoded"),
        "decoded finding not labelled: {hit:?}"
    );
    assert!(
        hit.severity != "critical" && hit.severity != "high",
        "decoded finding kept severity {:?}",
        hit.severity
    );
}

#[test]
fn test_base64_binary_is_not_scanned_as_text() {
    let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==";
    let body = format!(r#"var img="data:image/png;base64,{png}";"#);
    for hit in scan(&body) {
        assert!(
            !hit.description.contains("base64-decoded"),
            "binary blob scanned as text: {hit:?}"
        );
    }
}

#[test]
fn test_base64_is_not_decoded_recursively() {
    // Contract changed 2026-12-07: the unwrap now goes two levels (budget-
    // shared, depth-capped by construction in `extract`); a third level
    // stays out. The key inside a doubly-encoded blob is therefore found;
    // the same key inside a triply-encoded blob is not.
    let once = b64(&format!(r#"{{"apiKey":"{CORPUS_KEY}"}}"#));
    let twice = b64(&once);
    let body2 = format!(r#"var cfg="{twice}";"#);
    assert!(
        scan(&body2).iter().any(|hit| hit.value == CORPUS_KEY),
        "key recovered from a doubly-encoded blob (new depth-2 contract)"
    );

    let thrice = b64(&twice);
    let body3 = format!(r#"var cfg="{thrice}";"#);
    for hit in scan(&body3) {
        assert_ne!(
            hit.value, CORPUS_KEY,
            "key recovered from a triply-encoded blob (depth cap)"
        );
    }
}

#[test]
fn test_decode_pass_finds_decoded_secrets() {
    let cases = [
        ("folded", r#"var k = "AKIA" + "TN7ZQ4RD8VXP1KMB";"#),
        ("folded three", r#"var k = "AKIA" + "TN7ZQ" + "4RD8VXP1KMB";"#),
        (
            "charcode",
            "var k = String.fromCharCode(65,75,73,65,84,78,55,90,81,52,82,68,56,86,88,80,49,75,77,66);",
        ),
        (
            "escape",
            r#"var k = "\x41\x4b\x49\x41\x54\x4e\x37\x5a\x51\x34\x52\x44\x38\x56\x58\x50\x31\x4b\x4d\x42";"#,
        ),
        (
            "percent",
            r#"var k = decodeURIComponent("AKIA%54%4E%37%5A%51%34%52%44%38%56%58%50%31%4B%4D%42");"#,
        ),
    ];
    for (name, body) in cases {
        let found = scan(body);
        let hit = found
            .iter()
            .find(|hit| hit.type_name == "aws_access_key_id")
            .unwrap_or_else(|| panic!("{name}: no AWS key found in {body:?}: {found:?}"));
        assert_eq!(hit.value, "AKIATN7ZQ4RD8VXP1KMB", "{name}: recovered value");
        assert!(
            hit.severity != "critical" && hit.severity != "high",
            "{name}: severity {:?} not capped",
            hit.severity
        );
        assert!(
            hit.description.contains("decoded:"),
            "{name}: description {:?} does not name the technique",
            hit.description
        );
    }
}

#[test]
fn test_decode_pass_does_not_invent_findings() {
    for body in [
        "var k = String.fromCharCode(65,75,73);",
        r#"var k = decodeURIComponent("not%20a%20key");"#,
        r#"var k = "\x41\x4b\x49\x41";"#,
        r#"var msg = "hello" + " world" + " again" + " and more";"#,
        "var n = 1 + 2 + 3;",
    ] {
        for hit in scan(body) {
            assert_ne!(
                hit.type_name, "aws_access_key_id",
                "body {body:?} produced a key finding: {hit:?}"
            );
            assert!(
                !hit.description.contains("decoded:"),
                "body {body:?} produced a decoded finding: {hit:?}"
            );
        }
    }

    let literal = r#"var k = "AKIATN7ZQ4RD8VXP1KMB";"#;
    let count = scan(literal)
        .iter()
        .filter(|hit| hit.type_name == "aws_access_key_id")
        .count();
    assert_eq!(count, 1, "a literal key was reported {count} times");
}

#[test]
fn test_typed_only_scan_skips_the_entropy_family() {
    let body = b"X-Api-Key: AKIATN7ZQ4RD8VXP1KMB\nX-Trace: \"St8wR2kQ5vXz1LbN4mH6JdK9pF3gY7cW\"\n";
    let full = extract(body, "https://example.com/");
    let typed = extract_typed(body, "https://example.com/");

    assert!(full
        .iter()
        .any(|hit| hit.type_name == "high_entropy_string"));
    assert!(full.iter().any(|hit| hit.type_name == "aws_access_key_id"));
    assert!(
        typed
            .iter()
            .all(|hit| hit.type_name != "high_entropy_string"),
        "the typed scan reported an entropy string: {typed:?}"
    );
    assert_eq!(typed.len(), 1, "typed scan = {typed:?}");
    assert_eq!(typed[0].type_name, "aws_access_key_id");
}

#[test]
fn test_aws_key_shape_inside_base64_blob_is_not_a_key() {
    let blob = "KwAAAAAAAACA4AUD0AADAgAAACAAAAAAAIABAAGAAaABgAGgAYgBqAF8AZwBgAGgAcQB5AHUAfQCFAI0AlQCdAKIAqgCyALoAYABoAGAAaABgAGgAwgDKAGAAaADGAM4A0wDbAOEA6QDxAPkAAQEJAQ8BFwF1AH0AHAE";
    let body = format!(r#"var m="{blob}";"#);
    for hit in scan(&body) {
        assert!(
            hit.type_name != "aws_access_key_id" && hit.type_name != "aws_secret_access_key",
            "base64 run reported as {} ({}): {hit:?}",
            hit.type_name,
            hit.severity
        );
    }
}

#[test]
fn test_aws_key_shape_still_reports() {
    let found = scan(r#"var awsId="AKIAIOSFODNN7EXAMPLE";"#);
    assert!(
        has_type(&found, "aws_access_key_id"),
        "AWS key not reported: {found:?}"
    );
}

#[test]
fn test_password_pattern_rejects_message_copy() {
    let found =
        scan(r#"el.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");"#);
    for hit in &found {
        assert!(
            hit.type_name != "password" && hit.type_name != "db_password",
            "UI copy reported as {}: {hit:?}",
            hit.type_name
        );
    }
}

#[test]
fn test_password_pattern_still_reports_credentials() {
    let found = scan(r#"var dbPass = "Hx8m3Rt9Yp2Ld6Nv4Hx8Bs1q""#);
    assert!(
        has_value(&found, "Hx8m3Rt9Yp2Ld6Nv4Hx8Bs1q"),
        "password credential not reported: {found:?}"
    );
    // Parens are legal password characters — only call-shaped fragments
    // like ").concat(" are source text, not secrets (Go's precision test
    // pins the same positive).
    let found = scan(r#"password: "p@ss(word)123!""#);
    assert!(
        has_value(&found, "p@ss(word)123!"),
        "paren password not reported: {found:?}"
    );
}

#[test]
fn test_provider_type_wins_over_bare_fallback() {
    let found = scan(r#"google_api_key="AIzaSyBCuw6jnw5EEPX-01lPcuAPXQxJzdzdP8E";"#);
    assert_eq!(found.len(), 1, "want one finding for one key: {found:?}");
    assert_eq!(found[0].type_name, "google_api_key");
}

#[test]
fn test_extract_secrets_keeps_full_value() {
    const MARKER: &str = "OhbVrpoi6gR1IfLBc7Wn3GMSJmXAPC5zUayEZwQk";
    let body = format!(r#"x="sk-ant-api03-{MARKER}";"#);
    let found = scan(&body);
    assert!(!found.is_empty(), "no secrets extracted");
    let mut intact = false;
    for hit in &found {
        assert!(
            !hit.value.contains('*'),
            "value still masked: {:?}",
            hit.value
        );
        if hit.value.contains(MARKER) {
            intact = true;
        }
    }
    assert!(intact, "full value not preserved: {found:?}");
}

#[test]
fn test_note_for_publishable_prefixes() {
    let cases = [
        (
            "stripe test publishable",
            "stripe_publishable_key",
            "pk_test_51H8abc",
            true,
            "publishable/test",
        ),
        (
            "stripe live publishable",
            "stripe_publishable_key",
            "pk_live_51H8abc",
            true,
            "publishable",
        ),
        (
            "google api key",
            "google_api_key",
            "AIzaSyD-abcdef",
            true,
            "Google API key",
        ),
        (
            "stripe secret key",
            "stripe_secret_key",
            "sk_live_51H8abc",
            false,
            "",
        ),
        ("github token", "github_token", "ghp_abcdef", false, ""),
        (
            "aws pair",
            "aws_access_key_id",
            "AKIAIOSFODNN7EXAMPLE",
            false,
            "",
        ),
    ];
    for (name, ty, value, want, substr) in cases {
        let got = note_for(ty, value);
        assert_eq!(
            !got.is_empty(),
            want,
            "{name}: note_for({ty:?}, {value:?}) = {got:?}"
        );
        if !substr.is_empty() {
            assert!(
                got.contains(substr),
                "{name}: note {got:?} does not mention {substr:?}"
            );
        }
    }
}

#[test]
fn test_is_public_by_design() {
    let cases = [
        ("stripe_publishable_key", "pk_live_abc123", true),
        ("stripe_publishable_key_test", "pk_test_abc123", true),
        (
            "high_entropy_string",
            "pk.eyJ1IjoibWFwYm94In0.signature1234567890",
            true,
        ),
        ("ga4_api_secret", "anything", true),
        (
            "google_api_key",
            "AIzaSyD-abcdefghijklmnopqrstuvwxyz12345",
            false,
        ),
        (
            "firebase_api_key",
            "AIzaSyD-abcdefghijklmnopqrstuvwxyz12345",
            false,
        ),
        ("high_entropy_string", "sk_live_51H8notPublishable", false),
        (
            "sendgrid_api_key",
            "SG.oV3nRqKzXbLmPw9yJs8k.4dT9fG2hZ7cVbXmNqWs8",
            false,
        ),
        (
            "twilio_account_sid",
            "AC0123456789abcdef0123456789abcdef",
            true,
        ),
        (
            "high_entropy_string",
            "AC0123456789abcdef0123456789abcdef",
            true,
        ),
        ("high_entropy_string", "ACnothex", false),
        ("high_entropy_string", "NRBR-0123456789abcdef012", true),
        ("high_entropy_string", "G-ABCDEF1234", true),
        ("high_entropy_string", "G-abc", false),
        (
            "high_entropy_string",
            "123-abc.apps.googleusercontent.com",
            true,
        ),
        (
            "high_entropy_string",
            "evil.apps.googleusercontent.com",
            false,
        ),
    ];
    for (ty, value, want) in cases {
        assert_eq!(
            is_public_by_design(ty, value).is_some(),
            want,
            "is_public_by_design({ty:?}, {value:?})"
        );
    }
}

#[test]
fn test_looks_like_identifier() {
    for name in [
        "access_token",
        "client_secret",
        "api_key",
        "refresh_token",
        "cryptoOptsSignJwt",
        "theme_primary_dark",
        "password_reset_token",
    ] {
        assert!(
            looks_like_identifier(name),
            "{name:?} should be an identifier"
        );
    }
    for key in [
        "aB3xK9aB3xK9aB3xK9",
        "sk_live_abc123456789",
        "abc_def123",
        "8f14e45fceea167a5a36dedd4bea2543",
    ] {
        assert!(
            !looks_like_identifier(key),
            "{key:?} must not be an identifier"
        );
    }
}

#[test]
fn test_context_detector_finds_long_credential() {
    let long = r#"var signing_key = "Abc123Def456Ghi789Jkl012Mno345Pqr678Stu901Vwx234";"#;
    // signing_key is a JWT-signing marker, so the context detector's claim is
    // retyped to jwt_signing_secret.
    assert!(
        has_type(&scan(long), "jwt_signing_secret"),
        "a 45-character credential after signing_key was not reported"
    );
    let prose = r#"var signing_key = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrst";"#;
    for hit in scan(prose) {
        assert_ne!(
            hit.type_name, "credential_context_string",
            "a long single-case word was reported as a credential: {:?}",
            hit.value
        );
    }
}

#[test]
fn test_generic_entropy_finds_unlabelled_keys() {
    let found = scan(r#"var a=["aB3xK9mQ7pR2wT8zL4vN6sY1"],b={k:"Zq7Wm3Rt9Yp2Ld6Nv4Hx8Bs1"};"#);
    for want in ["aB3xK9mQ7pR2wT8zL4vN6sY1", "Zq7Wm3Rt9Yp2Ld6Nv4Hx8Bs1"] {
        assert!(
            has_value(&found, want),
            "unlabelled high-entropy value {want:?} not reported: {found:?}"
        );
    }
}

#[test]
fn test_specific_pattern_claims_value_first() {
    let found = scan(&format!(r#"apiKey: "{CORPUS_KEY}""#));
    let types = types_for(&found, CORPUS_KEY);
    assert_eq!(types, vec!["api_key"], "want exactly [api_key]");
}

#[test]
fn test_uuid_kept_next_to_keyword_only() {
    const ID: &str = "550e8400-e29b-41d4-a716-446655440000";
    let labelled = scan(&format!(r#"apiKey: "{ID}""#));
    assert!(
        !types_for(&labelled, ID).is_empty(),
        "UUID next to a keyword was not reported: {labelled:?}"
    );
    let bare = scan(&format!(r#"var id="{ID}";"#));
    assert!(
        types_for(&bare, ID).is_empty(),
        "a bare UUID was reported: {bare:?}"
    );
}

#[test]
fn test_json_quoted_keywords_are_found() {
    let cases = [
        (format!(r#"{{"apiKey":"{CORPUS_KEY}"}}"#), "api_key"),
        (
            format!(r#"{{"client_secret":"{CORPUS_KEY}"}}"#),
            "client_secret",
        ),
        (
            format!(r#"{{"access_token":"{CORPUS_KEY}"}}"#),
            "access_token",
        ),
        (
            r#"{"aws_secret_access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}"#.to_string(),
            "aws_secret_access_key",
        ),
    ];
    for (body, want) in cases {
        let found = extract(body.as_bytes(), "https://example.com/config.json");
        assert!(
            has_type(&found, want),
            "{want} not reported from {body}: {found:?}"
        );
    }
}

// ── catalogue, precision, tier-1 smoke and the remaining corpus claims ───────

const CAT_MIXED: &str = "Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8";
const CAT_LOWER: &str = "qw3rty9pz2lm5nv8qw3rty9pz2lm5nv8qw3rty9pz2lm5nv8qw3rty9pz2lm5nv8";
const CAT_HEX: &str = "a3f5c9d1b7e2f4069a5c8d3b1e7f2c04";
const CAT_UUID: &str = "3f1a9c72-5b8e-4d06-9a12-7c4e8b05d3f9";
const CAT_UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const CAT_ALNUM: &str = "abcdefghijklmnopqrstuvwxyz0123456789";

fn cat_teams() -> String {
    "https://acme.webhook.office.com/webhookb2/12345678-1234-1234-1234-123456789012@\
     12345678-1234-1234-1234-123456789012/IncomingWebhook/\
     12345678901234567890123456789012/12345678-1234-1234-1234-123456789012"
        .replace(' ', "")
}

fn first_of_type<'a>(hits: &'a [Hit], want: &str) -> Option<&'a Hit> {
    hits.iter().find(|hit| hit.type_name == want)
}

fn types_of(hits: &[Hit]) -> Vec<&str> {
    hits.iter().map(|hit| hit.type_name).collect()
}

#[test]
fn test_catalogue_detectors_report_their_own_type() {
    let cases = vec![
        (
            "linear_api_key",
            format!(r#"var k = "lin_api_{}";"#, &CAT_LOWER[..40]),
        ),
        ("linear_client_secret", format!(r#"linear: "{CAT_HEX}";"#)),
        (
            "github_fine_grained_pat",
            r#"var k = "github_pat_11ABCDEFG0aBcDeFgHiJkLm";"#.to_string(),
        ),
        (
            "gitlab_routable_pat",
            format!(r#"var k = "glpat-{}.a1b2c3d4e";"#, &CAT_MIXED[..27]),
        ),
        (
            "bitbucket_client_id",
            format!(r#"bitbucket: "{}";"#, &CAT_LOWER[..32]),
        ),
        (
            "bitbucket_client_secret",
            format!(r#"bitbucket: "{CAT_MIXED}";"#),
        ),
        (
            "atlassian_api_token",
            format!(r#"var k = "ATATT3{}";"#, &CAT_MIXED.repeat(3)[..160]),
        ),
        (
            "notion_api_token",
            format!(r#"var k = "ntn_12345678901{}Abc";"#, &CAT_MIXED[..32]),
        ),
        (
            "mailchimp_api_key",
            format!(r#"mailchimp: "{CAT_HEX}-us12";"#),
        ),
        (
            "intercom_api_key",
            format!(r#"intercom: "{}";"#, &CAT_MIXED[..60]),
        ),
        ("hubspot_api_key", format!(r#"hubspot: "{CAT_UUID}";"#)),
        (
            "datadog_access_token",
            format!(r#"datadog: "{}";"#, &CAT_LOWER[..40]),
        ),
        (
            "microsoft_teams_webhook",
            format!(r#"var k = "{}";"#, cat_teams()),
        ),
        (
            "age_secret_key",
            format!(
                r#"var k = "AGE-SECRET-KEY-1{}";"#,
                &CAT_UPPER.repeat(2)[..58]
            ),
        ),
        (
            "http_basic_auth_header",
            r#"headers = { Authorization: "Basic dXNlcjpwYXNzd29yZA==" }"#.to_string(),
        ),
        (
            "npmrc_auth_token",
            format!("//registry.npmjs.org/:_authToken=npm_{}", &CAT_ALNUM[..36]),
        ),
    ];
    for (ty, body) in cases {
        let found = scan(&body);
        let hit = first_of_type(&found, ty)
            .unwrap_or_else(|| panic!("no {ty} reported; got {:?}", types_of(&found)));
        assert!(!hit.severity.is_empty(), "{ty}: finding has no severity");
    }
}

#[test]
fn test_catalogue_detectors_reject_near_misses() {
    let cases = vec![
        ("linear_api_key", r#"var k = "lin_api_short";"#.to_string()),
        (
            "github_fine_grained_pat",
            r#"var k = "github_pat_short";"#.to_string(),
        ),
        (
            "atlassian_api_token",
            r#"var k = "ATATT3short";"#.to_string(),
        ),
        ("notion_api_token", r#"var k = "ntn_123";"#.to_string()),
        (
            "age_secret_key",
            r#"var k = "AGE-SECRET-KEY-1short";"#.to_string(),
        ),
        (
            "gitlab_routable_pat",
            r#"var k = "glpat-short";"#.to_string(),
        ),
        (
            "linear_client_secret",
            format!(r#"linear: "{}";"#, "z".repeat(32)),
        ),
        ("bitbucket_client_id", r#"bitbucket: "short";"#.to_string()),
        (
            "bitbucket_client_secret",
            r#"bitbucket: "short";"#.to_string(),
        ),
        ("intercom_api_key", r#"intercom: "short";"#.to_string()),
        ("datadog_access_token", r#"datadog: "short";"#.to_string()),
        ("hubspot_api_key", r#"hubspot: "not-a-uuid";"#.to_string()),
        (
            "mailchimp_api_key",
            format!(r#"mailchimp: "{CAT_HEX}-zz12";"#),
        ),
        (
            "microsoft_teams_webhook",
            r#"var k = "https://outlook.office.com/webhookb2/short";"#.to_string(),
        ),
        (
            "http_basic_auth_header",
            r#"headers = { Authorization: "Basic c2hvcnQ=" }"#.to_string(),
        ),
        (
            "npmrc_auth_token",
            "//registry.npmjs.org/:_authToken=npm_short".to_string(),
        ),
    ];
    for (ty, body) in cases {
        for hit in scan(&body) {
            assert_ne!(
                hit.type_name, ty,
                "a near-miss was reported as {ty}: {hit:?}"
            );
        }
    }
}

#[test]
fn test_tier1_detectors_smoke() {
    let hdr =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let svc = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(br#"{"role":"service_role","iss":"supabase"}"#);
    let anon = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(br#"{"role":"anon","iss":"supabase"}"#);
    let sig = format!("sig{}", "A".repeat(15));

    let positives = vec![
        (
            "gocspx",
            format!(r#"clientSecret: "GOCSPX-{}""#, "aB3".repeat(10)),
            "google_oauth_client_secret",
        ),
        (
            "xapp",
            format!(
                r#"token = "xapp-1-A0123456789ABC-1234567890123-{}""#,
                "a".repeat(64)
            ),
            "slack_app_token",
        ),
        (
            "telegram",
            format!(r#"bot = "1234567890:AA{}""#, "B".repeat(33)),
            "telegram_bot_token",
        ),
        (
            "discord",
            format!(
                r#"hook: "https://discord.com/api/webhooks/123456789012345678/{}""#,
                "aB1_-".repeat(14)
            ),
            "discord_webhook_url",
        ),
        (
            "mapbox",
            format!(
                r#"mapToken = "sk.eyJ{}.{}""#,
                "A".repeat(60),
                "B".repeat(20)
            ),
            "mapbox_secret_token",
        ),
        (
            "hf",
            format!(r#"token: "hf_{}""#, "a".repeat(34)),
            "huggingface_token",
        ),
        (
            "razorpay",
            r#"key_secret: "AbCdEf0123456789AbCdEf01""#.to_string(),
            "razorpay_key_secret",
        ),
        (
            "sentry",
            format!(r#"authToken: "sntrys_{}""#, "aB3".repeat(20)),
            "sentry_auth_token",
        ),
        (
            "brevo",
            format!(r#"key = "xkeysib-{}-AbCd1234EfGh5678""#, "ab12".repeat(16)),
            "brevo_api_key",
        ),
        (
            "resend",
            format!(r#"key = "re_{}""#, "aB3".repeat(10)),
            "resend_token",
        ),
        (
            "supabase",
            format!(r#"token: "{hdr}.{svc}.{sig}""#),
            "supabase_service_role_jwt",
        ),
    ];
    for (name, body, want) in positives {
        let found = scan(&format!("{body}\n"));
        assert!(
            has_type(&found, want),
            "{name}: missing {want} (got {:?})",
            types_of(&found)
        );
    }

    let negatives = vec![
        (
            "xapp slug",
            r#"see "xapp-integration-guide""#.to_string(),
            "slack_app_token",
        ),
        (
            "discord placeholder",
            r#""https://discord.com/api/webhooks/123/abc""#.to_string(),
            "discord_webhook_url",
        ),
        (
            "razorpay identifier",
            r#"key_secret: "adminDashboardRefreshXY""#.to_string(),
            "razorpay_key_secret",
        ),
        (
            "hf short",
            r#"token: "hf_shortvalue""#.to_string(),
            "huggingface_token",
        ),
        (
            "mapbox tiny",
            r#"x = "sk.eyJsometinyshort.sig""#.to_string(),
            "mapbox_secret_token",
        ),
        (
            "gocspx lowercase",
            format!(r#"clientSecret: "gocspx-{}""#, "a".repeat(28)),
            "google_oauth_client_secret",
        ),
        (
            "supabase anon",
            format!(r#"token: "{hdr}.{anon}.{sig}""#),
            "supabase_service_role_jwt",
        ),
    ];
    for (name, body, bad) in negatives {
        let found = scan(&format!("{body}\n"));
        assert!(
            !has_type(&found, bad),
            "{name}: unexpected {bad} in {:?}",
            types_of(&found)
        );
    }
}

#[test]
fn test_openai_key_shape_is_strict() {
    for body in [
        r#"var csrf = "sk-QWERTYUIOPASDFGHJKLZXCVBNMQWERTY";"#,
        r#"a="sk-abc123def456ghi789jkl012mno345";"#,
        r#"const t = "sk-9f8e7d6c5b4a39281706f5e4d3c2b1a09";"#,
    ] {
        for hit in scan(body) {
            assert_ne!(
                hit.type_name, "openai_api_key",
                "loose sk- shape reported as a key: {:?}",
                hit.value
            );
        }
    }
    let classic = r#"var k = "sk-abcdefghij0123456789T3BlbkFJZYXWVUTSRQPONMLKJIHG";"#;
    assert!(
        has_type(&scan(classic), "openai_api_key"),
        "a classic sk- key with the T3BlbkFJ marker was not reported"
    );
    let project = format!(r#"var k = "sk-proj-{}";"#, "aB3xK9".repeat(8));
    assert!(
        has_type(&scan(&project), "openai_api_key"),
        "a sk-proj- key was not reported"
    );
    let marker_only = r#"var k = "abcdefghij0123456789T3BlbkFJZYXWVUTSRQPONMLKJIHG";"#;
    for hit in scan(marker_only) {
        assert_ne!(
            hit.type_name, "openai_api_key",
            "marker without the sk- prefix reported: {:?}",
            hit.value
        );
    }
}

#[test]
fn test_sendgrid_key_shape_is_bounded() {
    let real = r#"var k = "SG.oV3nRqKzXbLmPw9yJs8k.4dT9fG2hZ7cVbXmNqWs8";"#;
    assert!(
        has_type(&scan(real), "sendgrid_api_key"),
        "a real SG. key was not reported"
    );
    let long = format!(r#"var k = "SG.{}.{}";"#, "a".repeat(22), "b".repeat(60));
    for hit in scan(&long) {
        assert_ne!(
            hit.type_name, "sendgrid_api_key",
            "an over-long SG. token was reported: {:?}",
            hit.value
        );
    }
}

#[test]
fn test_github_token_is_case_sensitive() {
    let loose = r#"Did you see gHR_Iabcdefghij0123456789ABCDEFGHIJklmno in the log?"#;
    assert!(
        !has_type(&scan(loose), "github_token"),
        "a mixed-case gh prefix was reported"
    );
    let real = format!(r#"token = "ghp_{}""#, "A1b2C3d4E5".repeat(4));
    assert!(
        has_type(&scan(&real), "github_token"),
        "a real ghp_ token was not reported"
    );
}

#[test]
fn test_pem_requires_key_body() {
    for header in [
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ] {
        for body in [
            format!(r#"const armor = "{header}";"#),
            format!("{header}\nXXXXXXXXXXXXXXXXXXXXXXXXXXXX"),
        ] {
            for hit in extract(body.as_bytes(), "https://example.com/lib.js") {
                assert!(
                    hit.type_name != "private_key_pem" && hit.type_name != "ssh_private_key_pem",
                    "header-only/placeholder reported as {}: {header}",
                    hit.type_name
                );
            }
        }
    }
    let real = "-----BEGIN RSA PRIVATE KEY-----\n\
                MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDk9x2LmQ\n\
                pR3Kx7TqWv2LbF9mZ4cNi6YhJsEoU1DgXcv8zQW0mXa5\n\
                -----END RSA PRIVATE KEY-----";
    assert!(
        has_type(
            &extract(real.as_bytes(), "https://example.com/key.pem"),
            "private_key_pem"
        ),
        "a real PEM block was not reported"
    );
    let pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n\
               lQOYBGabcdefghij0123456789ABCDEFGHIJklmnopqrst\n\
               -----END PGP PRIVATE KEY BLOCK-----";
    assert!(
        has_type(
            &extract(pgp.as_bytes(), "https://example.com/key.asc"),
            "private_key_pem"
        ),
        "a real PGP private key block was not reported"
    );
}

#[test]
fn test_aws_presigned_credential_is_not_a_leaked_key() {
    let presigned = r#"var u = "https://bucket.s3.amazonaws.com/obj?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=abcdef0123456789";"#;
    for hit in scan(presigned) {
        assert_ne!(
            hit.type_name, "aws_access_key_id",
            "presigned credential reported as a leaked access key: {:?}",
            hit.value
        );
    }
    assert!(
        has_type(
            &scan(r#"var awsId="AKIAIOSFODNN7EXAMPLE";"#),
            "aws_access_key_id"
        ),
        "a real access key ID was not reported"
    );
}

#[test]
fn test_generic_detectors_reject_context_noise() {
    let noise = [
        (
            r#"jwt.sign(payload, "RSASSA-PKCS1-V1_5");"#,
            "sensitive_call_arg",
        ),
        (
            r#"headers = { Authorization: "Bearer api_ordermanagement_internal_auth" }"#,
            "bearer_token",
        ),
        (
            r#"fetch("https://blog.example.com/post?token=how-to-deploy")"#,
            "credential_in_url",
        ),
    ];
    for (body, ty) in noise {
        for hit in scan(body) {
            assert_ne!(hit.type_name, ty, "context noise reported as {ty}: {hit:?}");
        }
    }
    let positives = [
        (
            r#"jwt.sign(payload, "zK83mQz9LrTbVnXp4WhSdJv");"#,
            "jwt_signing_secret",
        ),
        (
            r#"headers = { Authorization: "Bearer Bx83kQht94Lm2ZbWxMvN1Ck5" }"#,
            "bearer_token",
        ),
        (
            r#"fetch("https://api.example.com/auth?apikey=aB3xK9mQ7pR2wT8zL4vN")"#,
            "credential_in_url",
        ),
    ];
    for (body, ty) in positives {
        assert!(
            has_type(&scan(body), ty),
            "genuine {ty} material dropped: {body}"
        );
    }
}

#[test]
fn test_tier1_provider_shapes_fire() {
    let cases = vec![
        (
            format!(r#"const s="GOCSPX-{}Zc6Q";"#, "Qw3rTy9P".repeat(3)),
            "google_oauth_client_secret",
        ),
        (
            format!(
                r#"t = "xapp-1-A04NE1KLW8T-3095211878242-{}""#,
                "5f9a2c7d".repeat(8)
            ),
            "slack_app_token",
        ),
        (
            format!(r#"b = "1234567890:AA{}Q""#, "Hx3rTy9P".repeat(4)),
            "telegram_bot_token",
        ),
        (
            format!(
                r#"w = "https://discord.com/api/webhooks/1102345678901234567/{}Qw3rTy""#,
                "Qw3rTy9Pz2".repeat(6)
            ),
            "discord_webhook_url",
        ),
        (
            format!(
                r#"m = "sk.eyJ{}.{}""#,
                "1IjoiYWNtZSIs".repeat(6),
                "Zq4".repeat(8)
            ),
            "mapbox_secret_token",
        ),
        (
            format!(r#"h = "hf_{}Qw""#, "Qw3r".repeat(8)),
            "huggingface_token",
        ),
        (
            format!(r#"k = "sntrys_{}""#, "Qw3rTy9Pz2Lm5Nv8".repeat(4)),
            "sentry_auth_token",
        ),
        (
            format!(
                r#"k = "xkeysib-{}-Qw3rTy9Pz2Lm5Nv8""#,
                "0123456789abcdef".repeat(4)
            ),
            "brevo_api_key",
        ),
        (
            format!(r#"k = "re_{}8E""#, "Qw3rTy9P".repeat(4)),
            "resend_token",
        ),
    ];
    for (body, ty) in cases {
        assert!(has_type(&scan(&body), ty), "{ty} not reported from {body}");
    }
}

#[test]
fn test_tier1_near_misses_stay_quiet() {
    let cases = vec![
        (
            r#"s="gocspx-aaaabbbbccccddddeeeeffff""#.to_string(),
            "google_oauth_client_secret",
        ),
        (r#""xapp-integration-guide""#.to_string(), "slack_app_token"),
        (
            r#""https://discord.com/api/webhooks/123/abc""#.to_string(),
            "discord_webhook_url",
        ),
        (
            format!(
                r#"p = "pk.eyJ{}.{}""#,
                "1IjoiYWNtZSIs".repeat(6),
                "Zq4".repeat(8)
            ),
            "mapbox_secret_token",
        ),
        (
            format!(r#"h = "hf_{}""#, "Qw3r".repeat(8)),
            "huggingface_token",
        ),
        (
            r#"key_secret: "adminDashboardRefreshXYZ""#.to_string(),
            "razorpay_key_secret",
        ),
        (
            r#"key_secret: "123456789012345678901234""#.to_string(),
            "razorpay_key_secret",
        ),
        ("sntrys_short".to_string(), "sentry_auth_token"),
        (
            format!(r#"b = "1234567890:AA{}""#, "Hx3rTy9P".repeat(4)),
            "telegram_bot_token",
        ),
        (
            format!(r#"r = "re_{}Asd""#, "QwerTyuP".repeat(3)),
            "resend_token",
        ),
    ];
    for (body, ty) in cases {
        for hit in scan(&body) {
            assert_ne!(hit.type_name, ty, "near-miss reported as {ty}: {hit:?}");
        }
    }
}

#[test]
fn test_provider_label_beats_keyword_collision() {
    let gocspx = format!("GOCSPX-{}Zc6Q", "Qw3rTy9P".repeat(3));
    let sentry = format!("sntrys_{}", "Qw3rTy9Pz2Lm5Nv8".repeat(4));
    let razorpay = "Qw3rTy9P".repeat(3);
    let cases = [
        (
            format!(r#"clientSecret: "{gocspx}""#),
            gocspx.clone(),
            "google_oauth_client_secret",
        ),
        (
            format!(r#"authToken: "{sentry}""#),
            sentry.clone(),
            "sentry_auth_token",
        ),
        (
            format!(r#"key_secret: "{razorpay}""#),
            razorpay.clone(),
            "razorpay_key_secret",
        ),
    ];
    for (body, value, want) in cases {
        let found = scan(&body);
        let labels = types_for(&found, &value);
        assert_eq!(labels, vec![want], "{body}: labels for the value");
    }
}

#[test]
fn test_supabase_service_role_is_retagged() {
    let hdr =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let sig = "Qw3rTy9Pz2Lm5Nv8Bx4Kd";
    let mk = |role: &str| {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            format!(r#"{{"role":"{role}","iss":"https://abcdefghijkl.supabase.co/auth/v1","ref":"abcdefghijklmnopqrst"}}"#)
                .as_bytes(),
        );
        format!("{hdr}.{payload}.{sig}")
    };

    let svc = mk("service_role");
    let secs = scan(&format!(r#"token: "{svc}""#));
    let found = first_of_type(&secs, "supabase_service_role_jwt").unwrap_or_else(|| {
        panic!(
            "a service_role JWT was not retagged (got {:?})",
            types_of(&secs)
        )
    });
    assert_eq!(found.value, svc);
    assert_eq!(found.severity, "critical");

    let anon = mk("anon");
    assert!(
        first_of_type(
            &scan(&format!(r#"token: "{anon}""#)),
            "supabase_service_role_jwt"
        )
        .is_none(),
        "an anon JWT was retagged as a service key"
    );
}

#[test]
fn test_generic_entropy_rejects_bundle_noise() {
    let cases = [
        ("lowercase word", "abcdefghijklmnopqrstuvwxyzabcd"),
        ("class list", "flexitems-centerjustify-betweenpxpy"),
        ("asset path", "/assets/build/main.8f2a1c9d4e7b3a6f.js"),
        ("url", "https://cdn.example.com/bundle.a1b2c3d4e5f6.js"),
        ("digit run", "12345678901234567890123456789012"),
        ("repeated char", "aaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ("too short", "aB3xK9mQ7pR2"),
    ];
    for (name, value) in cases {
        let found = scan(&format!(r#"var k="{value}";"#));
        assert!(found.is_empty(), "{name}: {value:?} reported as {found:?}");
    }
}

#[test]
fn test_provider_patterns_still_fire() {
    let cases = [
        (r#"k="AKIAIOSFODNN7EXAMPLE""#, "aws_access_key_id"),
        (
            r#"k="ghp_0123456789abcdefghijklmnopqrstuvwxyz""#,
            "github_token",
        ),
        (
            r#"k="sk_live_0123456789abcdefghijklmn""#,
            "stripe_secret_key",
        ),
    ];
    for (body, want) in cases {
        let found = scan(body);
        assert!(
            has_type(&found, want),
            "{want} not reported from {body}: {found:?}"
        );
    }
}

#[test]
fn secret_noise_shapes_stay_quiet() {
    // SRI hashes, charset constants, template placeholders, JS fragments,
    // UUIDs and bare hex digests near a credential word are data, not secrets.
    let bodies = [
        r#"<script integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx8JfbHKJ">"#,
        r#"var b64="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";"#,
        r#"var c32="0123456789ABCDEFGHJKMNPQRSTVWXYZ";"#,
        r#"password: "%filtered%""#,
        r#"password = ").concat(encodeURIComponent(e),""#,
        r#"passphrase: "3fa85f64-5717-4562-b3fc-2c963f66afa6""#,
        r#"pwd: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef""#,
    ];
    for body in bodies {
        for hit in scan(body) {
            assert!(
                !matches!(
                    hit.type_name,
                    "high_entropy_string" | "password" | "credential_context_string"
                ),
                "noise shape reported as {}: {:?} ({body})",
                hit.type_name,
                hit.value
            );
        }
    }

    // Genuine material of the same detectors still reports.
    let password = scan(r#"password: "Tr0ub4dor&3xample""#);
    assert!(password.iter().any(|hit| hit.type_name == "password"));
    let context = scan(r#"passphrase: "aB3xK9mQ7pR2wT8zL4vN6sY5hJ2kF8d""#);
    assert!(context
        .iter()
        .any(|hit| hit.type_name == "credential_context_string"));
}

#[test]
fn high_entropy_webpack_context_is_info() {
    // Chunk hashes and nonces inside webpack runtime context are not credentials.
    let body = r#"__webpack_require__.e = function(a) { return Promise.all(["Qw3rTy9Pz2Lm5Nv8XkR7sJ4mNwVcBuA"]); }"#;
    let found = scan(body);
    let hit = found
        .iter()
        .find(|hit| hit.type_name == "high_entropy_string")
        .expect("a high-entropy hit");
    assert_eq!(hit.severity, "info", "{hit:?}");
}

#[test]
fn test_generic_entropy_is_capped_per_body() {
    let planted = 500;
    let parts: Vec<String> = (0..planted)
        .map(|index| format!(r#""aB3xK9mQ7pR2wT8zL4vN6sY{index:03}""#))
        .collect();
    let body = format!("var a=[{}];", parts.join(","));
    let found = scan(&body);

    assert_eq!(
        found.len(),
        crate::entropy::MAX_ENTROPY_HITS_PER_BODY,
        "want the cap of {}",
        crate::entropy::MAX_ENTROPY_HITS_PER_BODY
    );
    for pair in found.windows(2) {
        assert!(
            pair[0].entropy >= pair[1].entropy,
            "capped findings are not ordered by entropy"
        );
    }
}

// ── the self-bench corpus ─────────────────────────────────────────────────────

const SELF_BENCH_CSV: &str = include_str!("../testdata/bench_self.csv");
const SELF_BENCH_PEM_BODY: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDk9x2LmQ\n\
                                   pR3Kx7TqWv2LbF9mZ4cNi6YhJsEoU1DgXcv8zQW0mXa5";

fn bench_body(context: &str, secret: &str) -> String {
    match context {
        "plain" => format!(r#"var k0 = "{secret}";"#),
        "signcall" => format!(r#"jwt.sign(payload, "{secret}");"#),
        "bearer" => format!(r#"headers = {{ Authorization: "Bearer {secret}" }}"#),
        "envfall" => format!(r#"apiKey = process.env.API_KEY || "{secret}";"#),
        "dburl" => format!(r#"conn = "{secret}";"#),
        "inurl" => format!(r#"fetch("https://api.example.com/auth?{secret}")"#),
        "kwsecret" => format!(r#"key_secret: "{secret}";"#),
        "pem" => format!("{secret}\n{SELF_BENCH_PEM_BODY}"),
        "pemheader" => secret.to_string(),
        "pemplaceholder" => format!("{secret}\nXXXXXXXXXXXXXXXXXXXXXXXXXXXX"),
        // An Azure storage connection string: the AccountKey label is the
        // tell, so the wrapper supplies it and the secret column is the key.
        "acctkey" => format!(r#"AccountKey="{secret}";"#),
        // A Firebase service-account blob: the secret column carries the
        // client_email and the context supplies the other three markers. The
        // -noid variant drops private_key_id, the field that makes it a credential.
        "svcacct" => format!(
            r#"{{"type":"service_account","project_id":"demo-project","private_key_id":"0123456789abcdef0123456789abcdef01234567","client_email":"{secret}","private_key":"-----BEGIN RSA PRIVATE KEY-----"}}"#
        ),
        "svcacct-noid" => format!(
            r#"{{"type":"service_account","project_id":"demo-project","client_email":"{secret}","private_key":"-----BEGIN RSA PRIVATE KEY-----"}}"#
        ),
        // A signing-call argument with no JWT marker: jwt.sign contexts now
        // retype to jwt_signing_secret, so sensitive_call_arg needs its own shape.
        "ecsign" => format!(r#"ec.sign(payload, "{secret}");"#),
        // A bearer literal next to a known API host: the domain-tagging pass
        // retypes bearer_token to <provider>_bearer_token.
        other if other.starts_with("bearerhost:") => {
            let host = &other["bearerhost:".len()..];
            format!(
                r#"fetch("https://{host}/v1", {{ headers: {{ Authorization: "Bearer {secret}" }} }});"#
            )
        }
        other if other.starts_with("kw:") => {
            let keyword = &other[3..];
            match keyword {
                "npmrc" => format!("//registry.npmjs.org/:_authToken={secret}"),
                "basicauth" => format!(r#"headers = {{ Authorization: "Basic {secret}" }}"#),
                "monday" => format!(r#"mondayToken: "{secret}";"#),
                "autodesksecret" => format!(r#"autodeskSecret: "{secret}";"#),
                // Wave 9: Bitrise has no published token shape, so the keyword
                // is the only thing that names it; Auth0 needs its tenant word
                // near the client_secret label; the Firebase web key needs
                // firebase context on the same line, on either side of the
                // AIza value.
                "bitrise" => format!(r#"bitriseToken: "{secret}";"#),
                "auth0" => format!(
                    r#"auth0Config={{domain:"t.auth0.com",clientId:"0123456789abcdef0123456789abcdef",client_secret:"{secret}"}};"#
                ),
                "firebase" => format!(
                    r#"firebaseConfig={{apiKey:"{secret}",authDomain:"demo.firebaseapp.com"}};"#
                ),
                name => format!(r#"{name}: "{secret}";"#),
            }
        }
        _ => panic!("unknown self-bench context {context:?}"),
    }
}

fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '"' if quoted && chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                row.push(std::mem::take(&mut field));
            }
            '\n' if !quoted => {
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].is_empty()) {
                    rows.push(std::mem::take(&mut row));
                }
                row.clear();
            }
            '\r' => {}
            _ => field.push(character),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

struct BenchRow {
    category: String,
    context: String,
    secret: String,
    truth: bool,
}

fn load_self_bench() -> Vec<BenchRow> {
    let records = parse_csv(SELF_BENCH_CSV);
    let header = records.first().expect("corpus header");
    let column = |name: &str| {
        header
            .iter()
            .position(|cell| cell.trim().to_lowercase() == name)
            .unwrap_or_else(|| panic!("corpus CSV missing column {name:?}"))
    };
    let (label, category, context, secret) = (
        column("label"),
        column("category"),
        column("context"),
        column("secret"),
    );
    let mut rows = Vec::new();
    for record in records.iter().skip(1) {
        if record.len() <= secret {
            continue;
        }
        let value = record[secret].trim().to_string();
        if value.is_empty() || value.len() > 2048 {
            continue;
        }
        let is_true = record[label].trim().to_lowercase();
        assert!(
            is_true == "true" || is_true == "false",
            "corpus label must be true/false, got {is_true:?}"
        );
        rows.push(BenchRow {
            category: record[category].clone(),
            context: record[context].trim().to_string(),
            secret: value,
            truth: is_true == "true",
        });
    }
    rows
}

fn bench_value_match(found: &str, secret: &str) -> bool {
    found == secret
        || (found.len() >= 8 && secret.contains(found))
        || (secret.len() >= 12 && found.contains(secret))
}

#[test]
fn test_self_bench_corpus() {
    let rows = load_self_bench();
    assert!(rows.len() >= 10, "corpus degenerate: {} rows", rows.len());
    assert!(
        rows.len() >= 77,
        "corpus shrank: {} rows, want at least 77",
        rows.len()
    );

    let (mut tp, mut fp, mut fnn, mut tn) = (0usize, 0usize, 0usize, 0usize);
    let mut failures: Vec<String> = Vec::new();
    for row in &rows {
        let body = bench_body(&row.context, &row.secret);
        let found = scan(&body);
        let reported = found
            .iter()
            .any(|hit| bench_value_match(&hit.value, &row.secret));
        match (reported, row.truth) {
            (true, true) => tp += 1,
            (true, false) => {
                fp += 1;
                failures.push(format!(
                    "FP [{} / {}]: {}",
                    row.category, row.context, row.secret
                ));
            }
            (false, true) => {
                fnn += 1;
                failures.push(format!(
                    "FN [{} / {}]: {}",
                    row.category, row.context, row.secret
                ));
            }
            (false, false) => tn += 1,
        }
    }

    let precision = if tp + fp > 0 {
        tp as f64 / (tp + fp) as f64
    } else {
        1.0
    };
    let recall = if tp + fnn > 0 {
        tp as f64 / (tp + fnn) as f64
    } else {
        1.0
    };
    eprintln!(
        "rows={} TP={tp} FP={fp} FN={fnn} TN={tn} precision={precision:.4} recall={recall:.4}",
        rows.len()
    );
    assert!(precision >= 0.85, "precision {precision:.4} below floor");
    assert!(recall >= 0.90, "recall {recall:.4} below floor");
    assert!(
        failures.is_empty(),
        "{} self-bench row(s) misclassified:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn test_secret_bench_wiring() {
    let found = scan(r#"var k = "k83Kd92LmZqOs01AvTc4Wn5E";"#);
    assert!(
        !found.is_empty(),
        "detector returns nothing on a plainly high-entropy value"
    );
}

// ── the binding-name rule ─────────────────────────────────────────────────────

fn labels(value: &str, label: &str) -> BTreeMap<String, String> {
    BTreeMap::from([(value.to_string(), label.to_string())])
}

#[test]
fn test_context_label_names_a_credential() {
    const VALUE: &str = "Xq7bRt2mK9pLwZ4vN8cY";
    for label in [
        "apiKey",
        "api_key",
        "API_KEY",
        "apikey",
        "stripeSecret",
        "client_secret",
        "CLIENTSECRET",
        "refreshToken",
        "access_token",
        "sessionToken",
        "password",
        "passwd",
        "credential",
        "credentials",
        "privateKey",
        "signingKey",
        "authToken",
        "idToken",
        "config.apiKey",
        "window.CONFIG.clientSecret",
    ] {
        assert!(
            crate::context_label(label, VALUE),
            "label {label:?} should say the value is a credential"
        );
    }
}

#[test]
fn test_context_label_does_not_overclaim() {
    const VALUE: &str = "Xq7bRt2mK9pLwZ4vN8cY";
    for label in [
        "key",
        "keyboard",
        "monkey",
        "notAKey",
        "tokenizer",
        "secretary",
        "passwordPolicy",
        "publicKey",
        "secretKeyRotated",
        "",
    ] {
        assert!(
            !crate::context_label(label, VALUE),
            "label {label:?} should not say the value is a credential"
        );
    }
}

#[test]
fn test_context_label_still_needs_the_shape() {
    for value in [
        "sampleValue",
        "Nifty%2050",
        "3413275019",
        "cryptoOptsSignJwt",
        "bottom-left",
        "",
    ] {
        assert!(
            !crate::context_label("apiKey", value),
            "value {value:?} under an apiKey label is not a credential"
        );
    }
    assert!(
        crate::context_label("apiKey", "014df517-39d1-4453-b7b3-9930c563627c"),
        "a UUID under a credential-shaped name stays"
    );
}

#[test]
fn test_extract_secrets_with_labels_promotes_the_named_value() {
    const VALUE: &str =
        "Xq7bRt2mK9pLwZ4vN8cY3eF6hJ1sD5gU8zA0bC2fE4hI6jK9lM1nO3pQ5rS7tU9vW2xY4zA6bC8dE0fG2h";
    let js = format!(r#"var config = {{ masterKey: "{VALUE}" }};"#);
    let found = extract_with_labels(js.as_bytes(), URL, &labels(VALUE, "masterKey"));

    let hit = found
        .iter()
        .find(|hit| hit.value == VALUE)
        .unwrap_or_else(|| panic!("the labelled value was not reported; found {found:?}"));
    assert_eq!(hit.type_name, LABELLED_CREDENTIAL_TYPE);
    assert_eq!(hit.label, "masterKey");
}

#[test]
fn test_extract_secrets_with_labels_dismisses_the_uncredential() {
    const VALUE: &str = "9f8e7d6c5b4a3210ffeeddccbbaa9988";
    let js = format!(r#"var meta = {{ chunkHash: "{VALUE}" }};"#);
    let found = extract_with_labels(js.as_bytes(), URL, &labels(VALUE, "chunkHash"));
    for hit in &found {
        if hit.value == VALUE {
            assert_ne!(
                hit.type_name, LABELLED_CREDENTIAL_TYPE,
                "a chunk hash was reported as a credential"
            );
        }
    }
}

#[test]
fn test_extract_secrets_with_labels_does_not_steal_a_claimed_value() {
    const VALUE: &str = "AIzaSyA1234567890abcdefghijklmnopqrstuv";
    let js = format!(r#"var config = {{ googleApiKey: "{VALUE}" }};"#);
    let found = extract_with_labels(js.as_bytes(), URL, &labels(VALUE, "apiKey"));
    for hit in &found {
        if hit.value == VALUE {
            assert_eq!(
                hit.type_name, "google_api_key",
                "a typed finding was re-typed"
            );
        }
    }
}

#[test]
fn test_extract_secrets_with_labels_dismisses_the_contradicted() {
    const VALUE: &str = "Xq7bRt2mK9pLwZ4vN8cY";
    let js = format!(r#"var meta = {{ signin: "{VALUE}" }};"#);

    let without = scan(&js);
    assert!(
        without
            .iter()
            .any(|hit| hit.value == VALUE && hit.type_name == "credential_context_string"),
        "the byte-window detector did not claim the value; found {without:?}"
    );

    let with = extract_with_labels(js.as_bytes(), URL, &labels(VALUE, "chunkHash"));
    for hit in &with {
        if hit.value == VALUE && hit.type_name == "credential_context_string" {
            panic!("a value the source names chunkHash stayed a credential finding");
        }
        if hit.value == VALUE && hit.type_name == HIGH_ENTROPY_TYPE {
            assert_eq!(
                hit.label, "chunkHash",
                "the dismissed value keeps its label"
            );
        }
    }
}

// ── the detector discipline ───────────────────────────────────────────────────

use crate::discipline::{
    no_bench_row_reason, no_validator_reason, MAX_NO_BENCH_ROW, NO_BENCH_ROW, NO_VALIDATOR,
};

/// Every detector type the engine can emit: the registry's types, plus the
/// re-tagged types and the label-rule type.
fn all_detector_types() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for pattern in crate::registry() {
        if !out.contains(&pattern.type_name) {
            out.push(pattern.type_name);
        }
    }
    for type_name in crate::engine::RETAGGED_TYPES {
        if !out.contains(&type_name) {
            out.push(type_name);
        }
    }
    if !out.contains(&crate::contextlabel::LABELLED_CREDENTIAL_TYPE) {
        out.push(crate::contextlabel::LABELLED_CREDENTIAL_TYPE);
    }
    out
}

fn bench_exercised_types() -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for row in load_self_bench() {
        let body = bench_body(&row.context, &row.secret);
        if let Some(hit) = scan(&body)
            .iter()
            .find(|hit| bench_value_match(&hit.value, &row.secret))
        {
            out.insert(hit.type_name.to_string());
        }
    }
    out
}

#[test]
fn test_every_detector_states_its_verifier_status() {
    let verifiable = crate::VERIFIABLE;
    for type_name in all_detector_types() {
        if verifiable.contains(&type_name) {
            assert!(
                crate::no_verifier_reason(type_name).is_none(),
                "detector {type_name:?} is in both VERIFIABLE and NO_VERIFIER"
            );
            continue;
        }
        let reason = crate::no_verifier_reason(type_name).unwrap_or_else(|| {
            panic!(
                "detector {type_name:?} states no verifier status: add it to VERIFIABLE, or to NO_VERIFIER with the reason"
            )
        });
        assert!(
            !reason.trim().is_empty(),
            "detector {type_name:?} is in NO_VERIFIER with no reason"
        );
    }
    // The other direction: a verifiable type no detector declares is a
    // verifier for a type that does not exist.
    let known = all_detector_types();
    for type_name in verifiable {
        assert!(
            known.contains(&type_name),
            "VERIFIABLE names {type_name:?}, which no detector declares"
        );
    }
}

#[test]
fn test_every_detector_has_a_bench_row_or_states_why_not() {
    let exercised = bench_exercised_types();
    for type_name in all_detector_types() {
        if exercised.contains(type_name) {
            assert!(
                no_bench_row_reason(type_name).is_none(),
                "detector {type_name:?} is exercised by the bench and is also in NO_BENCH_ROW"
            );
            continue;
        }
        let reason = no_bench_row_reason(type_name).unwrap_or_else(|| {
            panic!("detector {type_name:?} has no bench row: add one to testdata/bench_self.csv")
        });
        assert!(
            !reason.trim().is_empty(),
            "detector {type_name:?} is in NO_BENCH_ROW with no reason"
        );
    }
    assert!(
        NO_BENCH_ROW.len() <= MAX_NO_BENCH_ROW,
        "the bench exemption list holds {} types, more than the {} it is allowed: a new detector must ship a bench row",
        NO_BENCH_ROW.len(),
        MAX_NO_BENCH_ROW
    );
}

#[test]
fn test_every_detector_has_a_validator_or_states_why_not() {
    let with_validator: std::collections::HashSet<&str> = crate::registry()
        .iter()
        .filter(|pattern| pattern.validate.is_some())
        .map(|pattern| pattern.type_name)
        .collect();
    for type_name in all_detector_types() {
        if with_validator.contains(type_name) {
            assert!(
                no_validator_reason(type_name).is_none(),
                "detector {type_name:?} has a validator and is also in NO_VALIDATOR"
            );
            continue;
        }
        let reason = no_validator_reason(type_name).unwrap_or_else(|| {
            panic!(
                "detector {type_name:?} has no shape validator: add one, or add it to NO_VALIDATOR with the reason"
            )
        });
        assert!(
            !reason.trim().is_empty(),
            "detector {type_name:?} is in NO_VALIDATOR with no reason"
        );
    }
}

#[test]
fn test_no_exemption_names_an_unknown_type() {
    let known = all_detector_types();
    for (name, list) in [
        ("NO_VERIFIER", crate::NO_VERIFIER.as_slice()),
        ("NO_BENCH_ROW", NO_BENCH_ROW.as_slice()),
        ("NO_VALIDATOR", NO_VALIDATOR.as_slice()),
    ] {
        for (type_name, _) in list {
            assert!(
                known.contains(type_name),
                "{name} names {type_name:?}, which no detector declares"
            );
        }
    }
}

/// The Firebase web key probes Firestore's document list for the project its
/// context names: 200 is live, 403 PERMISSION_DENIED is inconclusive (the key
/// works, the database is locked), 400 API_KEY_INVALID is a decisive rejection.
#[test]
fn test_firebase_web_api_key_firestore_probe() {
    use crate::verify::{run_check, verifier_for, Context, ProbeRequest, ProbeResponse, Transport};

    struct Fake<F>
    where
        F: FnMut(&ProbeRequest) -> Option<ProbeResponse>,
    {
        respond: F,
        requests: Vec<ProbeRequest>,
    }

    impl<F> Transport for Fake<F>
    where
        F: FnMut(&ProbeRequest) -> Option<ProbeResponse>,
    {
        fn send(&mut self, request: &ProbeRequest) -> Option<ProbeResponse> {
            self.requests.push(request.clone());
            (self.respond)(request)
        }
    }

    let check = verifier_for("firebase_web_api_key").expect("firebase verifier");
    let mut context = Context::new();
    context.insert("firebase_project".to_string(), "acme".to_string());

    let mut live = Fake {
        respond: |_| {
            Some(ProbeResponse {
                status: 200,
                body: br#"{"documents":[]}"#.to_vec(),
            })
        },
        requests: Vec::new(),
    };
    let (verified, _) = run_check(check, "good-key", &context, &mut live);
    assert!(verified, "a 200 from Firestore is live");
    assert_eq!(
        live.requests[0].url,
        "https://firestore.googleapis.com/v1/projects/acme/databases/(default)/documents?key=good-key"
    );

    let mut locked = Fake {
        respond: |_| {
            Some(ProbeResponse {
                status: 403,
                body: br#"{"error":{"code":403,"message":"PERMISSION_DENIED"}}"#.to_vec(),
            })
        },
        requests: Vec::new(),
    };
    let (verified, detail) = run_check(check, "locked-key", &context, &mut locked);
    assert!(!verified);
    assert!(
        detail.contains("inconclusive"),
        "PERMISSION_DENIED must stay inconclusive, got {detail}"
    );

    let mut dead = Fake {
        respond: |_| {
            Some(ProbeResponse {
                status: 400,
                body: br#"{"error":{"code":400,"message":"API_KEY_INVALID"}}"#.to_vec(),
            })
        },
        requests: Vec::new(),
    };
    let (verified, detail) = run_check(check, "dead-key", &context, &mut dead);
    assert!(!verified);
    assert!(
        !detail.contains("inconclusive"),
        "API_KEY_INVALID is a decisive rejection, got {detail}"
    );

    let mut missing = Fake {
        respond: |_| {
            Some(ProbeResponse {
                status: 200,
                body: Vec::new(),
            })
        },
        requests: Vec::new(),
    };
    let (verified, detail) = run_check(check, "noctx", &Context::new(), &mut missing);
    assert!(!verified);
    assert!(detail.contains("context missing"), "got {detail}");
    assert!(
        missing.requests.is_empty(),
        "a missing context still probed"
    );
}

// ── verify_* suite ports ──────────────────────────────────────────────────────
// Go's per-provider verify tests drive httptest servers; here the same cases run
// against a scripted Transport, which is the seam `verify_all` was built around.

mod verify_port {
    use crate::verify::{
        table, verifier_for, verify_all, Candidate, Dialer, Endpoint, ProbeRequest, ProbeResponse,
        Transport, Verdict,
    };
    use std::collections::HashMap;

    pub struct VFake<F>
    where
        F: FnMut(&ProbeRequest) -> Option<ProbeResponse>,
    {
        pub respond: F,
        pub requests: Vec<ProbeRequest>,
    }

    impl<F> VFake<F>
    where
        F: FnMut(&ProbeRequest) -> Option<ProbeResponse>,
    {
        pub fn new(respond: F) -> Self {
            Self {
                respond,
                requests: Vec::new(),
            }
        }
    }

    impl<F> Transport for VFake<F>
    where
        F: FnMut(&ProbeRequest) -> Option<ProbeResponse>,
    {
        fn send(&mut self, request: &ProbeRequest) -> Option<ProbeResponse> {
            self.requests.push(request.clone());
            (self.respond)(request)
        }
    }

    pub struct NoDial;

    impl Dialer for NoDial {
        fn connect(&mut self, _host: &str, _port: &str) -> bool {
            false
        }
    }

    pub fn vfake<F>(respond: F) -> VFake<F>
    where
        F: FnMut(&ProbeRequest) -> Option<ProbeResponse>,
    {
        VFake::new(respond)
    }

    pub fn ok(status: u16) -> Option<ProbeResponse> {
        Some(ProbeResponse {
            status,
            body: Vec::new(),
        })
    }

    pub fn body(status: u16, text: &str) -> Option<ProbeResponse> {
        Some(ProbeResponse {
            status,
            body: text.as_bytes().to_vec(),
        })
    }

    pub fn cand(ty: &str, value: &str) -> Candidate {
        Candidate {
            type_name: ty.to_string(),
            value: value.to_string(),
            ..Candidate::default()
        }
    }

    pub fn verdicts(
        cands: &[Candidate],
        fake: &mut VFake<impl FnMut(&ProbeRequest) -> Option<ProbeResponse>>,
    ) -> Vec<Verdict> {
        verify_all(cands, fake, &mut NoDial)
    }

    pub fn header<'a>(request: &'a ProbeRequest, name: &str) -> &'a str {
        request
            .headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .unwrap_or("")
    }

    pub fn by_value(out: &[Verdict]) -> HashMap<String, Verdict> {
        out.iter()
            .map(|verdict| (verdict.value.clone(), verdict.clone()))
            .collect()
    }

    // verify_table_test.go

    #[test]
    fn test_verifier_table_is_well_formed() {
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for chk in table() {
            assert!(!chk.types.is_empty(), "a check has no types");
            assert!(
                !matches!(chk.endpoint, Endpoint::Fixed("")),
                "a check has no URL builder"
            );
            assert!(
                chk.method.is_empty() || chk.method == "GET" || chk.method == "HEAD",
                "check method {} is not read-only",
                chk.method
            );
            for ty in chk.types {
                assert!(crate::verify::is_verifiable(ty), "{ty} not verifiable");
                assert!(seen.insert(*ty), "{ty} in more than one check");
            }
        }
        // Every verifiable type must be dispatched: the table owns the plain
        // shapes and check()'s match owns the rest — an index miss would report
        // the type as unverified forever. Like Go, this scans the source.
        let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/verify.rs"))
            .expect("verify.rs readable");
        let start = source.find("pub fn check(").expect("check() dispatch");
        let body = &source[start..];
        let body = body
            .find("\npub fn ")
            .map(|end| &body[..end])
            .unwrap_or(body);
        let mut dispatched: std::collections::HashSet<String> = std::collections::HashSet::new();
        let arm_re = regex::Regex::new(r#"(?m)^\s+(?:"[a-z0-9_]+"(?:\s*\|\s*"[a-z0-9_]+")*\s*=>)"#)
            .expect("arm regex");
        let name_re = regex::Regex::new(r#""([a-z0-9_]+)""#).expect("name regex");
        for arm in arm_re.find_iter(body) {
            for name in name_re.captures_iter(arm.as_str()) {
                dispatched.insert(name[1].to_string());
            }
        }
        for chk in table() {
            for ty in chk.types {
                dispatched.insert((*ty).to_string());
            }
        }
        for ty in crate::verify::VERIFIABLE {
            assert!(
                dispatched.contains(ty),
                "verifiable type {ty} is dispatched nowhere"
            );
        }
        for ty in [
            "github_token",
            "gitlab_routable_pat",
            "openrouter_api_key",
            "airtable_personal_access_token",
        ] {
            assert!(verifier_for(ty).is_some(), "{ty} missing from index");
        }
    }
}

mod verify_table_port {
    use super::verify_port::*;
    use crate::verify::{run_check, Candidate, Check, Context, Endpoint, ProbeRequest};

    fn probe_check() -> Check {
        let mut check = Check::new(&["test_key"], Endpoint::Fixed("http://probe.test/"));
        check.auth_header = "Authorization";
        check.auth_prefix = "Bearer ";
        check
    }

    // TestTableRunnerSendsTheCredentialAndMapsStatus
    #[test]
    fn test_table_runner_sends_the_credential_and_maps_status() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "Bearer live-key" {
                ok(200)
            } else {
                ok(401)
            }
        });
        let check = probe_check();
        let (verified, detail) = run_check(&check, "live-key", &Context::new(), &mut fake);
        assert!(verified, "live key: {detail}");
        assert!(!detail.is_empty());
        assert_eq!(
            header(&fake.requests[0], "authorization"),
            "Bearer live-key"
        );

        let (verified, detail) = run_check(&check, "dead-key", &Context::new(), &mut fake);
        assert!(!verified, "dead key verified: {detail}");
        assert!(!detail.is_empty());
    }

    // TestTableSuccessSetAndQueryParam
    #[test]
    fn test_table_success_set_and_query_param() {
        let mut forbidden = vfake(|_: &ProbeRequest| ok(403));
        let mut check = Check::new(&["notion_like"], Endpoint::Fixed("http://probe.test/"));
        check.success = &[200, 403];
        let (verified, detail) = run_check(&check, "live-key", &Context::new(), &mut forbidden);
        assert!(verified, "403 with Success{{200,403}}: {detail}");
        assert!(!detail.is_empty());

        let mut query = vfake(|request: &ProbeRequest| {
            if request.url.contains("access_key=query-key") {
                ok(200)
            } else {
                ok(401)
            }
        });
        let mut check = Check::new(&["query_like"], Endpoint::Fixed("http://probe.test/"));
        check.query_param = "access_key";
        let (verified, detail) = run_check(&check, "query-key", &Context::new(), &mut query);
        assert!(verified, "query-param check: {detail}");
        assert!(!detail.is_empty());
        assert!(query.requests[0].url.contains("access_key=query-key"));

        let mut basic = vfake(|request: &ProbeRequest| {
            let auth = header(request, "authorization");
            // api:basic-key in base64 is "YXBpOmJhc2ljLWtleQ=="
            if auth == "Basic YXBpOmJhc2ljLWtleQ==" {
                ok(200)
            } else {
                ok(401)
            }
        });
        let mut check = Check::new(&["basic_like"], Endpoint::Fixed("http://probe.test/"));
        check.basic_user = "api";
        let (verified, detail) = run_check(&check, "basic-key", &Context::new(), &mut basic);
        assert!(verified, "basic-auth check: {detail}");
        assert!(!detail.is_empty());
    }

    // TestTableContextFacet
    #[test]
    fn test_table_context_facet() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if request.url.ends_with("/APP1234567/keys") {
                ok(200)
            } else {
                ok(404)
            }
        });
        let mut check = Check::new(&["ctx_like"], Endpoint::Fixed("http://probe.test/"));
        check.require_context = &["app_id"];
        check.context_headers = &[("X-App-Id", "app_id")];
        check.auth_header = "X-API-Key";
        check.endpoint = Endpoint::FromContext(|context: &Context| {
            format!(
                "http://probe.test/{}/keys",
                context.get("app_id").cloned().unwrap_or_default()
            )
        });
        let (verified, detail) = run_check(&check, "secret", &Context::new(), &mut fake);
        assert!(!verified);
        assert_eq!(detail, "context missing: app_id");
        assert_eq!(
            fake.requests.len(),
            0,
            "a missing context still issued a request"
        );

        let mut context = Context::new();
        context.insert("app_id".to_string(), "APP1234567".to_string());
        let (verified, detail) = run_check(&check, "secret", &context, &mut fake);
        assert!(verified, "present context: {detail}");
        assert!(!detail.is_empty());
        let request = &fake.requests[0];
        assert_eq!(header(request, "x-app-id"), "APP1234567");
        assert_eq!(header(request, "x-api-key"), "secret");
        assert_eq!(fake.requests.len(), 1);
    }

    // TestVerifyAlgoliaWithContext
    #[test]
    fn test_verify_algolia_with_context() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "x-algolia-api-key") == "admin-key"
                && header(request, "x-algolia-application-id") == "APP1234567"
            {
                ok(200)
            } else {
                ok(401)
            }
        });
        let mut context = Context::new();
        context.insert("app_id".to_string(), "APP1234567".to_string());
        let cands = vec![
            Candidate {
                type_name: "algolia_admin_key".to_string(),
                value: "admin-key".to_string(),
                context: context.clone(),
                ..Candidate::default()
            },
            cand("algolia_admin_key", "no-context"),
        ];
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 2);
        let by_value = by_value(&out);
        assert!(
            by_value["admin-key"].verified,
            "{:?}",
            by_value["admin-key"]
        );
        let missing = &by_value["no-context"];
        assert!(!missing.verified);
        assert_eq!(missing.detail, "context missing: app_id");
        assert_eq!(fake.requests.len(), 1, "the no-context row must not probe");
    }

    // TestVerifyUsesTheTableForAMigratedProvider
    #[test]
    fn test_verify_uses_the_table_for_a_migrated_provider() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "Bearer live-openrouter" {
                ok(200)
            } else {
                ok(401)
            }
        });
        let cands = vec![cand("openrouter_api_key", "live-openrouter")];
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 1);
        assert!(
            out[0].verified,
            "table-migrated provider did not verify: {:?}",
            out[0]
        );
    }
}

mod verify_ctx_port {
    use super::verify_port::*;
    use super::{has_type as has_hit, has_value, scan};
    use crate::verify::{verifier_for, Candidate, Context, ProbeRequest};

    // verify_firebase_test.go
    #[test]
    fn test_firebase_database_url_detection_and_shape() {
        let found = scan("const u = 'https://acme-default-rtdb.firebaseio.com';");
        assert!(
            has_hit(&found, "firebase_database_url"),
            "not detected: {found:?}"
        );
        assert!(has_value(
            &found,
            "https://acme-default-rtdb.firebaseio.com"
        ));

        let crafted = scan("const u = 'https://acme.firebaseio.com.evil.test';");
        assert!(
            !has_hit(&crafted, "firebase_database_url"),
            "crafted host detected"
        );

        let check = verifier_for("firebase_database_url").expect("missing verifier row");
        assert!(check.failure_body_unpinned, "row = {check:?}");
        assert!(!check.doc_url.is_empty());

        // The endpoint builder appends the shallow read; the fake transport sees it.
        let mut fake = vfake(|_: &ProbeRequest| ok(200));
        let (verified, _) = crate::verify::run_check(
            check,
            "https://acme-default-rtdb.firebaseio.com",
            &Context::new(),
            &mut fake,
        );
        assert!(verified);
        assert_eq!(
            fake.requests[0].url,
            "https://acme-default-rtdb.firebaseio.com/.json?shallow=true"
        );

        let mut fake = vfake(|_: &ProbeRequest| ok(200));
        let (verified, detail) = crate::verify::run_check(
            check,
            "https://acme.firebaseio.com.evil.test",
            &Context::new(),
            &mut fake,
        );
        assert!(!verified);
        assert_eq!(detail, "no endpoint");
        assert!(fake.requests.is_empty(), "a crafted host still probed");
    }

    // verify_grafana_test.go
    #[test]
    fn test_grafana_detector() {
        let body = r#"grafanaToken: "glsa_Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8";"#;
        let found = scan(body);
        assert!(
            has_hit(&found, "grafana_service_account_token"),
            "no grafana token for {body}"
        );
        let found = scan("glsa_short");
        assert!(
            !has_hit(&found, "grafana_service_account_token"),
            "a short glsa_ value was reported"
        );
    }

    #[test]
    fn test_verify_grafana_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if !request.url.ends_with("/api/user") {
                return ok(404);
            }
            match header(request, "authorization") {
                "Bearer good-key" => ok(200),
                "Bearer weird-key" => body(401, "{}"),
                _ => body(401, r#"{"message":"Unauthorized"}"#),
            }
        });
        let mut ctx = Context::new();
        ctx.insert(
            "grafana_host".to_string(),
            "https://grafana.test".to_string(),
        );
        let shared = ctx.clone();
        let cands = vec![
            Candidate {
                type_name: "grafana_service_account_token".to_string(),
                value: "good-key".to_string(),
                context: shared.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "grafana_service_account_token".to_string(),
                value: "bad-key".to_string(),
                context: shared.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "grafana_service_account_token".to_string(),
                value: "weird-key".to_string(),
                context: shared,
                ..Candidate::default()
            },
            cand("grafana_service_account_token", "no-context"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good-key"].verified, "{:?}", by_value["good-key"]);
        let bad = &by_value["bad-key"];
        assert!(
            !bad.verified && bad.detail == "rejected by provider",
            "decisive 401 = {bad:?}"
        );
        let weird = &by_value["weird-key"];
        assert!(
            !weird.verified && weird.detail.contains("inconclusive"),
            "unexpected 401 body = {weird:?}"
        );
        let none = &by_value["no-context"];
        assert!(
            !none.verified && none.detail == "context missing: grafana_host",
            "no-context = {none:?}"
        );
        assert_eq!(fake.requests.len(), 3, "the no-context row must not probe");
    }

    #[test]
    fn mistral_and_cohere_probe_their_models_endpoint() {
        for (ty, url) in [
            ("mistral_api_key", "https://api.mistral.ai/v1/models"),
            ("cohere_api_key", "https://api.cohere.com/v1/models"),
        ] {
            let mut fake = vfake(move |request: &ProbeRequest| {
                if request.url == url && header(request, "authorization") == "Bearer key" {
                    ok(200)
                } else {
                    body(401, "{}")
                }
            });
            let out = verdicts(&[cand(ty, "key")], &mut fake);
            assert!(out[0].verified, "{ty}: {:?}", out[0]);
            assert_eq!(fake.requests[0].url, url);
        }
    }

    // verify_netlify_test.go
    #[test]
    fn test_netlify_detector() {
        let value = "abcdefghij".repeat(4); // 40 lowercase
        let body = format!(r#"netlify: "{value}";"#);
        let found = scan(&body);
        assert!(
            has_hit(&found, "netlify_access_token"),
            "no netlify token for {body}"
        );
        let found = scan(r#"netlify: "short";"#);
        assert!(
            !has_hit(&found, "netlify_access_token"),
            "a short value was reported"
        );
    }

    #[test]
    fn test_verify_netlify_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "Bearer good"
                && request.url.ends_with("/api/v1/user")
            {
                ok(200)
            } else {
                ok(401)
            }
        });
        let cands = vec![
            cand("netlify_access_token", "good"),
            cand("netlify_access_token", "bad"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good"].verified, "{:?}", by_value["good"]);
        let bad = &by_value["bad"];
        assert!(
            !bad.verified && bad.detail.contains("unpinned"),
            "Netlify 401 = {bad:?}, want inconclusive (failure body unpinned)"
        );
    }

    // verify_okta_test.go
    #[test]
    fn test_okta_detector() {
        let value = format!("00{}", "Qw3rQy9Pz2".repeat(4));
        let body = format!(r#"okta: "{value}";"#);
        let found = scan(&body);
        assert!(
            has_hit(&found, "okta_api_token"),
            "no okta token for {body}"
        );
        // The 00 prefix is part of the shape; a 42-character value without it is not.
        let body = format!(r#"okta: "11{}";"#, "Qw3rQy9Pz2".repeat(4));
        let found = scan(&body);
        assert!(
            !has_hit(&found, "okta_api_token"),
            "a value without the 00 prefix was reported"
        );
    }

    #[test]
    fn test_verify_okta_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "SSWS good"
                && request.url.ends_with("/api/v1/users/me")
            {
                return ok(200);
            }
            match header(request, "authorization") {
                "SSWS weird" => body(401, "{}"),
                _ => body(
                    401,
                    r#"{"errorCode":"E0000011","errorSummary":"Invalid Token provided"}"#,
                ),
            }
        });
        let mut ctx = Context::new();
        ctx.insert(
            "okta_domain".to_string(),
            "https://acme.okta.com".to_string(),
        );
        let shared = ctx.clone();
        let cands = vec![
            Candidate {
                type_name: "okta_api_token".to_string(),
                value: "good".to_string(),
                context: shared.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "okta_api_token".to_string(),
                value: "bad".to_string(),
                context: shared.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "okta_api_token".to_string(),
                value: "weird".to_string(),
                context: shared,
                ..Candidate::default()
            },
            cand("okta_api_token", "no-context"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good"].verified, "{:?}", by_value["good"]);
        let bad = &by_value["bad"];
        assert!(
            !bad.verified && bad.detail == "rejected by provider",
            "E0000011 401 = {bad:?}, want rejected"
        );
        let weird = &by_value["weird"];
        assert!(
            !weird.verified && weird.detail.contains("inconclusive"),
            "unexpected 401 body = {weird:?}"
        );
        let none = &by_value["no-context"];
        assert!(
            !none.verified && none.detail == "context missing: okta_domain",
            "no-context = {none:?}"
        );
    }
}

mod verify_fixtures_port {
    use super::verify_port::*;
    use crate::verify::{run_check, Check, Context, ProbeRequest};
    use std::collections::HashMap;

    fn rows_by_type() -> HashMap<&'static str, &'static Check> {
        let mut rows = HashMap::new();
        for chk in crate::verify::table() {
            for ty in chk.types {
                rows.insert(*ty, chk);
            }
        }
        rows
    }

    fn context_for(check: &Check) -> Context {
        let mut context = Context::new();
        for key in check.require_context {
            let value = match *key {
                // Firebase validates the project id shape; the rest take a host.
                "firebase_project" => "abc",
                "okta_domain" => "https://acme.okta.com",
                "grafana_host" => "https://grafana.example.com",
                "posthog_host" => "https://us.posthog.com",
                _ => "x",
            };
            context.insert(key.to_string(), value.to_string());
        }
        context
    }

    // TestFailureFixturesArePinned
    #[test]
    fn test_failure_fixtures_are_pinned() {
        let rows = rows_by_type();
        let fixtures: HashMap<&str, &str> =
            crate::verify::FAILURE_FIXTURES.iter().cloned().collect();
        for (ty, chk) in &rows {
            if chk.failure_body.is_empty() && !chk.failure_body_empty {
                let unpinned = crate::verify::UNPINNED_FAILURE_BODIES
                    .iter()
                    .any(|(name, _)| name == ty);
                if unpinned && !chk.failure_body_unpinned {
                    panic!("{ty} is listed unpinned but does not set failure_body_unpinned");
                }
                continue;
            }
            let Some(fixture) = fixtures.get(ty).copied() else {
                panic!("{ty} has a failure shape but no captured fixture");
            };
            if !chk.failure_body.is_empty() && !fixture.contains(chk.failure_body) {
                panic!(
                    "{ty} fixture {fixture:?} does not contain its marker {:?}",
                    chk.failure_body
                );
            }
            if chk.failure_body_empty && !fixture.is_empty() {
                panic!("{ty} is an empty-body row but its fixture is {fixture:?}");
            }
            let unpinned_doc = crate::verify::UNPINNED_DOC_URLS
                .iter()
                .any(|(name, _)| name == ty);
            if chk.doc_url.is_empty() && !unpinned_doc {
                panic!("{ty} has a failure fixture but neither a doc_url nor an unpinned reason");
            }
        }
        for ty in fixtures.keys() {
            match rows.get(ty) {
                Some(chk) if !chk.failure_body.is_empty() || chk.failure_body_empty => {}
                _ => panic!("orphan fixture for {ty}: no Check row uses it"),
            }
        }
        for (ty, _) in crate::verify::UNPINNED_FAILURE_BODIES {
            let Some(chk) = rows.get(ty) else {
                panic!("unpinned entry for unknown type {ty}");
            };
            if !chk.failure_body.is_empty() {
                panic!(
                    "{ty} is listed unpinned but carries failure_body {:?}",
                    chk.failure_body
                );
            }
            if !chk.failure_body_unpinned {
                panic!("{ty} is listed unpinned but does not set the flag");
            }
        }
        for (ty, _) in crate::verify::UNPINNED_DOC_URLS {
            let Some(chk) = rows.get(ty) else {
                panic!("unpinned-doc entry for unknown type {ty}");
            };
            if !chk.doc_url.is_empty() {
                panic!(
                    "{ty} is listed unpinned-doc but carries doc_url {:?}",
                    chk.doc_url
                );
            }
        }
    }

    #[test]
    fn a_context_host_outside_the_provider_is_not_probed() {
        let rows = rows_by_type();
        for (ty, key, bad, good) in [
            (
                "okta_api_token",
                "okta_domain",
                "https://okta.test",
                "https://acme.okta.com",
            ),
            (
                "grafana_service_account_token",
                "grafana_host",
                "https://grafana.com",
                "https://grafana.example.com",
            ),
            (
                "posthog_api_key",
                "posthog_host",
                "https://posthog.com",
                "https://us.posthog.com",
            ),
        ] {
            let chk = rows[ty];
            let mut context = Context::new();
            context.insert(key.to_string(), bad.to_string());
            let mut fake = vfake(|_: &ProbeRequest| body(401, "{}"));
            let _ = run_check(chk, "key", &context, &mut fake);
            assert!(
                fake.requests.is_empty(),
                "{ty} dialled the crafted host {bad}"
            );

            context.insert(key.to_string(), good.to_string());
            let mut fake = vfake(|_: &ProbeRequest| body(401, "{}"));
            let _ = run_check(chk, "key", &context, &mut fake);
            assert_eq!(fake.requests.len(), 1, "{ty} did not probe {good}");
        }
    }

    // TestFailureFixturesDriveTheRunner
    #[test]
    fn test_failure_fixtures_drive_the_runner() {
        let rows = rows_by_type();
        for (ty, fixture) in crate::verify::FAILURE_FIXTURES {
            let chk = rows[ty];
            let context = context_for(chk);
            let fixture = fixture.to_string();
            let mut fake = vfake(move |_: &ProbeRequest| body(401, &fixture));
            let (ok, detail) = run_check(chk, "key", &context, &mut fake);
            assert!(
                !ok && detail == "rejected by provider",
                "{ty} fixture verdict = {ok}/{detail}, want rejected"
            );
        }

        // A 401 with no recognized body is not a rejection.
        let chk = rows["circleci_token"];
        let mut fake = vfake(|_: &ProbeRequest| body(401, "{}"));
        let (ok, detail) = run_check(chk, "key", &Context::new(), &mut fake);
        assert!(
            !ok && detail.contains("inconclusive"),
            "empty 401 = {ok}/{detail}, want inconclusive"
        );

        // An unpinned row never claims rejected.
        let chk = rows["posthog_api_key"];
        let mut context = Context::new();
        context.insert(
            "posthog_host".to_string(),
            "https://us.posthog.com".to_string(),
        );
        let mut fake = vfake(|_: &ProbeRequest| body(401, "{}"));
        let (ok, detail) = run_check(chk, "key", &context, &mut fake);
        assert!(
            !ok && detail.contains("unpinned"),
            "unpinned PostHog 401 = {ok}/{detail}, want inconclusive"
        );
    }

    // verify_fixtures_test.go — npm empty-body pin
    #[test]
    fn test_verify_npm_empty_body() {
        let mut fake = vfake(
            |request: &ProbeRequest| match header(request, "authorization") {
                "Bearer good" => ok(200),
                "Bearer weird" => body(401, "{}"),
                _ => ok(401),
            },
        );
        let cands = vec![
            cand("npm_token", "good"),
            cand("npm_token", "bad"),
            cand("npm_token", "weird"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good"].verified, "{:?}", by_value["good"]);
        let bad = &by_value["bad"];
        assert!(
            !bad.verified && bad.detail == "rejected by provider",
            "empty-body 401 = {bad:?}, want rejected"
        );
        let weird = &by_value["weird"];
        assert!(
            !weird.verified && weird.detail.contains("inconclusive"),
            "non-empty 401 = {weird:?}, want inconclusive"
        );
    }

    // verify_fixtures_test.go — Contentful AccessTokenInvalid marker
    #[test]
    fn test_verify_contentful_marker() {
        let mut fake = vfake(
            |request: &ProbeRequest| match header(request, "authorization") {
                "Bearer good" => ok(200),
                "Bearer weird" => body(401, r#"{"message":"nope"}"#),
                _ => body(
                    401,
                    r#"{"message":"An access token is required.","sys":{"id":"AccessTokenInvalid"}}"#,
                ),
            },
        );
        let cands = vec![
            cand("contentful_personal_access_token", "good"),
            cand("contentful_personal_access_token", "bad"),
            cand("contentful_personal_access_token", "weird"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good"].verified, "{:?}", by_value["good"]);
        let bad = &by_value["bad"];
        assert!(
            !bad.verified && bad.detail == "rejected by provider",
            "AccessTokenInvalid 401 = {bad:?}, want rejected"
        );
        let weird = &by_value["weird"];
        assert!(
            !weird.verified && weird.detail.contains("inconclusive"),
            "unexpected 401 = {weird:?}, want inconclusive"
        );
    }
}

mod verify_wave9_port {
    use super::verify_port::*;
    use crate::verify::{Candidate, Context, ProbeRequest};
    use base64::Engine;

    fn ctx(pairs: &[(&str, &str)]) -> Context {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    // verify_wave9_test.go
    #[test]
    fn test_verify_buildkite_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if !request.url.ends_with("/v2/user") {
                return ok(404);
            }
            match header(request, "authorization") {
                "Bearer good" => body(200, r#"{"id":"u1"}"#),
                _ => body(401, r#"{"message":"unauthorized"}"#),
            }
        });
        let cands = vec![
            cand("buildkite_api_token", "good"),
            cand("buildkite_api_token", "bad"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good"].verified, "{:?}", by_value["good"]);
        let bad = &by_value["bad"];
        assert!(
            !bad.verified && bad.detail.contains("inconclusive"),
            "unpinned 401 = {bad:?}, want inconclusive"
        );
    }

    #[test]
    fn test_verify_bitrise_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if !request.url.ends_with("/v0.1/me") {
                return ok(404);
            }
            match header(request, "authorization") {
                // Bitrise documents a bare Authorization value — no Bearer prefix.
                "good" => body(200, r#"{"slug":"u"}"#),
                "Bearer good" => {
                    panic!("Bitrise check sent a Bearer prefix the provider does not use")
                }
                _ => ok(401),
            }
        });
        let cands = vec![
            cand("bitrise_personal_access_token", "good"),
            cand("bitrise_personal_access_token", "bad"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good"].verified, "{:?}", by_value["good"]);
        let bad = &by_value["bad"];
        assert!(
            !bad.verified && bad.detail.contains("inconclusive"),
            "unpinned 401 = {bad:?}, want inconclusive"
        );
    }

    #[test]
    fn test_verify_firebase_web_api_key() {
        let mut fake = vfake(|request: &ProbeRequest| {
            let key = request.url.split("key=").nth(1).unwrap_or("").to_string();
            match key.as_str() {
                "good" => body(200, r#"{"documents":[]}"#),
                "locked" => body(
                    403,
                    r#"{"error":{"code":403,"message":"PERMISSION_DENIED"}}"#,
                ),
                _ => body(
                    400,
                    r#"{"error":{"code":400,"message":"API_KEY_INVALID","status":"INVALID_ARGUMENT"}}"#,
                ),
            }
        });
        let context = ctx(&[("firebase_project", "acme")]);
        let cands = vec![
            Candidate {
                type_name: "firebase_web_api_key".to_string(),
                value: "good".to_string(),
                context: context.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "firebase_web_api_key".to_string(),
                value: "bad".to_string(),
                context: context.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "firebase_web_api_key".to_string(),
                value: "locked".to_string(),
                context: context.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "firebase_web_api_key".to_string(),
                value: "noctx".to_string(),
                context: Context::new(),
                ..Candidate::default()
            },
        ];
        let out = verdicts(&cands, &mut fake);
        assert!(fake.requests.iter().all(|r| r
            .url
            .contains("/v1/projects/acme/databases/(default)/documents")));
        let by_value = by_value(&out);
        assert!(by_value["good"].verified, "{:?}", by_value["good"]);
        let bad = &by_value["bad"];
        assert!(
            !bad.verified && !bad.detail.is_empty() && !bad.detail.contains("inconclusive"),
            "API_KEY_INVALID 400 = {bad:?}, want decisive rejection"
        );
        let locked = &by_value["locked"];
        assert!(
            !locked.verified && locked.detail.contains("inconclusive"),
            "locked database = {locked:?}, want inconclusive"
        );
        let noctx = &by_value["noctx"];
        assert!(
            !noctx.verified && noctx.detail.contains("context missing"),
            "missing context = {noctx:?}"
        );
    }

    #[test]
    fn test_verify_auth0_client_secret() {
        let mut saw_form = String::new();
        let mut fake = vfake(|request: &ProbeRequest| {
            assert!(
                request.url.ends_with("/oauth/token"),
                "unexpected url {}",
                request.url
            );
            assert_eq!(
                request.method, "POST",
                "Auth0 check used {}, want POST",
                request.method
            );
            saw_form = String::from_utf8_lossy(&request.body).to_string();
            if saw_form.contains("client_secret=good") {
                body(200, r#"{"access_token":"t","token_type":"Bearer"}"#)
            } else if saw_form.contains("client_secret=no-grant") {
                body(
                    403,
                    r#"{"error":"unauthorized_client","error_description":"Grant type not allowed"}"#,
                )
            } else {
                body(401, r#"{"error":"invalid_client"}"#)
            }
        });
        let context = ctx(&[
            ("auth0_domain", "https://tenant.auth0.com"),
            ("auth0_client_id", "0123456789abcdef0123456789abcdef"),
        ]);
        let cands = vec![
            Candidate {
                type_name: "auth0_client_secret".to_string(),
                value: "good".to_string(),
                context: context.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "auth0_client_secret".to_string(),
                value: "bad".to_string(),
                context: context.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "auth0_client_secret".to_string(),
                value: "no-grant".to_string(),
                context: context.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "auth0_client_secret".to_string(),
                value: "orphan".to_string(),
                context: Context::new(),
                ..Candidate::default()
            },
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good"].verified, "{:?}", by_value["good"]);
        let bad = &by_value["bad"];
        assert!(
            !bad.verified && bad.detail == "rejected by provider",
            "invalid_client = {bad:?}, want rejected"
        );
        let no_grant = &by_value["no-grant"];
        assert!(
            no_grant.verified && no_grant.detail.contains("grant"),
            "unauthorized_client = {no_grant:?}, want verified-no-grant"
        );
        let orphan = &by_value["orphan"];
        assert!(
            !orphan.verified && orphan.detail.contains("context missing"),
            "missing context = {orphan:?}, want context-missing verdict"
        );
        assert!(
            saw_form.contains("grant_type=client_credentials"),
            "token request form = {saw_form:?}"
        );
        assert!(
            saw_form.contains("client_id=0123456789abcdef0123456789abcdef"),
            "token request form = {saw_form:?}"
        );
    }

    // TestVerifyAuth0DomainPinned — the production pin, exercised through verify_all.
    #[test]
    fn test_verify_auth0_domain_pinned() {
        let mut fake = vfake(|_: &ProbeRequest| ok(200));
        let context = ctx(&[
            ("auth0_domain", "https://evil.example.com"),
            ("auth0_client_id", "0123456789abcdef0123456789abcdef"),
        ]);
        let cands = vec![Candidate {
            type_name: "auth0_client_secret".to_string(),
            value: "whateversecretvalue1234567890abcdef".to_string(),
            context,
            ..Candidate::default()
        }];
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 1);
        assert!(!out[0].verified);
        assert!(
            out[0].detail.contains("not an auth0.com"),
            "off-tenant domain verdict = {:?}",
            out[0]
        );
        assert!(fake.requests.is_empty(), "an off-tenant domain was dialed");
    }

    #[test]
    fn test_verify_dockerhub_access_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            assert!(
                request.url.ends_with("/v2/users/login"),
                "unexpected url {}",
                request.url
            );
            assert_eq!(
                request.method, "POST",
                "Docker check used {}, want POST",
                request.method
            );
            let auth = header(request, "authorization");
            let encoded = auth.strip_prefix("Basic ").unwrap_or("");
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
                .unwrap_or_default();
            let (user, pass) = decoded.split_once(':').unwrap_or(("", ""));
            assert_eq!(user, "octocat", "basic auth user");
            if pass == "good" {
                body(200, r#"{"token":"jwt"}"#)
            } else {
                // Docker's failure body is not pinned: inconclusive, never "dead".
                ok(401)
            }
        });
        let context = ctx(&[("dockerhub_username", "octocat")]);
        let cands = vec![
            Candidate {
                type_name: "dockerhub_access_token".to_string(),
                value: "good".to_string(),
                context: context.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "dockerhub_access_token".to_string(),
                value: "bad".to_string(),
                context: context.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "dockerhub_access_token".to_string(),
                value: "orphan".to_string(),
                context: Context::new(),
                ..Candidate::default()
            },
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good"].verified, "{:?}", by_value["good"]);
        let bad = &by_value["bad"];
        assert!(
            !bad.verified && bad.detail.contains("inconclusive"),
            "unpinned 401 = {bad:?}, want inconclusive"
        );
        let orphan = &by_value["orphan"];
        assert!(
            !orphan.verified && orphan.detail.contains("context missing"),
            "missing username = {orphan:?}, want context-missing verdict"
        );
    }
}

mod verify_core_port {
    use super::verify_port::*;
    use crate::verify::{is_verifiable, verify_all, Dialer, ProbeRequest};
    use base64::Engine;

    // verify_test.go

    // Unsupported and empty types are filtered before any network happens.
    #[test]
    fn test_verify_filters_unsupported_and_dedupes() {
        let mut fake = vfake(|_: &ProbeRequest| ok(200));
        let cands = vec![
            cand("slack_token", "xoxb-dup"),
            cand("slack_token", "xoxb-dup"),
            cand("publishable_key", "pk-live-nope"),
            cand("github_token", ""),
        ];
        let out = verify_all(&cands, &mut fake, &mut NoDial);
        assert_eq!(out.len(), 1, "expected one deduped candidate: {out:?}");
        assert_eq!(out[0].value, "xoxb-dup");
        assert!(
            !is_verifiable("stripe_publishable_key"),
            "public-by-design keys must never be actively probed"
        );
    }

    // GitHub check: bearer accepted or rejected.
    #[test]
    fn test_verify_github() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "Bearer good-token" {
                ok(200)
            } else {
                ok(401)
            }
        });
        let cands = vec![
            cand("github_token", "good-token"),
            cand("github_token", "bad-token"),
        ];
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 2, "unexpected verdict count: {out:?}");
        let by_value = by_value(&out);
        assert!(
            by_value["good-token"].verified,
            "good token should verify: {:?}",
            by_value["good-token"]
        );
        let bad = &by_value["bad-token"];
        assert!(!bad.verified, "401 token should not verify: {bad:?}");
        assert!(
            !bad.detail.is_empty(),
            "rejected verdict should carry a note"
        );
        assert_eq!(fake.requests.len(), 2, "each value must probe once");
    }

    // TestProviderLimiterSpaces — Go spaces same-provider probes; the Rust seam has
    // no limiter (the transport owns pacing), so this pins that verify_all itself
    // does not serialize or delay.
    #[test]
    fn test_provider_limiter_spaces() {
        let mut fake = vfake(|_: &ProbeRequest| ok(200));
        let cands = vec![
            cand("github_token", "a"),
            cand("github_token", "b"),
            cand("github_token", "c"),
        ];
        let start = std::time::Instant::now();
        let out = verify_all(&cands, &mut fake, &mut NoDial);
        assert_eq!(out.len(), 3);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "verify_all must not pace"
        );
    }

    // Twilio: basic-auth with the key as username against Accounts/{SID}.json.
    #[test]
    fn test_verify_twilio_live_key() {
        let mut fake = vfake(|request: &ProbeRequest| {
            let auth = header(request, "authorization");
            let encoded = auth.strip_prefix("Basic ").unwrap_or("");
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
                .unwrap_or_default();
            let (user, pass) = decoded.split_once(':').unwrap_or(("", "x"));
            if user == "SKlive" && pass.is_empty() && request.url.ends_with("/SKlive.json") {
                ok(200)
            } else {
                ok(401)
            }
        });
        let cands = vec![cand("twilio_api_key", "SKlive")];
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 1);
        assert!(out[0].verified, "live twilio key should verify: {:?}", out);
    }

    // OpenAI: GET /v1/models with the Bearer token.
    #[test]
    fn test_verify_openai_live_key() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "Bearer sk-good" {
                ok(200)
            } else {
                ok(401)
            }
        });
        let cands = vec![
            cand("openai_api_key", "sk-good"),
            cand("openai_api_key", "sk-bad"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(
            by_value["sk-good"].verified,
            "good openai key should verify: {out:?}"
        );
        assert!(
            !by_value["sk-bad"].verified,
            "rejected openai key must not verify: {out:?}"
        );
    }

    struct AlwaysDial;
    impl Dialer for AlwaysDial {
        fn connect(&mut self, _host: &str, _port: &str) -> bool {
            true
        }
    }
    struct NeverDial;
    impl Dialer for NeverDial {
        fn connect(&mut self, _host: &str, _port: &str) -> bool {
            false
        }
    }

    // database_url verifies by TCP connect only; the dialer is the seam.
    #[test]
    fn test_verify_database_url_reachable() {
        let mut dialer = AlwaysDial;
        let cands = vec![cand(
            "database_url",
            "postgres://user:pass@db.example.com:5432/app",
        )];
        let out = verify_all(&cands, &mut vfake(|_: &ProbeRequest| ok(500)), &mut dialer);
        assert_eq!(out.len(), 1);
        assert!(out[0].verified, "reachable database should verify: {out:?}");

        let mut dialer = NeverDial;
        let out = verify_all(&cands, &mut vfake(|_: &ProbeRequest| ok(500)), &mut dialer);
        assert_eq!(out.len(), 1);
        assert!(
            !out[0].verified,
            "unreachable database must not verify: {out:?}"
        );
    }

    // The Tier-1 providers without a safe read-only probe stay out of the active verifier.
    #[test]
    fn test_verifiable_types_exclude_unprobeable_types() {
        for ty in [
            "google_oauth_client_secret", // needs the paired client_id and a POST exchange
            "slack_app_token",            // Socket Mode only
            "razorpay_key_secret",        // needs the paired key_id
        ] {
            assert!(!is_verifiable(ty), "{ty} must not be probed");
        }
    }

    // Telegram: GET /bot<token>/getMe; 200 with ok:true = live.
    #[test]
    fn test_verify_telegram_bot_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if request.url.contains("/bot1234567890:AAgood/getMe") {
                body(200, r#"{"ok":true,"result":{"username":"smokebot"}}"#)
            } else {
                ok(401)
            }
        });
        let cands = vec![
            cand("telegram_bot_token", "1234567890:AAgood"),
            cand("telegram_bot_token", "1234567890:AAbad"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(
            by_value["1234567890:AAgood"].verified,
            "live telegram bot should verify: {out:?}"
        );
        assert!(
            !by_value["1234567890:AAbad"].verified,
            "rejected telegram bot must not verify: {out:?}"
        );
    }

    // Discord: the webhook URL itself is the probe target; only GET is issued, and a
    // host outside the allowlist is refused before any request.
    #[test]
    fn test_verify_discord_webhook() {
        let good = "https://discord.com/api/webhooks/123456789012345678/AAgood";
        let mut fake = vfake(|request: &ProbeRequest| {
            assert_eq!(request.method, "GET");
            if request.url == good {
                body(200, r#"{"id":"123456789012345678","name":"hook"}"#)
            } else {
                ok(401)
            }
        });
        let bad = "https://discord.com/api/webhooks/123456789012345678/AAbad";
        let foreign = "https://evil.example.com/api/webhooks/123456789012345678/AAgood";
        let cands = vec![
            cand("discord_webhook_url", good),
            cand("discord_webhook_url", bad),
            cand("discord_webhook_url", foreign),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(
            by_value[good].verified,
            "live webhook should verify: {out:?}"
        );
        assert!(
            !by_value[bad].verified,
            "rejected webhook must not verify: {out:?}"
        );
        let foreign_v = &by_value[foreign];
        assert!(
            !foreign_v.verified && foreign_v.detail == "host not allowed",
            "foreign host must be refused without a request: {foreign_v:?}"
        );
        assert_eq!(
            fake.requests.len(),
            2,
            "the foreign host must not be dialed"
        );
    }

    // Mapbox: GET /tokens/v2?access_token=... ; 200 = live.
    #[test]
    fn test_verify_mapbox_secret_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if request.url.contains("access_token=sk.good") {
                body(200, "[]")
            } else {
                ok(401)
            }
        });
        let cands = vec![
            cand("mapbox_secret_token", "sk.good"),
            cand("mapbox_secret_token", "sk.bad"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(
            by_value["sk.good"].verified,
            "live mapbox token should verify: {out:?}"
        );
        assert!(
            !by_value["sk.bad"].verified,
            "rejected mapbox token must not verify: {out:?}"
        );
    }

    // Supabase: the project host is derived from the token's ref claim.
    #[test]
    fn test_verify_supabase_service_role_jwt() {
        let b64url =
            |raw: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_bytes());
        let payload = b64url(r#"{"role":"service_role","ref":"abcdefghijklmnopqrst"}"#);
        let no_ref = b64url(r#"{"role":"service_role"}"#);
        let good = format!("eyJhbGciOiJIUzI1NiJ9.{payload}.sigsigsig");
        let orphan = format!("eyJhbGciOiJIUzI1NiJ9.{no_ref}.sigsigsig");

        let good_key = good.clone();
        let mut fake = vfake(move |request: &ProbeRequest| {
            if header(request, "apikey") == good_key {
                body(200, "{}")
            } else {
                ok(401)
            }
        });
        let cands = vec![
            cand("supabase_service_role_jwt", &good),
            cand("supabase_service_role_jwt", &orphan),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(
            by_value[&good].verified,
            "accepted supabase key should verify: {out:?}"
        );
        let orphan_v = &by_value[&orphan];
        assert!(
            !orphan_v.verified && orphan_v.detail == "no project ref in token",
            "token without ref must be reported, not probed: {orphan_v:?}"
        );
        assert_eq!(fake.requests.len(), 1, "the orphan must not be probed");
        assert!(fake.requests[0]
            .url
            .contains("abcdefghijklmnopqrst.supabase.co"));
    }

    // The bearer/api-key endpoints share one shape: provider URL, one auth header,
    // 200 = live.
    #[test]
    fn test_verify_tier1_header_endpoints() {
        let cases: [(&str, &str, &str); 4] = [
            ("huggingface", "huggingface_token", "Bearer live-value"),
            ("sentry", "sentry_auth_token", "Bearer live-value"),
            ("brevo", "brevo_api_key", "live-value"),
            ("resend", "resend_token", "Bearer live-value"),
        ];
        for (name, ty, expected) in cases {
            let mut fake = vfake(move |request: &ProbeRequest| {
                let auth = if name == "brevo" {
                    header(request, "api-key").to_string()
                } else {
                    header(request, "authorization").to_string()
                };
                if auth == expected {
                    body(200, "{}")
                } else {
                    ok(401)
                }
            });
            let cands = vec![cand(ty, "live-value"), cand(ty, "dead-value")];
            let out = verdicts(&cands, &mut fake);
            let by_value = by_value(&out);
            assert!(
                by_value["live-value"].verified,
                "live {name} key should verify: {out:?}"
            );
            assert!(
                !by_value["dead-value"].verified,
                "rejected {name} key must not verify: {out:?}"
            );
        }
    }
}

mod verify_e1_ai_port {
    use super::verify_port::*;
    use super::{has_type, scan};
    use crate::verify::{is_verifiable, Candidate, ProbeRequest};

    fn rep(n: usize, s: &str) -> String {
        s.repeat(n)
    }

    // verify_e1_test.go
    #[test]
    fn test_e1_detector_matches() {
        let a = rep(58, "a");
        let admin = format!("sk-admin-{a}T3BlbkFJ{a}");
        let svc = format!("sk-svcacct-{a}T3BlbkFJ{a}");
        let anthropic_body = format!("sk-ant-api03-{}AA", &"aB3xK9".repeat(16)[..93]);
        let cases: Vec<(&str, String)> = vec![
            (
                "deepseek_api_key",
                r#"deepseek: "Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8";"#.to_string(),
            ),
            (
                "cohere_api_key",
                format!(r#"cohere: "{}";"#, rep(4, "Qw3rTy9Pz2")),
            ),
            (
                "vercel_api_token",
                r#"vercel: "Qw3rTy9Pz2Lm5Nv8Qw3rTy9";"#.to_string(),
            ),
            (
                "mistral_api_key",
                r#"mistral: "Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8";"#.to_string(),
            ),
            (
                "huggingface_org_token",
                "api_org_abcdefghijklmnopqrstuvwxyzabcdefgh".to_string(),
            ),
            (
                "huggingface_token",
                "hf_Qw3rQw3rQw3rQw3rQw3rQw3rQw3rQw3rQw".to_string(),
            ),
            ("openai_api_key", format!(r#"k = "{admin}";"#)),
            ("openai_api_key", format!(r#"k = "{svc}";"#)),
            ("anthropic_api_key", format!(r#"k = "{anthropic_body}";"#)),
        ];
        for (ty, body) in cases {
            let found = scan(&body);
            assert!(has_type(&found, ty), "no {ty} reported for {body:?}");
        }
    }

    #[test]
    fn test_e1_detectors_reject_near_misses() {
        let cases: Vec<(&str, String)> = vec![
            ("deepseek_api_key", r#"deepseek: "short";"#.to_string()),
            ("cohere_api_key", r#"cohere: "short";"#.to_string()),
            (
                "vercel_api_token",
                r#"vercel: "prj_aaaaaaaaaaaaaaaaaaaa";"#.to_string(),
            ),
            ("mistral_api_key", r#"mistral: "short";"#.to_string()),
            ("huggingface_org_token", "api_org_short".to_string()),
            (
                "huggingface_org_token",
                "api_org_ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGH".to_string(),
            ),
            (
                "openai_api_key",
                format!(r#"k = "sk-admin-{}";"#, rep(58, "a")),
            ),
            (
                "anthropic_api_key",
                format!(r#"k = "sk-ant-api03-{}";"#, rep(20, "a")),
            ),
        ];
        for (ty, body) in cases {
            let found = scan(&body);
            assert!(
                !has_type(&found, ty),
                "a near-miss was reported as {ty}: {found:?}"
            );
        }
    }

    #[test]
    fn test_e1_ai_verify_types() {
        // Research 17 did not pin an identity endpoint for these two; their
        // documented models endpoints now back a read-only verifier.
        for ty in ["cohere_api_key", "mistral_api_key"] {
            assert!(is_verifiable(ty), "{ty} has a documented models endpoint");
        }
    }

    #[test]
    fn test_verify_deepseek_key() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "Bearer good" {
                ok(200)
            } else {
                ok(401)
            }
        });
        let cands = vec![
            cand("deepseek_api_key", "good"),
            cand("deepseek_api_key", "bad"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good"].verified, "{:?}", by_value["good"]);
        let bad = &by_value["bad"];
        assert!(
            !bad.verified && bad.detail.contains("unpinned"),
            "DeepSeek 401 = {bad:?}, want inconclusive (failure body unpinned)"
        );
    }

    #[test]
    fn test_verify_vercel_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "Bearer good" {
                ok(200)
            } else {
                ok(401)
            }
        });
        let cands = vec![cand("vercel_api_token", "good")];
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 1);
        assert!(out[0].verified, "live Vercel token did not verify: {out:?}");
    }

    #[test]
    fn test_verify_huggingface_org_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "Bearer org-good" {
                ok(200)
            } else {
                ok(401)
            }
        });
        let cands = vec![cand("huggingface_org_token", "org-good")];
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 1);
        assert!(
            out[0].verified,
            "live Hugging Face org token did not verify: {out:?}"
        );
    }

    // verify_ai_test.go
    #[test]
    fn test_verify_ai_provider_identity_endpoints() {
        let mut fake = vfake(
            |request: &ProbeRequest| match header(request, "authorization") {
                "Bearer or-good" | "Bearer gq-good" | "Bearer xa-good" | "Bearer rp-good" => {
                    ok(200)
                }
                _ => ok(401),
            },
        );
        let pairs: [(&str, &str); 8] = [
            ("openrouter_api_key", "or-good"),
            ("openrouter_api_key", "or-dead"),
            ("groq_api_key", "gq-good"),
            ("groq_api_key", "gq-dead"),
            ("xai_api_key", "xa-good"),
            ("xai_api_key", "xa-dead"),
            ("replicate_api_token", "rp-good"),
            ("replicate_api_token", "rp-dead"),
        ];
        let cands: Vec<Candidate> = pairs.iter().map(|(ty, v)| cand(ty, v)).collect();
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 8, "expected eight verdicts: {out:?}");
        let by_value = by_value(&out);
        for (value, want) in [
            ("or-good", true),
            ("or-dead", false),
            ("gq-good", true),
            ("gq-dead", false),
            ("xa-good", true),
            ("xa-dead", false),
            ("rp-good", true),
            ("rp-dead", false),
        ] {
            let v = &by_value[value];
            assert_eq!(
                v.verified, want,
                "{value} verified = {}, want {want} ({})",
                v.verified, v.detail
            );
            assert!(
                !v.detail.is_empty(),
                "{value}: the verdict carries no reason"
            );
        }
    }

    #[test]
    fn test_ai_provider_shapes_are_exact() {
        let alnum = |n: usize| {
            const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            (0..n)
                .map(|i| CHARS[i % CHARS.len()] as char)
                .collect::<String>()
        };
        let hexs = |n: usize| {
            const CHARS: &[u8] = b"0123456789abcdef";
            (0..n)
                .map(|i| CHARS[i % CHARS.len()] as char)
                .collect::<String>()
        };
        let cases: Vec<(String, &str)> = vec![
            (format!("sk-or-v1-{}", hexs(64)), "openrouter_api_key"),
            (format!("gsk_{}", alnum(52)), "groq_api_key"),
            (format!("xai-{}", alnum(80)), "xai_api_key"),
            (format!("r8_{}", alnum(37)), "replicate_api_token"),
            (format!("pplx-{}", alnum(48)), "perplexity_api_key"),
        ];
        for (value, want) in cases {
            let body = format!(r#"var k = "{value}";"#);
            let found = scan(&body);
            let typed = found
                .iter()
                .find(|hit| hit.value == value)
                .map(|hit| hit.type_name)
                .unwrap_or("");
            assert_eq!(
                typed, want,
                "{value:?} reported as {typed:?}, want {want:?}"
            );
        }

        // The near-misses: a value that is not the provider's shape is not that provider's key.
        for near in [
            format!("sk-or-v1-{}", hexs(63)), // one short
            format!("gsk_{}", alnum(51)),     // one short
            format!("xai-{}", alnum(81)),     // one long
            format!("r8_{}", alnum(36)),      // one short
        ] {
            let body = format!(r#"var k = "{near}";"#);
            let found = scan(&body);
            for hit in &found {
                assert!(
                    !matches!(
                        hit.type_name,
                        "openrouter_api_key"
                            | "groq_api_key"
                            | "xai_api_key"
                            | "replicate_api_token"
                    ),
                    "near-miss {near:?} reported as {}",
                    hit.type_name
                );
            }
        }
    }
}

mod verify_keyword_port {
    use super::verify_port::*;
    use super::{has_type, scan};
    use crate::verify::{Candidate, ProbeRequest};
    use base64::Engine;

    pub(super) fn alnum(n: usize) -> String {
        const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        (0..n).map(|i| CHARS[i % CHARS.len()] as char).collect()
    }
    pub(super) fn lower(n: usize) -> String {
        const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        (0..n).map(|i| CHARS[i % CHARS.len()] as char).collect()
    }
    pub(super) fn hexs(n: usize) -> String {
        const CHARS: &[u8] = b"0123456789abcdef";
        (0..n).map(|i| CHARS[i % CHARS.len()] as char).collect()
    }

    fn typed_value(body: &str, value: &str) -> String {
        scan(body)
            .iter()
            .find(|hit| hit.value == value)
            .map(|hit| hit.type_name.to_string())
            .unwrap_or_default()
    }

    // verify_keyword_test.go
    #[test]
    fn test_verify_keyword_batch_identity_endpoints() {
        let mut fake = vfake(|request: &ProbeRequest| {
            match header(request, "authorization") {
                "Bearer bl-good" | "Bearer mi-good" | "Bearer ck-good" => return ok(200),
                _ => {}
            }
            if header(request, "x-api-key") == "ap-good" {
                return ok(200);
            }
            if header(request, "x-figma-token") == "fg-good" {
                return ok(200);
            }
            // PDFShift authenticates with the key as a basic-auth password.
            let auth = header(request, "authorization");
            if let Some(encoded) = auth.strip_prefix("Basic ") {
                if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                    if String::from_utf8_lossy(&decoded) == "api:ps-good" {
                        return ok(200);
                    }
                }
            }
            // PDFLayer takes the key as a query parameter.
            if request.url.contains("access_key=pl-good") {
                return ok(200);
            }
            ok(401)
        });
        let pairs: [(&str, &str); 14] = [
            ("apollo_api_key", "ap-good"),
            ("apollo_api_key", "ap-dead"),
            ("bitly_access_token", "bl-good"),
            ("bitly_access_token", "bl-dead"),
            ("miro_api_token", "mi-good"),
            ("miro_api_token", "mi-dead"),
            ("figma_personal_access_token", "fg-good"),
            ("figma_personal_access_token", "fg-dead"),
            ("clerk_secret_key", "ck-good"),
            ("clerk_secret_key", "ck-dead"),
            ("pdfshift_api_key", "ps-good"),
            ("pdfshift_api_key", "ps-dead"),
            ("pdflayer_api_key", "pl-good"),
            ("pdflayer_api_key", "pl-dead"),
        ];
        let cands: Vec<Candidate> = pairs.iter().map(|(ty, v)| cand(ty, v)).collect();
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 14, "expected fourteen verdicts: {out:?}");
        let by_value = by_value(&out);
        for (value, want) in [
            ("ap-good", true),
            ("ap-dead", false),
            ("bl-good", true),
            ("bl-dead", false),
            ("mi-good", true),
            ("mi-dead", false),
            ("fg-good", true),
            ("fg-dead", false),
            ("ck-good", true),
            ("ck-dead", false),
            ("ps-good", true),
            ("ps-dead", false),
            ("pl-good", true),
            ("pl-dead", false),
        ] {
            let v = &by_value[value];
            assert_eq!(
                v.verified, want,
                "{value} verified = {}, want {want} ({})",
                v.verified, v.detail
            );
            assert!(
                !v.detail.is_empty(),
                "{value}: the verdict carries no reason"
            );
        }
    }

    #[test]
    fn test_keyword_batch_shapes_are_exact() {
        let cases: Vec<(String, String, &str)> = vec![
            (
                format!(r#"apollo: "{}";"#, alnum(22)),
                alnum(22),
                "apollo_api_key",
            ),
            (
                format!(r#"autodesk: "{}";"#, alnum(32)),
                alnum(32),
                "autodesk_client_id",
            ),
            (
                format!(r#"autodeskSecret: "{}";"#, alnum(16)),
                alnum(16),
                "autodesk_client_secret",
            ),
            (
                format!(r#"bitly: "{}";"#, alnum(40)),
                alnum(40),
                "bitly_access_token",
            ),
            (
                format!(r#"miro: "{}";"#, alnum(27)),
                alnum(27),
                "miro_api_token",
            ),
            (
                format!("figd_{}", alnum(40)),
                format!("figd_{}", alnum(40)),
                "figma_personal_access_token",
            ),
            (
                format!(r#"sk_live_{}-x";"#, alnum(20)),
                format!("sk_live_{}-x", alnum(20)),
                "clerk_secret_key",
            ),
            (
                format!(r#"pdfshift: "{}";"#, hexs(32)),
                hexs(32),
                "pdfshift_api_key",
            ),
            (
                format!(r#"pdflayer: "{}";"#, lower(32)),
                lower(32),
                "pdflayer_api_key",
            ),
            (
                format!(r#"html2pdf: "{}";"#, alnum(64)),
                alnum(64),
                "html2pdf_api_key",
            ),
            (
                format!(r#"mailerlite: "{}";"#, lower(32)),
                lower(32),
                "mailerlite_api_key",
            ),
            (
                format!(r#"convertkit: "{}_";"#, alnum(21)),
                format!("{}_", alnum(21)),
                "convertkit_api_key",
            ),
            (
                format!(r#"algolia: "{}";"#, alnum(32)),
                alnum(32),
                "algolia_admin_key",
            ),
        ];
        for (body, value, want) in cases {
            let typed = typed_value(&body, &value);
            assert_eq!(
                typed, want,
                "{value:?} reported as {typed:?}, want {want:?}"
            );
        }
    }

    #[test]
    fn test_keyword_batch_needs_the_providers_name() {
        for ty in [
            "apollo_api_key",
            "autodesk_client_id",
            "autodesk_client_secret",
            "bitly_access_token",
            "miro_api_token",
            "pdfshift_api_key",
            "pdflayer_api_key",
            "html2pdf_api_key",
            "mailerlite_api_key",
            "convertkit_api_key",
            "algolia_admin_key",
        ] {
            let body = format!(r#"var k = "{}";"#, alnum(32));
            let found = scan(&body);
            assert!(
                !has_type(&found, ty),
                "{ty} claimed a value with no provider's name next to it"
            );
        }
    }

    #[test]
    fn test_keyword_batch_matches_every_binding_form() {
        let value = alnum(22);
        for body in [
            format!(r#"apollo: "{value}";"#),
            format!(r#"apolloKey: "{value}";"#),
            format!(r#"apolloApiKey: "{value}";"#),
            format!(r#"APOLLO_KEY: "{value}";"#),
            format!(r#""apollo": "{value}""#),
        ] {
            let typed = typed_value(&body, &value);
            assert_eq!(
                typed, "apollo_api_key",
                "{body:?} reported as {typed:?}, want apollo_api_key"
            );
        }
    }

    // Clerk and Stripe share the sk_live_/sk_test_ prefix; the shape tells them apart.
    #[test]
    fn test_clerk_does_not_claim_a_stripe_key() {
        let stripe = format!("sk_live_{}", "abcdefghijklmnopqrstuvwx");
        let body = format!(r#"var k = "{stripe}";"#);
        let typed = typed_value(&body, &stripe);
        assert_ne!(
            typed, "clerk_secret_key",
            "a Stripe key was claimed as a Clerk secret key"
        );
        assert_eq!(
            typed, "stripe_secret_key",
            "a Stripe key was reported as {typed:?}, want stripe_secret_key"
        );
    }
}

mod verify_providers_port {
    use super::scan;
    use super::verify_keyword_port::{alnum, hexs};
    use super::verify_port::*;
    use crate::verify::{Candidate, ProbeRequest};
    use base64::Engine;

    // verify_providers_test.go
    #[test]
    fn test_verify_provider_identity_endpoints() {
        let mut fake = vfake(|request: &ProbeRequest| {
            match header(request, "authorization") {
                "Bearer cf-good" | "Bearer dp-good" | "Bearer at-good" => return ok(200),
                _ => {}
            }
            // Mailgun authenticates with the key as a basic-auth password.
            let auth = header(request, "authorization");
            if let Some(encoded) = auth.strip_prefix("Basic ") {
                if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                    if String::from_utf8_lossy(&decoded) == "api:mg-good" {
                        return ok(200);
                    }
                }
            }
            ok(401)
        });
        let pairs: [(&str, &str); 8] = [
            ("contentful_personal_access_token", "cf-good"),
            ("contentful_personal_access_token", "cf-dead"),
            ("doppler_token", "dp-good"),
            ("doppler_token", "dp-dead"),
            ("airtable_personal_access_token", "at-good"),
            ("airtable_personal_access_token", "at-dead"),
            ("mailgun_private_key", "mg-good"),
            ("mailgun_private_key", "mg-dead"),
        ];
        let cands: Vec<Candidate> = pairs.iter().map(|(ty, v)| cand(ty, v)).collect();
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 8, "expected eight verdicts: {out:?}");
        let by_value = by_value(&out);
        for (value, want) in [
            ("cf-good", true),
            ("cf-dead", false),
            ("dp-good", true),
            ("dp-dead", false),
            ("at-good", true),
            ("at-dead", false),
            ("mg-good", true),
            ("mg-dead", false),
        ] {
            let v = &by_value[value];
            assert_eq!(
                v.verified, want,
                "{value} verified = {}, want {want} ({})",
                v.verified, v.detail
            );
            assert!(
                !v.detail.is_empty(),
                "{value}: the verdict carries no reason"
            );
        }
    }

    #[test]
    fn test_provider_shapes_are_exact() {
        let cases: Vec<(String, &str)> = vec![
            (
                format!("CFPAT-{}", alnum(43)),
                "contentful_personal_access_token",
            ),
            (format!("dp.ct.{}", alnum(40)), "doppler_token"),
            (
                format!("pat{}.{}", alnum(14), hexs(64)),
                "airtable_personal_access_token",
            ),
            (format!("key-{}", hexs(32)), "mailgun_private_key"),
            (
                format!("account-{}", "aB3xK9mQ7pR2wTzL5nCd"),
                "gemini_api_key",
            ),
        ];
        for (value, want) in cases {
            let body = format!(r#"var k = "{value}";"#);
            let found = scan(&body);
            let typed = found
                .iter()
                .find(|hit| hit.value == value)
                .map(|hit| hit.type_name)
                .unwrap_or("");
            assert_eq!(
                typed, want,
                "{value:?} reported as {typed:?}, want {want:?}"
            );
        }

        // The near-misses: a value that is not the provider's shape is not that provider's key.
        for near in [
            format!("CFPAT-{}", alnum(42)),                // one short
            format!("dp.ct.{}", alnum(39)),                // one short
            format!("pat{}.{}", alnum(14), hexs(63)),      // one short
            format!("key-{}", hexs(31)),                   // one short
            format!("account-{}", "12345678901234567890"), // digits only: an account id
        ] {
            let body = format!(r#"var k = "{near}";"#);
            let found = scan(&body);
            for hit in &found {
                assert!(
                    !matches!(
                        hit.type_name,
                        "contentful_personal_access_token"
                            | "doppler_token"
                            | "airtable_personal_access_token"
                            | "mailgun_private_key"
                            | "gemini_api_key"
                    ),
                    "near-miss {near:?} reported as {}",
                    hit.type_name
                );
            }
        }
    }
}

mod verify_providers2_port {
    use super::scan;
    use super::verify_keyword_port::{alnum, hexs};
    use super::verify_port::*;
    use crate::no_verifier_reason;
    use crate::verify::{is_verifiable, Candidate, ProbeRequest};

    fn typed_value(body: &str, value: &str) -> String {
        scan(body)
            .iter()
            .find(|hit| hit.value == value)
            .map(|hit| hit.type_name.to_string())
            .unwrap_or_default()
    }

    // verify_providers2_test.go
    #[test]
    fn test_verify_provider_identity_endpoints_second_half() {
        let mut fake = vfake(|request: &ProbeRequest| {
            match header(request, "authorization") {
                "Bearer sb-good" => return ok(200),
                "Bearer ni-good" => return ok(200),
                // Notion answers 403 for a live key whose integration may not read
                // this endpoint — still a working key.
                "Bearer ni-restricted" => return ok(403),
                _ => {}
            }
            ok(401)
        });
        let pairs: [(&str, &str); 5] = [
            ("supabase_project_key", "sb-good"),
            ("supabase_project_key", "sb-dead"),
            ("notion_integration_secret", "ni-good"),
            ("notion_integration_secret", "ni-restricted"),
            ("notion_integration_secret", "ni-dead"),
        ];
        let cands: Vec<Candidate> = pairs.iter().map(|(ty, v)| cand(ty, v)).collect();
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 5, "expected five verdicts: {out:?}");
        let by_value = by_value(&out);
        for (value, want) in [
            ("sb-good", true),
            ("sb-dead", false),
            ("ni-good", true),
            ("ni-restricted", true),
            ("ni-dead", false),
        ] {
            let v = &by_value[value];
            assert_eq!(
                v.verified, want,
                "{value} verified = {}, want {want} ({})",
                v.verified, v.detail
            );
            assert!(
                !v.detail.is_empty(),
                "{value}: the verdict carries no reason"
            );
        }
    }

    #[test]
    fn test_provider_shapes_second_half_are_exact() {
        // A JWT: a base64url header, a base64url payload and a signature.
        let jwt = || format!("eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MTIzNDU2Nzg5MH0.{}", alnum(40));

        let cases: Vec<(String, String, &str)> = vec![
            (
                format!(r#"var k = "sbp_{}";"#, hexs(40)),
                format!("sbp_{}", hexs(40)),
                "supabase_project_key",
            ),
            (
                format!(r#"var k = "secret_{}";"#, alnum(43)),
                format!("secret_{}", alnum(43)),
                "notion_integration_secret",
            ),
            (
                format!(
                    r#"var k = "https://hooks.zapier.com/hooks/catch/{}/{}";"#,
                    alnum(12),
                    alnum(16)
                ),
                format!(
                    "https://hooks.zapier.com/hooks/catch/{}/{}",
                    alnum(12),
                    alnum(16)
                ),
                "zapier_catch_hook",
            ),
            (
                format!(r#"var mondayToken = "{}";"#, jwt()),
                jwt(),
                "monday_api_token",
            ),
        ];
        for (body, value, want) in cases {
            let typed = typed_value(&body, &value);
            assert_eq!(
                typed, want,
                "{value:?} reported as {typed:?}, want {want:?}"
            );
        }

        // The near-misses: a value that is not the provider's shape is not that provider's key.
        for (body, value) in [
            (
                r#"var k = "sbp_short";"#.to_string(),
                "sbp_short".to_string(),
            ),
            (
                r#"var k = "secret_short";"#.to_string(),
                "secret_short".to_string(),
            ),
            (
                r#"var k = "https://hooks.zapier.com/hooks/catch/short";"#.to_string(),
                "https://hooks.zapier.com/hooks/catch/short".to_string(),
            ),
            (
                r#"var mondayToken = "notajwt";"#.to_string(),
                "notajwt".to_string(),
            ),
        ] {
            let found = scan(&body);
            for hit in &found {
                assert!(
                    !matches!(
                        hit.type_name,
                        "supabase_project_key"
                            | "notion_integration_secret"
                            | "zapier_catch_hook"
                            | "monday_api_token"
                    ),
                    "near-miss {value:?} reported as {}",
                    hit.type_name
                );
            }
        }

        // The length rule is the discriminator. Go calls the validators directly;
        // the Rust validators are crate-private, so the same guarantee is pinned
        // through the detector: one character short is not that provider's key.
        let supabase_short = format!("sbp_{}", hexs(39));
        let notion_short = format!("secret_{}", alnum(42));
        let zapier_short = format!("https://hooks.zapier.com/hooks/catch/{}", alnum(12));
        for (name, value, keyword_body) in [
            (
                "supabase one short",
                supabase_short.clone(),
                format!(r#"var sbp = "{supabase_short}";"#),
            ),
            (
                "notion one short",
                notion_short.clone(),
                format!(r#"var secret = "{notion_short}";"#),
            ),
            (
                "zapier one segment short",
                zapier_short.clone(),
                format!(r#"var hook = "{zapier_short}";"#),
            ),
        ] {
            let typed = typed_value(&keyword_body, &value);
            assert!(
                !matches!(
                    typed.as_str(),
                    "supabase_project_key" | "notion_integration_secret" | "zapier_catch_hook"
                ),
                "{name}: {value:?} was claimed as {typed}"
            );
        }
    }

    // A Monday token is only Monday's when the source says so.
    #[test]
    fn test_monday_token_needs_both_the_keyword_and_the_shape() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MTIzNDU2Nzg5MH0.abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRST";
        let body = format!(r#"var mondayToken = "{jwt}";"#);
        let found = scan(&body);
        assert!(
            found.iter().any(|hit| hit.type_name == "monday_api_token"),
            "a Monday-named JWT was not reported as a monday_api_token"
        );

        // Without the keyword the same value is a JWT and nothing more.
        let plain = scan(&format!(r#"var k = "{jwt}";"#));
        for hit in &plain {
            assert_ne!(
                hit.type_name, "monday_api_token",
                "a JWT with no Monday keyword was reported as a monday_api_token"
            );
        }
    }

    // The Zapier hook ships with no verifier, and says why.
    #[test]
    fn test_zapier_hook_has_no_verifier() {
        assert!(
            !is_verifiable("zapier_catch_hook"),
            "the Zapier catch-hook is listed as verifiable — a GET fires the hook"
        );
        let reason = no_verifier_reason("zapier_catch_hook")
            .expect("the Zapier catch-hook states no verifier status");
        assert!(
            !reason.is_empty(),
            "the Zapier catch-hook's verifier status carries no reason"
        );
    }
}

mod verify_providers3_port {
    use super::verify_port::*;
    use super::{has_type, scan};
    use crate::verify::{Candidate, Context, ProbeRequest};

    // verify_providers3_test.go
    #[test]
    fn test_new_provider_detectors() {
        let cases: [(&str, &str); 3] = [
            ("pagerduty_token", r#"pagerduty: "y_NbAkKc66ryYTWUXYEu";"#),
            (
                "circleci_token",
                r#"circleci: "a3f5c9d1b7e2f4069a5c8d3b1e7f2c04d6e8f0a1";"#,
            ),
            (
                "posthog_api_key",
                r#"posthog: "phx_Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2Lm5Nv8Qw3rTy9Pz2";"#,
            ),
        ];
        for (ty, body) in cases {
            let found = scan(body);
            assert!(has_type(&found, ty), "no {ty} reported for {body:?}");
        }
    }

    #[test]
    fn test_new_provider_detectors_reject_near_misses() {
        let cases: [(&str, &str); 5] = [
            ("pagerduty_token", r#"pagerduty: "short";"#),
            ("pagerduty_token", r#"pagerduty: "y_NbAkKc66ryYTWUXYE";"#), // 19 characters
            ("circleci_token", r#"circleci: "short";"#),
            (
                "circleci_token",
                r#"circleci: "a3f5c9d1b7e2f4069a5c8d3b1e7f2c04d6e8f0a";"#,
            ), // 39 hex
            ("posthog_api_key", r#"posthog: "phx_short";"#),
        ];
        for (ty, body) in cases {
            let found = scan(body);
            assert!(
                !has_type(&found, ty),
                "a near-miss was reported as {ty}: {found:?}"
            );
        }
    }

    #[test]
    fn test_verify_pagerduty_token() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "accept") != "application/vnd.pagerduty+json;version=2" {
                return ok(400);
            }
            match header(request, "authorization") {
                "Token token=good-key" => ok(200),
                "Token token=weird-key" => body(401, r#"{"oops":true}"#),
                _ => body(
                    401,
                    r#"{"error":{"message":"Invalid Input Provided","code":2001}}"#,
                ),
            }
        });
        let cands = vec![
            cand("pagerduty_token", "good-key"),
            cand("pagerduty_token", "bad-key"),
            cand("pagerduty_token", "weird-key"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good-key"].verified, "{:?}", by_value["good-key"]);
        let bad = &by_value["bad-key"];
        assert!(
            !bad.verified && bad.detail == "rejected by provider",
            "decisive 401 = {bad:?}, want rejected"
        );
        let weird = &by_value["weird-key"];
        assert!(
            !weird.verified && weird.detail.contains("inconclusive"),
            "unexpected 401 body = {weird:?}, want inconclusive"
        );
    }

    #[test]
    fn test_verify_circleci_token() {
        let mut fake = vfake(
            |request: &ProbeRequest| match header(request, "circle-token") {
                "good-key" => ok(200),
                "weird-key" => body(401, "{}"),
                _ => body(401, r#"{"message":"You must log in first."}"#),
            },
        );
        let cands = vec![
            cand("circleci_token", "good-key"),
            cand("circleci_token", "bad-key"),
            cand("circleci_token", "weird-key"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good-key"].verified, "{:?}", by_value["good-key"]);
        let bad = &by_value["bad-key"];
        assert!(
            !bad.verified && bad.detail == "rejected by provider",
            "decisive 401 = {bad:?}, want rejected"
        );
        let weird = &by_value["weird-key"];
        assert!(
            !weird.verified && weird.detail.contains("inconclusive"),
            "unexpected 401 body = {weird:?}, want inconclusive"
        );
    }

    #[test]
    fn test_verify_posthog_key() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "Bearer good-key"
                && request.url.ends_with("/api/users/@me/")
            {
                return ok(200);
            }
            body(
                401,
                r#"{"type":"authentication_error","code":"authentication_failed"}"#,
            )
        });
        let mut context = Context::new();
        context.insert(
            "posthog_host".to_string(),
            "https://us.posthog.com".to_string(),
        );
        let shared = context.clone();
        let cands = vec![
            Candidate {
                type_name: "posthog_api_key".to_string(),
                value: "good-key".to_string(),
                context: shared.clone(),
                ..Candidate::default()
            },
            Candidate {
                type_name: "posthog_api_key".to_string(),
                value: "bad-key".to_string(),
                context: shared,
                ..Candidate::default()
            },
            cand("posthog_api_key", "no-context"),
        ];
        let out = verdicts(&cands, &mut fake);
        let by_value = by_value(&out);
        assert!(by_value["good-key"].verified, "{:?}", by_value["good-key"]);
        let bad = &by_value["bad-key"];
        assert!(
            !bad.verified && bad.detail.contains("unpinned"),
            "unpinned 401 = {bad:?}, want inconclusive"
        );
        let none = &by_value["no-context"];
        assert!(
            !none.verified && none.detail == "context missing: posthog_host",
            "no-context key = {none:?}"
        );
        assert_eq!(fake.requests.len(), 2, "the no-context row must not probe");
    }
}

mod verify_longtail_port {
    use super::verify_port::*;
    use crate::verify::{is_verifiable, Candidate, ProbeRequest};

    // verify_longtail_test.go
    #[test]
    fn test_verify_long_tail_identity_endpoints() {
        let mut fake = vfake(|request: &ProbeRequest| {
            let private_token = header(request, "private-token");
            if private_token == "glpat-good" {
                return ok(200);
            }
            if private_token.is_empty() {
                match header(request, "authorization") {
                    "Bearer nt-good" => return ok(200),
                    "Bearer nt-dead" => return ok(401),
                    _ => {}
                }
            }
            if header(request, "dd-api-key") == "dd-good" {
                return ok(200);
            }
            ok(401)
        });
        let pairs: [(&str, &str); 6] = [
            ("gitlab_routable_pat", "glpat-good"),
            ("gitlab_routable_pat", "glpat-dead"),
            ("notion_api_token", "nt-good"),
            ("notion_api_token", "nt-dead"),
            ("datadog_access_token", "dd-good"),
            ("datadog_access_token", "dd-dead"),
        ];
        let cands: Vec<Candidate> = pairs.iter().map(|(ty, v)| cand(ty, v)).collect();
        let out = verdicts(&cands, &mut fake);
        assert_eq!(out.len(), 6, "expected six verdicts: {out:?}");
        let by_value = by_value(&out);
        for (value, want) in [
            ("glpat-good", true),
            ("glpat-dead", false),
            ("nt-good", true),
            ("nt-dead", false),
            ("dd-good", true),
            ("dd-dead", false),
        ] {
            let v = &by_value[value];
            assert_eq!(
                v.verified, want,
                "{value} verified={want}, got {} ({})",
                v.verified, v.detail
            );
            assert!(
                !v.detail.is_empty(),
                "{value} has no detail; a verdict must say what the provider answered"
            );
        }
    }

    // The types with no read-only endpoint must never be probed.
    #[test]
    fn test_verify_skips_the_unprovable_long_tail() {
        for ty in [
            "microsoft_teams_webhook",
            "linear_client_secret",
            "bitbucket_client_secret",
            "mailchimp_api_key",
            "intercom_api_key",
            "hubspot_api_key",
            "atlassian_api_token",
            "age_secret_key",
            "http_basic_auth_header",
            "npmrc_auth_token",
            "bitbucket_client_id",
            "linear_api_key",
        ] {
            assert!(!is_verifiable(ty), "{ty} must not be actively probed");
        }
    }
}

mod knowledge_port {
    use super::{scan, CORPUS_KEY};
    use serde_json::Value;
    use std::collections::HashSet;

    fn knowledge_dir() -> String {
        format!(
            "{}/../../data/knowledge/jsdetect",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    fn catalog() -> Value {
        let path = format!("{}/catalog.json", knowledge_dir());
        let text = std::fs::read_to_string(&path).expect("catalog.json readable");
        serde_json::from_str(&text).expect("catalog.json parses")
    }

    fn unmigrated_types() -> HashSet<String> {
        let path = format!("{}/unmigrated.json", knowledge_dir());
        let text = std::fs::read_to_string(&path).expect("unmigrated.json readable");
        let doc: Value = serde_json::from_str(&text).expect("unmigrated.json parses");
        doc["types"]
            .as_array()
            .expect("types array")
            .iter()
            .filter_map(|ty| ty.as_str().map(str::to_string))
            .collect()
    }

    // knowledge_test.go
    #[test]
    fn test_knowledge_catalog_compiles() {
        let catalog = catalog();
        let version = catalog["knowledge_version"].as_str().unwrap_or("");
        assert!(!version.is_empty(), "empty knowledge_version");
        let rows = catalog["rows"].as_array().expect("rows array");
        assert!(rows.len() >= 10, "only {} rows", rows.len());
    }

    #[test]
    fn test_knowledge_pack_covers_registry() {
        let catalog = catalog();
        let rows = catalog["rows"].as_array().expect("rows array");
        let packed: HashSet<String> = rows
            .iter()
            .filter_map(|row| row["type"].as_str().map(str::to_string))
            .filter(|ty| !ty.is_empty())
            .collect();
        let unmigrated = unmigrated_types();
        // Go's allDetectorTypes sees only pattern-declared and literally-assigned
        // types: labelled_credential is assigned through a constant and
        // supabase_service_role_jwt through a tuple assignment, so neither is in
        // Go's set — the registry here is the pattern declarations alone.
        let registry: HashSet<String> = crate::registry()
            .iter()
            .map(|pattern| pattern.type_name.to_string())
            .collect();
        for ty in &packed {
            assert!(
                registry.contains(ty),
                "pack type {ty:?} is not in the Rust registry"
            );
        }
        for ty in &registry {
            assert!(
                packed.contains(ty) || unmigrated.contains(ty),
                "registry type {ty:?} is neither packed nor explicitly unmigrated"
            );
        }
    }

    #[test]
    fn test_knowledge_rows_are_never_unsafe() {
        let catalog = catalog();
        let rows = catalog["rows"].as_array().expect("rows array");
        for row in rows {
            let id = row["id"].as_str().unwrap_or("?");
            let status = row["status"].as_str().unwrap_or("");
            let safety = row["safety"].as_str().unwrap_or("");
            let pattern = row["pattern"].as_str().unwrap_or("");
            let bench_rows = row["bench_rows"].as_u64().unwrap_or(0);
            if status == "implemented" {
                assert_eq!(
                    safety, "passive",
                    "{id}: implemented detector is {safety:?}, not passive"
                );
            }
            if status == "retired" && pattern.is_empty() && bench_rows > 0 {
                panic!("{id}: retired row carries bench rows without a pattern");
            }
        }
    }

    // discipline_test.go — the dispatch half that the table well-formedness test
    // does not name on its own.
    #[test]
    fn test_every_verifiable_type_is_dispatched() {
        let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/verify.rs"))
            .expect("verify.rs readable");
        let start = source.find("pub fn check(").expect("check() dispatch");
        let body = &source[start..];
        let body = body
            .find("\npub fn ")
            .map(|end| &body[..end])
            .unwrap_or(body);
        let mut dispatched: HashSet<String> = HashSet::new();
        let arm_re = regex::Regex::new(r#"(?m)^\s+(?:"[a-z0-9_]+"(?:\s*\|\s*"[a-z0-9_]+")*\s*=>)"#)
            .expect("arm regex");
        let name_re = regex::Regex::new(r#""([a-z0-9_]+)""#).expect("name regex");
        for arm in arm_re.find_iter(body) {
            for name in name_re.captures_iter(arm.as_str()) {
                dispatched.insert(name[1].to_string());
            }
        }
        for chk in crate::verify::table() {
            for ty in chk.types {
                dispatched.insert((*ty).to_string());
            }
        }
        for ty in crate::verify::VERIFIABLE {
            assert!(
                dispatched.contains(ty),
                "verifiable type {ty} is dispatched nowhere — the verifier would report it as unverified"
            );
        }
    }

    // secrets_corpus_test.go — known-fake placeholder values must never be
    // reported as unnamed high-entropy strings.
    #[test]
    fn test_value_stopwords_suppress_known_placeholders() {
        let placeholders = [
            "0123456789abcdef0123456789abcdef",
            "1234567890abcdef1234567890abcdef",
            "U0VDUkVUX0tFWV9IRVJFX1JFUExBQ0VfTUU",
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo",
            "0000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffff",
        ];
        let mut body = String::new();
        for p in placeholders {
            body.push_str(&format!(r#"k:"{p}","#));
        }
        body.push_str(&format!(r#"k:"{CORPUS_KEY}""#));
        let found = scan(&body);
        for p in placeholders {
            for hit in &found {
                assert_ne!(
                    hit.value, p,
                    "placeholder {p:?} was reported as {}",
                    hit.type_name
                );
            }
        }
        assert!(
            found.iter().any(|hit| hit.value == CORPUS_KEY),
            "control key was suppressed — the stopword list is eating real values"
        );
    }

    // secrets_bench_test.go — the labelled SecretBench dataset is fetched
    // separately; with no dataset the Go test skips, so the port does the same
    // and otherwise runs the identical tp/fp/fn/tn accounting.
    #[test]
    fn test_secret_bench_benchmark() {
        let dir = std::env::var("SECRETBENCH_DIR").unwrap_or_else(|_| {
            let local = format!("{}/testdata/secretbench", env!("CARGO_MANIFEST_DIR"));
            if std::path::Path::new(&local).is_dir() {
                local
            } else {
                format!("{}/../../testdata/secretbench", env!("CARGO_MANIFEST_DIR"))
            }
        });
        let rows = load_bench_rows(&dir);
        if rows.is_empty() {
            // No dataset committed: the Go test t.Skip()s here.
            return;
        }
        let (tp, fp, fn_, tn) = bench_score(&rows);
        let total = tp + fp + fn_ + tn;
        assert!(
            total > 0,
            "no rows were evaluated — CSV parsing produced nothing usable"
        );
        let _ = (tp, fp, fn_, tn);
    }

    struct BenchRow {
        secret: String,
        true_secret: bool,
    }

    fn load_bench_rows(dir: &str) -> Vec<BenchRow> {
        let mut rows = Vec::new();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return rows;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("csv") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let mut lines = text.lines();
            let Some(header) = lines.next() else {
                continue;
            };
            let cols: Vec<String> = parse_csv_line(header)
                .iter()
                .map(|c| c.trim().to_lowercase())
                .collect();
            let find = |names: &[&str]| cols.iter().position(|c| names.contains(&c.as_str()));
            let (Some(secret_col), Some(label_col)) = (
                find(&["secret", "value"]),
                find(&["label", "truth", "true"]),
            ) else {
                continue;
            };
            for line in lines {
                if line.trim().is_empty() {
                    continue;
                }
                let fields = parse_csv_line(line);
                let get =
                    |i: Option<usize>| i.and_then(|i| fields.get(i)).cloned().unwrap_or_default();
                let secret = get(Some(secret_col));
                if secret.is_empty() {
                    continue;
                }
                let label = get(Some(label_col)).to_lowercase();
                rows.push(BenchRow {
                    secret,
                    true_secret: matches!(label.as_str(), "true" | "1" | "yes"),
                });
            }
        }
        rows
    }

    fn parse_csv_line(line: &str) -> Vec<String> {
        let mut fields = Vec::new();
        let mut field = String::new();
        let mut quoted = false;
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '"' if quoted && chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => quoted = !quoted,
                ',' if !quoted => {
                    fields.push(field.trim().to_string());
                    field.clear();
                }
                _ => field.push(c),
            }
        }
        fields.push(field.trim().to_string());
        fields
    }

    fn bench_score(rows: &[BenchRow]) -> (usize, usize, usize, usize) {
        let (mut tp, mut fp, mut fn_, mut tn) = (0, 0, 0, 0);
        for row in rows {
            let body = format!("var k0 = \"{}\";", row.secret);
            let reported = scan(&body).iter().any(|hit| hit.value == row.secret);
            match (reported, row.true_secret) {
                (true, true) => tp += 1,
                (true, false) => fp += 1,
                (false, true) => fn_ += 1,
                (false, false) => tn += 1,
            }
        }
        (tp, fp, fn_, tn)
    }
}

// Go's verify_wave10_test.go: the Slack prefix gate, Anthropic status mapping,
// the Google/Cloudflare/Discord/Datadog identity checks, the client-build
// escalation and the two new detectors.

mod verify_wave10_port {
    use super::verify_port::*;
    use crate::engine::{extract, Hit};
    use crate::verify::{verify_all, Candidate, ProbeRequest, ProbeResponse, Verdict};

    fn verdict_map(
        cands: &[Candidate],
        fake: &mut VFake<impl FnMut(&ProbeRequest) -> Option<ProbeResponse>>,
    ) -> std::collections::HashMap<String, Verdict> {
        verify_all(cands, fake, &mut NoDial)
            .into_iter()
            .map(|verdict| (verdict.value.clone(), verdict))
            .collect()
    }

    #[test]
    fn slack_prefix_gate_skips_unverifiable_families() {
        let mut fake = vfake(|request: &ProbeRequest| {
            if header(request, "authorization") == "Bearer xoxb-good" {
                body(200, r#"{"ok":true,"team":"t"}"#)
            } else {
                body(200, r#"{"ok":false,"error":"invalid_auth"}"#)
            }
        });
        let out = verdict_map(
            &[
                cand("slack_token", "xoxb-good"),
                cand("slack_token", "xoxb-dead"),
                cand("slack_token", "xoxa-notverifiable"),
            ],
            &mut fake,
        );
        assert!(out["xoxb-good"].verified, "{:?}", out["xoxb-good"]);
        assert!(!out["xoxb-dead"].verified);
        let skipped = &out["xoxa-notverifiable"];
        assert!(!skipped.verified);
        assert!(skipped.detail.contains("no read-only check"), "{skipped:?}");
        assert_eq!(fake.requests.len(), 2, "xoxa must not be dialed");
    }

    #[test]
    fn anthropic_statuses_map_live_dead_and_inconclusive() {
        let mut fake = vfake(|request: &ProbeRequest| {
            assert!(!header(request, "x-api-key").is_empty());
            assert!(!header(request, "anthropic-version").is_empty());
            match header(request, "x-api-key") {
                "good" => body(200, r#"{"data":[]}"#),
                "dead" => body(
                    401,
                    r#"{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}"#,
                ),
                "limited" => ok(429),
                "missing" => ok(404),
                _ => body(
                    400,
                    r#"{"type":"error","error":{"type":"invalid_request_error"}}"#,
                ),
            }
        });
        let out = verdict_map(
            &[
                cand("anthropic_api_key", "good"),
                cand("anthropic_api_key", "dead"),
                cand("anthropic_api_key", "missing"),
                cand("anthropic_api_key", "limited"),
                cand("anthropic_api_key", "badshape"),
            ],
            &mut fake,
        );
        assert!(out["good"].verified, "{:?}", out["good"]);
        assert!(!out["dead"].verified);
        assert!(!out["missing"].verified);
        for value in ["limited", "badshape"] {
            let verdict = &out[value];
            assert!(!verdict.verified, "{verdict:?}");
            assert!(
                verdict.detail.contains("inconclusive"),
                "{value} = {verdict:?}, want inconclusive"
            );
        }
    }

    #[test]
    fn google_oauth_token_verifies_through_tokeninfo() {
        let mut fake = vfake(|request: &ProbeRequest| {
            let token = request
                .url
                .split("access_token=")
                .nth(1)
                .unwrap_or("")
                .split('&')
                .next()
                .unwrap_or("");
            match token {
                "good" => body(
                    200,
                    r#"{"aud":"123","scope":"openid","email":"a@b.c","expires_in":"3000"}"#,
                ),
                "bare" => body(200, r#"{"aud":"123"}"#),
                "dead" => body(
                    400,
                    r#"{"error":"invalid_token","error_description":"Invalid Value"}"#,
                ),
                _ => ok(500),
            }
        });
        let out = verdict_map(
            &[
                cand("google_oauth_token", "good"),
                cand("google_oauth_token", "bare"),
                cand("google_oauth_token", "dead"),
                cand("google_oauth_token", "oops"),
            ],
            &mut fake,
        );
        assert!(out["good"].verified, "{:?}", out["good"]);
        let bare = &out["bare"];
        assert!(!bare.verified);
        assert!(bare.detail.contains("inconclusive"), "{bare:?}");
        assert!(!out["dead"].verified);
        let oops = &out["oops"];
        assert!(!oops.verified);
        assert!(oops.detail.contains("inconclusive"), "{oops:?}");
    }

    #[test]
    fn cloudflare_api_token_verifies_through_the_verify_route() {
        let mut fake = vfake(|request: &ProbeRequest| {
            assert!(
                request.url.contains("/user/tokens/verify"),
                "{}",
                request.url
            );
            match header(request, "authorization") {
                "Bearer good" => body(
                    200,
                    r#"{"result":{"id":"t1","status":"active"},"success":true,"errors":[]}"#,
                ),
                "Bearer disabled" => body(
                    200,
                    r#"{"result":{"id":"t1","status":"disabled"},"success":true,"errors":[]}"#,
                ),
                _ => body(
                    400,
                    r#"{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"messages":[],"result":null}"#,
                ),
            }
        });
        let out = verdict_map(
            &[
                cand("cloudflare_api_token", "good"),
                cand("cloudflare_api_token", "disabled"),
                cand("cloudflare_api_token", "dead"),
            ],
            &mut fake,
        );
        assert!(out["good"].verified, "{:?}", out["good"]);
        let disabled = &out["disabled"];
        assert!(!disabled.verified);
        assert!(disabled.detail.contains("inconclusive"), "{disabled:?}");
        assert!(!out["dead"].verified);
    }

    #[test]
    fn discord_bot_token_verifies_through_users_me() {
        let mut fake = vfake(|request: &ProbeRequest| {
            assert!(request.url.contains("/users/@me"), "{}", request.url);
            match header(request, "authorization") {
                "Bot good" => body(200, r#"{"id":"1","username":"bot"}"#),
                _ => body(401, r#"{"message":"401: Unauthorized","code":0}"#),
            }
        });
        let out = verdict_map(
            &[
                cand("discord_bot_token", "good"),
                cand("discord_bot_token", "dead"),
            ],
            &mut fake,
        );
        assert!(out["good"].verified, "{:?}", out["good"]);
        assert!(!out["dead"].verified);
    }

    #[test]
    fn datadog_api_key_verifies_through_validate() {
        let mut fake = vfake(|request: &ProbeRequest| {
            assert!(request.url.contains("/api/v1/validate"), "{}", request.url);
            if header(request, "dd-api-key") == "good" {
                body(200, r#"{"valid":true}"#)
            } else if header(request, "dd-api-key") == "bare" {
                body(200, r#"{"account":123}"#)
            } else {
                ok(403)
            }
        });
        let out = verdict_map(
            &[
                cand("datadog_api_key", "good"),
                cand("datadog_api_key", "bare"),
                cand("datadog_api_key", "dead"),
            ],
            &mut fake,
        );
        assert!(out["good"].verified, "{:?}", out["good"]);
        let bare = &out["bare"];
        assert!(!bare.verified);
        assert!(bare.detail.contains("inconclusive"), "{bare:?}");
        assert!(!out["dead"].verified);
    }

    #[test]
    fn client_build_prefix_escalates_severity_one_tier() {
        let token = format!("xoxb-{}", "aB3xK9".repeat(8));
        let plain = extract(
            format!("const s = \"{token}\";").as_bytes(),
            "https://x.test/a.js",
        );
        let prefixed = extract(
            format!("const VITE_SLACK_TOKEN = \"{token}\";").as_bytes(),
            "https://x.test/a.js",
        );
        fn slack_hit(hits: &[Hit]) -> Option<&Hit> {
            hits.iter().find(|hit| hit.type_name == "slack_token")
        }
        let (Some(p), Some(q)) = (slack_hit(&plain), slack_hit(&prefixed)) else {
            panic!("slack token not detected: {plain:?} {prefixed:?}");
        };
        assert_eq!(p.severity, "high");
        assert_eq!(q.severity, "critical");
        assert!(
            q.description.contains("client-build prefix"),
            "{}",
            q.description
        );
        assert!(!p.description.contains("client-build prefix"));
    }

    #[test]
    fn google_oauth_token_is_detected() {
        let value = "ya29.a0AfH6SMkQw3rTy9Pz2Lm5Nv8Bx4KdJ7FgH2JkL9MnB4VcX7Zq";
        let hits = extract(
            format!("token = \"{value}\";").as_bytes(),
            "https://x.test/a.js",
        );
        let hit = hits
            .iter()
            .find(|hit| hit.type_name == "google_oauth_token")
            .unwrap_or_else(|| panic!("ya29 token not detected: {hits:?}"));
        assert_eq!(hit.severity, "high");
    }

    #[test]
    fn cloudflare_api_token_is_detected_with_its_value() {
        let value = "Cf0T0k3nAb3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zA7bC9dE2";
        let hits = extract(
            format!("cloudflare_api_token: \"{value}\";").as_bytes(),
            "https://x.test/a.js",
        );
        let hit = hits
            .iter()
            .find(|hit| hit.type_name == "cloudflare_api_token")
            .unwrap_or_else(|| panic!("cloudflare token not detected: {hits:?}"));
        assert_eq!(hit.value, value);
    }
}

mod verify_wave11_port {
    use super::verify_port::*;
    use super::*;
    use crate::verify::ProbeRequest;
    use base64::Engine;

    fn b64url_json(v: &str) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.as_bytes())
    }

    fn make_jwt(payload: &str) -> String {
        format!(
            "{}.{}.{}",
            b64url_json(r#"{"alg":"HS256","typ":"JWT"}"#),
            b64url_json(payload),
            "S".repeat(12)
        )
    }

    #[test]
    fn credential_in_url_noise_gate_downgrades_low_signal_params() {
        let body = concat!(
            r#"var a = "https://x.test/cb?utm_token=abAB12abAB12";"#,
            "\n",
            r#"var b = "https://x.test/cb?token=ghp_aB3aB3aB3aB3aB3aB3aB3aB3aB3aB3aB3";"#,
            "\n",
            r#"var c = "https://x.test/cb?api_key=A3fJ9kL2mN4pQ6r7sT8uV1wX";"#,
            "\n",
            r#"var d = "https://x.test/cb?state=x7Kp2mN9qR4sT7uV1wXyZ&auth_token=abAB12abAB12";"#,
            "\n"
        );
        let hits = scan(body);
        let urls: Vec<&Hit> = hits
            .iter()
            .filter(|hit| hit.type_name == "credential_in_url")
            .collect();
        assert_eq!(urls.len(), 4, "got {hits:?}");

        let sev_of = |needle: &str| -> &Hit {
            urls.iter()
                .find(|hit| hit.value.contains(needle))
                .unwrap_or_else(|| panic!("no credential_in_url containing {needle}"))
        };

        let utm = sev_of("utm_token");
        assert_eq!(utm.severity, "info", "{utm:?}");
        assert!(
            utm.description.contains("low-signal URL parameter"),
            "{utm:?}"
        );

        assert_ne!(sev_of("token=ghp_").severity, "info");
        assert_ne!(sev_of("api_key=").severity, "info");

        let state = sev_of("state=");
        assert_eq!(state.severity, "info", "{state:?}");
    }

    #[test]
    fn jwt_classifier_expires_test_issuers_and_notes_no_expiry() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let cases: Vec<(&str, String, &str, &str)> = vec![
            (
                "expired",
                format!(
                    r#"{{"role":"user","iss":"https://idp.example-corp.com","exp":{}}}"#,
                    now - 86400
                ),
                "medium",
                "JWT expired at",
            ),
            (
                "test issuer",
                format!(
                    r#"{{"role":"user","iss":"http://localhost:8080","exp":{}}}"#,
                    now + 86400
                ),
                "info",
                "JWT from test/local issuer",
            ),
            (
                "no expiry prod",
                r#"{"role":"user","iss":"https://idp.example-corp.com"}"#.to_string(),
                "high",
                "no expiry — permanent credential",
            ),
            (
                "future exp prod",
                format!(
                    r#"{{"role":"user","iss":"https://idp.example-corp.com","exp":{}}}"#,
                    now + 86400
                ),
                "high",
                "",
            ),
        ];
        for (name, payload, want_sev, want_note) in cases {
            let jwt = make_jwt(&payload);
            let hits = scan(&format!("token: \"{jwt}\";"));
            let hit = hits
                .iter()
                .find(|hit| hit.type_name == "jwt")
                .unwrap_or_else(|| panic!("{name}: no jwt hit in {hits:?}"));
            assert_eq!(hit.severity, want_sev, "{name}: {hit:?}");
            if !want_note.is_empty() {
                assert!(
                    hit.description.contains(want_note),
                    "{name}: {} missing {want_note}",
                    hit.description
                );
            }
        }
    }

    #[test]
    fn private_key_pem_findings_carry_the_key_type_note() {
        // The Rust side has no rsa/der crates, so the note is type-only — the
        // same degradation the Go side takes when DER parsing fails.
        let hits = scan("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7xYz9QwErTyUiOp12\n-----END RSA PRIVATE KEY-----\n");
        let hit = hits
            .iter()
            .find(|hit| hit.type_name == "private_key_pem")
            .unwrap_or_else(|| panic!("no private_key_pem hit: {hits:?}"));
        assert!(hit.description.contains("RSA private key"), "{hit:?}");
        assert!(hit.description.contains("rotate immediately"), "{hit:?}");

        for (header, want) in [
            ("EC PRIVATE KEY", "EC private key"),
            ("OPENSSH PRIVATE KEY", "OpenSSH private key"),
            ("PRIVATE KEY", "PKCS#8 private key"),
        ] {
            let note = crate::note::note_private_key_pem(&format!("-----BEGIN {header}-----"));
            assert!(note.contains(want), "{header}: {note}");
            assert!(note.contains("rotate immediately"), "{header}: {note}");
        }
    }

    #[test]
    fn aws_access_key_without_secret_reports_inconclusive() {
        let mut fake = vfake(|_request: &ProbeRequest| None);
        let out = verdicts(
            &[cand("aws_access_key_id", "AKIAIOSFODNN7EXAMPLE")],
            &mut fake,
        );
        assert_eq!(out.len(), 1);
        assert!(!out[0].verified);
        assert!(
            out[0].detail.contains("cannot verify without both parts"),
            "{:?}",
            out[0].detail
        );
        assert!(
            fake.requests.is_empty(),
            "an unpaired key must not be dialed"
        );
    }
}

// --- P2 detector batch: firebase_service_account, database_connection_string,
// jwt_signing_secret — ports of internal/secrets/secrets_p2_test.go ---

const P2_JWT_SECRET: &str = "aB3xK9mQ7pR2wT8zL4vN6cF1hD5gE0jI";

fn p2_service_account_blob(key_id: &str, email: &str) -> String {
    format!(
        r#"{{"type":"service_account","project_id":"demo-project","private_key_id":"{key_id}","client_email":"{email}","private_key":"-----BEGIN RSA PRIVATE KEY-----"}}"#
    )
}

#[test]
fn test_firebase_service_account_detected() {
    let blob = p2_service_account_blob(
        "0123456789abcdef0123456789abcdef01234567",
        "deploy@prod-1.iam.gserviceaccount.com",
    );
    let secs = scan(&format!("cfg = {blob};"));
    let found = first_of_type(&secs, "firebase_service_account").unwrap_or_else(|| {
        panic!(
            "service-account blob not detected (got {:?})",
            types_of(&secs)
        )
    });
    assert_eq!(found.severity, "critical");
    assert!(
        found.description.contains(
            "revoke at console.firebase.google.com/project/demo-project/settings/serviceaccounts"
        ),
        "note missing revoke URL: {}",
        found.description
    );
    assert_eq!(found.value, "deploy@prod-1.iam.gserviceaccount.com");
}

#[test]
fn test_firebase_service_account_missing_fields() {
    for blob in [
        r#"{"type":"service_account","project_id":"demo-project","client_email":"deploy@prod-1.iam.gserviceaccount.com","private_key":"-----BEGIN RSA PRIVATE KEY-----"}"#,
        r#"{"type":"service_account","project_id":"demo-project","private_key_id":"0123456789abcdef0123456789abcdef01234567","private_key":"-----BEGIN RSA PRIVATE KEY-----"}"#,
    ] {
        let secs = scan(&format!("cfg = {blob};"));
        assert!(
            !has_type(&secs, "firebase_service_account"),
            "incomplete blob detected as firebase_service_account"
        );
    }
}

#[test]
fn test_firebase_service_account_window() {
    // Fields more than 2048 characters apart must not co-occur in one window.
    let pad = "x".repeat(2100);
    let blob = format!(
        r#"{{"type":"service_account",{pad}"private_key_id":"0123456789abcdef0123456789abcdef01234567",{pad}"client_email":"deploy@prod-1.iam.gserviceaccount.com","private_key":"-----BEGIN RSA PRIVATE KEY-----"}}"#
    );
    let secs = scan(&format!("cfg = {blob};"));
    assert!(
        !has_type(&secs, "firebase_service_account"),
        "fields spread beyond the 2048-char window were detected"
    );
}

#[test]
fn test_database_connection_string() {
    for body in [
        r#"conn = "postgres://user:pass@host.example.com/db";"#,
        r#"conn = "mongodb+srv://user:pass@cluster.mongodb.net/db";"#,
        r#"conn = "redis://:password@cache.example.com:6379";"#,
        r#"conn = "mysql://admin:s3cret@db.example.com/app";"#,
    ] {
        let secs = scan(body);
        let found = first_of_type(&secs, "database_connection_string")
            .unwrap_or_else(|| panic!("{body}: not detected (got {:?})", types_of(&secs)));
        assert_eq!(found.severity, "high", "{body}");
    }
}

#[test]
fn test_database_connection_string_rejects() {
    // No credentials in the authority — not a database_connection_string.
    for body in [
        r#"conn = "redis://localhost:6379";"#,
        r#"conn = "amqp://localhost:5672";"#,
        r#"conn = "postgres://localhost/myapp";"#,
    ] {
        let secs = scan(body);
        assert!(
            !has_type(&secs, "database_connection_string"),
            "{body}: detected as database_connection_string"
        );
    }
}

#[test]
fn test_database_connection_string_typed_precedence() {
    // The password segment is itself a typed credential: the specific detector
    // owns it and the URL is not reported as database_connection_string.
    let secs = scan(
        r#"conn = "postgres://user:ghp_abcdefghijklmnopqrstuvwxyz0123456789@db.example.com/app";"#,
    );
    assert!(
        !has_type(&secs, "database_connection_string"),
        "URL with a typed password was reported as database_connection_string"
    );
    assert!(
        has_type(&secs, "github_token"),
        "typed password not detected (got {:?})",
        types_of(&secs)
    );
}

#[test]
fn test_jwt_signing_secret_retype() {
    for body in [
        format!(r#"const jwtSecret = "{P2_JWT_SECRET}";"#),
        format!(r#"jwt.sign(payload, "{P2_JWT_SECRET}")"#),
        format!(r#"const HS256 = "{P2_JWT_SECRET}";"#),
    ] {
        let secs = scan(&body);
        let found = first_of_type(&secs, "jwt_signing_secret")
            .unwrap_or_else(|| panic!("{body}: not retyped (got {:?})", types_of(&secs)));
        assert_eq!(found.severity, "critical", "{body}");
        assert!(
            found.description.contains("minting arbitrary valid tokens"),
            "{body}: note = {}",
            found.description
        );
    }
}

#[test]
fn test_jwt_signing_secret_stays_generic() {
    let secs = scan(&format!(r#"const foo = "{P2_JWT_SECRET}";"#));
    assert!(
        !has_type(&secs, "jwt_signing_secret"),
        "unrelated context was retyped as jwt_signing_secret"
    );
    let found = first_of_type(&secs, "high_entropy_string").unwrap_or_else(|| {
        panic!(
            "value not reported as high_entropy_string (got {:?})",
            types_of(&secs)
        )
    });
    assert_eq!(found.value, P2_JWT_SECRET);
}

#[test]
fn test_jwt_signing_secret_supabase_no_regression() {
    // A Supabase service_role JWT is the jwt type's own claim — the
    // signing-key retype must not touch it.
    let hdr =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(br#"{"role":"service_role","iss":"https://abcdefghijkl.supabase.co/auth/v1"}"#);
    let svc = format!("{hdr}.{payload}.Qw3rTy9Pz2Lm5Nv8Bx4Kd");
    let secs = scan(&format!(r#"token: "{svc}""#));
    assert!(
        has_type(&secs, "supabase_service_role_jwt"),
        "service_role JWT not retagged (got {:?})",
        types_of(&secs)
    );
    assert!(
        !has_type(&secs, "jwt_signing_secret"),
        "service_role JWT was retyped as jwt_signing_secret"
    );
}

#[test]
fn test_dangerously_allow_browser_escalation() {
    let key = "sk-proj-Ab3xK9mQ7pR2wT8zL4vN6cF1hD5gE0jI9kLmNoPqrS";
    let found = scan(&format!(
        "const openai = new OpenAI({{ apiKey: \"{key}\", dangerouslyAllowBrowser: true }});"
    ));
    let hit = found
        .iter()
        .find(|h| h.type_name == "openai_api_key")
        .expect("openai key not detected");
    assert!(
        hit.description.contains("dangerouslyAllowBrowser"),
        "note missing browser-context marker: {hit:?}"
    );
    assert_eq!(hit.severity, "critical", "severity not escalated: {hit:?}");

    let plain = scan(&format!("const k = \"{key}\";"));
    assert!(
        plain
            .iter()
            .all(|h| !h.description.contains("dangerouslyAllowBrowser")),
        "browser-context note fired without the marker"
    );

    // The generic entropy family is exempt — only typed detectors escalate.
    let he = "aB3xK9mQ7pR2wT8zL4vN6cF1hD5gE0jI9kLmNoPqrSxyz";
    let secs2 = scan(&format!(
        "cfg = {{ dangerouslyAllowBrowser: true, blob: \"{he}\" }};"
    ));
    for hit in &secs2 {
        if hit.type_name == crate::contextlabel::HIGH_ENTROPY_TYPE
            && hit.description.contains("dangerouslyAllowBrowser")
        {
            panic!("high_entropy_string escalated by the browser rule");
        }
    }
}

#[test]
fn test_credential_context_sub_classifiers() {
    // A — placeholder value demotes to info.
    let secs = scan(r#"const cfg = { password: "change-me-12345" };"#);
    for hit in &secs {
        if hit.type_name == "credential_context_string" {
            assert_eq!(hit.severity, "info", "placeholder severity: {hit:?}");
            assert!(hit.description.contains("placeholder"), "{hit:?}");
        }
    }

    // B — webpack/build-tool context demotes to info.
    let secs = scan(r#"__webpack_require__.r(exports); token: "aB3xK9mQ7pR2wT8zL4vN6cF1hD5";"#);
    let mut found = false;
    for hit in &secs {
        if hit.type_name == "credential_context_string" {
            found = true;
            assert_eq!(hit.severity, "info", "webpack severity: {hit:?}");
            assert!(hit.description.contains("webpack"), "{hit:?}");
        }
    }
    assert!(
        found,
        "credential_context_string did not fire on webpack fixture"
    );

    // C — structured value (IP) demotes to info.
    let secs = scan(r#"host config token: "192.168.10.20";"#);
    for hit in &secs {
        if hit.type_name == "credential_context_string" {
            assert_eq!(hit.severity, "info", "structured severity: {hit:?}");
            assert!(hit.description.contains("structured"), "{hit:?}");
        }
    }

    // Genuine high-entropy assignment stays medium, unmarked.
    let secs = scan(r#"token: "aB3xK9mQ7pR2wT8zL4vN6cF1hD5gE0jI";"#);
    for hit in &secs {
        if hit.type_name == "credential_context_string" {
            assert_eq!(hit.severity, "medium", "genuine severity: {hit:?}");
            for note in ["placeholder", "webpack", "structured"] {
                assert!(!hit.description.contains(note), "{hit:?}");
            }
        }
    }
}

#[test]
fn test_access_token_domain_tagging() {
    // Known provider nearby → retype to <provider>_bearer_token.
    let secs = scan(
        r#"fetch("https://api.stripe.com/v1/charges", { headers: { Authorization: "Bearer tok_live_9f8e7d6c5b4a3210fedc" } });"#,
    );
    let hit = secs
        .iter()
        .find(|h| h.value == "tok_live_9f8e7d6c5b4a3210fedc")
        .expect("bearer token not detected");
    assert_eq!(hit.type_name, "stripe_bearer_token", "{hit:?}");
    assert!(
        hit.description.contains("sent to api.stripe.com"),
        "{hit:?}"
    );

    // No URL context → unchanged, no note.
    let secs = scan(r#"const h = { Authorization: "Bearer abcdef1234567890abcdef" };"#);
    for hit in &secs {
        if hit.value == "abcdef1234567890abcdef" {
            assert!(!hit.description.contains("used with"), "{hit:?}");
            assert!(!hit.description.contains("sent to"), "{hit:?}");
        }
    }

    // Unknown host nearby → note only, no retype.
    let secs = scan(
        r#"call("https://internal.example.org/hook", { Authorization: "Bearer qwer1234tyui0987asdf" });"#,
    );
    let hit = secs
        .iter()
        .find(|h| h.value == "qwer1234tyui0987asdf")
        .expect("bearer token not detected");
    assert_eq!(hit.type_name, "bearer_token", "{hit:?}");
    assert!(
        hit.description.contains("used with internal.example.org"),
        "{hit:?}"
    );
}

#[test]
fn azure_storage_account_key_shape() {
    let key =
        "9gU10Bl9n/oEjcB+oXZ9wiE833JrjaQXBhT3VUAccke67/I4wQr6xUpDzfV7xzHfQyz0D6wchQmSJHdhGIgN/A==";
    assert_eq!(key.len(), 88);

    let conn = format!(
        r#"const cs = "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={key};EndpointSuffix=core.windows.net";"#
    );
    let hits = scan(&conn);
    let hit = hits
        .iter()
        .find(|hit| hit.type_name == "azure_storage_account_key")
        .expect("connection-string AccountKey reported");
    assert_eq!(hit.severity, "critical");
    assert_eq!(hit.value, key, "value must stay verbatim");

    let json = format!(r#"{{"AccountKey": "{key}", "AccountName": "acct"}}"#);
    assert!(scan(&json)
        .iter()
        .any(|hit| hit.type_name == "azure_storage_account_key"));

    for body in [
        "AccountKey=tooshort".to_string(),
        // 88 chars but only four distinct byte values — a repeated table, not a key.
        format!("AccountKey={}", "aB3x".repeat(21) + "aB=="),
        // Right shape, no AccountKey label.
        format!("blob.core.windows.net/{key}"),
    ] {
        assert!(
            !scan(&body)
                .iter()
                .any(|hit| hit.type_name == "azure_storage_account_key"),
            "near-miss reported: {body}"
        );
    }
}

#[test]
fn registry_stats_are_computed_from_the_registry() {
    let stats = crate::registry_stats();
    assert_eq!(stats.pattern_rows, crate::registry().len());
    assert_eq!(stats.verifiable, crate::VERIFIABLE.len());
    assert!(stats.detector_types >= 100, "{stats:?}");
    assert!(
        stats.detector_types <= stats.pattern_rows,
        "one type may have several guard rows: {stats:?}"
    );
}

#[test]
fn firebase_web_key_is_low_severity() {
    // A Firebase web API key is designed to ship in the bundle; it stays typed
    // but low, with the restriction note — never signal-inflating medium/high.
    let body = r#"const cfg = { firebaseConfig: { apiKey: "AIzaSyD4iE2xVvF9kQmN7pLrT3wYzA1bC5dF6gH", authDomain: "app.firebaseapp.com" } };"#;
    let hit = scan(body)
        .into_iter()
        .find(|hit| hit.type_name == "firebase_web_api_key")
        .expect("firebase web API key reported");
    assert_eq!(hit.severity, "low");
}

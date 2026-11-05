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
    assert!(
        has_type(&found, "sensitive_call_arg"),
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
    let inner = b64(&format!(r#"{{"apiKey":"{CORPUS_KEY}"}}"#));
    let outer = b64(&inner);
    let body = format!(r#"var cfg="{outer}";"#);
    for hit in scan(&body) {
        assert_ne!(
            hit.value, CORPUS_KEY,
            "key recovered from a doubly-encoded blob"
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
}

#[test]
fn test_provider_type_wins_over_bare_fallback() {
    let found = scan(r#"google_api_key="AIzaSyBCuw6jnw5EEPX-01lPcuAPXQxJzdzdP8E";"#);
    assert_eq!(found.len(), 1, "want one finding for one key: {found:?}");
    assert_eq!(found[0].type_name, "google_api_key");
}

#[test]
fn test_extract_secrets_keeps_full_value() {
    const MARKER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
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
    assert!(
        has_type(&scan(long), "credential_context_string"),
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
            "sensitive_call_arg",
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
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!(r#"{{"role":"{role}","ref":"abcdefghijklmnopqrst"}}"#).as_bytes());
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
        other if other.starts_with("kw:") => {
            let keyword = &other[3..];
            match keyword {
                "npmrc" => format!("//registry.npmjs.org/:_authToken={secret}"),
                "basicauth" => format!(r#"headers = {{ Authorization: "Basic {secret}" }}"#),
                "monday" => format!(r#"mondayToken: "{secret}";"#),
                "autodesksecret" => format!(r#"autodeskSecret: "{secret}";"#),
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

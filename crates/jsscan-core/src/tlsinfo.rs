//! TLS info: the normalisation Go applies on every read.
//!
//! A nil `[]string` marshals as JSON `null`, and a reader that joins it crashes — the
//! dashboard's TLS tab did exactly that on a scan carrying 117 certificates whose key
//! usage was null. Certificates written by an older build still carry the null, so the
//! fix belongs on the way out as well as on the way in.
//!
//! The stored column is passed through as JSON rather than re-modelled, which makes the
//! port's output *more* faithful to the bytes, not less — except for two things Go's
//! struct marshal does implicitly and this has to do explicitly: nil slices become `[]`,
//! and `omitempty` drops the empty fields. Both are done here, once, for both routes that
//! serve TLS info.

use serde_json::{json, Map, Value};

const CERT_ARRAYS: [&str; 4] = ["dns_names", "ip_addresses", "key_usage", "ext_key_usage"];

/// Normalise one stored TLS record into the shape Go serves.
pub fn normalise(info: Value) -> Value {
    let Some(source) = info.as_object() else {
        // A missing record stays missing: Go marshals a nil *TLSInfo as null.
        return info;
    };

    let mut out = Map::new();
    out.insert("host".into(), string_value(source, "host"));
    out.insert("port".into(), number(source, "port"));
    out.insert("valid".into(), boolean(source, "valid"));
    out.insert("version".into(), string_value(source, "version"));
    out.insert("cipher_suite".into(), string_value(source, "cipher_suite"));
    out.insert("server_name".into(), string_value(source, "server_name"));

    let certificates: Vec<Value> = source
        .get("certificates")
        .and_then(Value::as_array)
        .map(|certs| certs.iter().map(certificate).collect())
        .unwrap_or_default();
    if !certificates.is_empty() {
        out.insert("certificates".into(), Value::Array(certificates));
    }

    // The two hashes used to be called ja3/ja3s. Normalise folds the old key into the
    // honest one, then drops both legacy keys; `omitempty` keeps the empty ones out.
    let mut client_config = string(source, "client_config_sha256");
    if client_config.is_empty() {
        client_config = string(source, "ja3");
    }
    let mut server_hello = string(source, "server_hello_sha256");
    if server_hello.is_empty() {
        server_hello = string(source, "ja3s");
    }
    for (key, value) in [
        ("client_config_sha256", client_config),
        ("server_hello_sha256", server_hello),
        ("ja4s", string(source, "ja4s")),
    ] {
        if !value.is_empty() {
            out.insert(key.into(), Value::String(value));
        }
    }

    let alpn: Vec<Value> = source
        .get("alpn")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !alpn.is_empty() {
        out.insert("alpn".into(), Value::Array(alpn));
    }

    out.insert("ocsp_stapling".into(), boolean(source, "ocsp_stapling"));
    out.insert("tls_ticket".into(), boolean(source, "tls_ticket"));
    out.insert("handshake_ms".into(), number(source, "handshake_ms"));

    let error = string(source, "error");
    if !error.is_empty() {
        out.insert("error".into(), Value::String(error));
    }

    // A zero time.Time marshals as this exact string, so a record that never carried a
    // check time keeps the same value the Go server would send.
    let checked_at = string(source, "checked_at");
    out.insert(
        "checked_at".into(),
        if checked_at.is_empty() {
            json!("0001-01-01T00:00:00Z")
        } else {
            Value::String(checked_at)
        },
    );

    Value::Object(out)
}

fn certificate(value: &Value) -> Value {
    let empty = Map::new();
    let source = value.as_object().unwrap_or(&empty);

    let mut out = Map::new();
    for key in [
        "subject",
        "issuer",
        "serial_number",
        "not_before",
        "not_after",
    ] {
        out.insert(key.into(), string_value(source, key));
    }
    for key in CERT_ARRAYS {
        // Present and null, or absent: both are the nil slice Go normalises to [].
        let list = source
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        out.insert(key.into(), Value::Array(list));
    }
    out.insert("is_ca".into(), boolean(source, "is_ca"));
    for key in ["signature_algorithm", "public_key_algorithm"] {
        out.insert(key.into(), string_value(source, key));
    }
    out.insert("public_key_size".into(), number(source, "public_key_size"));
    out.insert(
        "sha256_fingerprint".into(),
        string_value(source, "sha256_fingerprint"),
    );
    out.insert("is_expired".into(), boolean(source, "is_expired"));
    out.insert(
        "is_expiring_soon".into(),
        boolean(source, "is_expiring_soon"),
    );
    out.insert(
        "days_until_expiry".into(),
        number(source, "days_until_expiry"),
    );
    Value::Object(out)
}

fn string(source: &Map<String, Value>, key: &str) -> String {
    match source.get(key) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn string_value(source: &Map<String, Value>, key: &str) -> Value {
    Value::String(string(source, key))
}

fn number(source: &Map<String, Value>, key: &str) -> Value {
    match source.get(key) {
        Some(Value::Number(number)) => Value::Number(number.clone()),
        _ => json!(0),
    }
}

fn boolean(source: &Map<String, Value>, key: &str) -> Value {
    match source.get(key) {
        Some(Value::Bool(value)) => Value::Bool(*value),
        _ => Value::Bool(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_arrays_become_empty_arrays() {
        let stored = json!({
            "host": "example.com",
            "certificates": [
                {"subject": "CN=example.com", "dns_names": null, "ip_addresses": null,
                 "key_usage": null, "ext_key_usage": null},
                {"subject": "CN=empty", "dns_names": [], "ip_addresses": [],
                 "key_usage": [], "ext_key_usage": []}
            ],
            "alpn": null
        });

        let info = normalise(stored);
        for cert in info["certificates"].as_array().expect("certs") {
            for key in CERT_ARRAYS {
                assert!(cert[key].is_array(), "{key} must be [] not null");
            }
        }
        assert!(
            info.get("alpn").is_none(),
            "an empty ALPN is omitted, as Go's omitempty drops it"
        );
    }

    #[test]
    fn the_legacy_fingerprint_keys_fold_into_the_honest_ones() {
        let stored = json!({"host": "a.test", "ja3": "abc", "ja3s": "def"});
        let info = normalise(stored);
        assert_eq!(info["client_config_sha256"], json!("abc"));
        assert_eq!(info["server_hello_sha256"], json!("def"));
        assert!(info.get("ja3").is_none(), "the deprecated key is dropped");
        assert!(info.get("ja3s").is_none());
    }

    #[test]
    fn unknown_keys_and_empty_optional_fields_are_dropped() {
        let stored = json!({
            "host": "a.test",
            "invented": true,
            "error": "",
            "certificates": [],
            "checked_at": "2026-01-01T00:00:00Z"
        });
        let info = normalise(stored);
        assert!(
            info.get("invented").is_none(),
            "Go's struct has no such field"
        );
        assert!(info.get("error").is_none());
        assert!(info.get("certificates").is_none(), "omitempty");
        assert_eq!(info["checked_at"], json!("2026-01-01T00:00:00Z"));
        assert_eq!(info["port"], json!(0), "zero values are still sent");
    }

    #[test]
    fn a_missing_record_stays_null() {
        assert_eq!(normalise(Value::Null), Value::Null);
    }
}

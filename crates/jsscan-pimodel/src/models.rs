//! The provider model lists.
//!
//! Ported from `internal/pimodel`'s `ListModels`. The HTTP call is injected: the
//! server supplies a guarded transport, the tests supply a table, and the
//! parsing rules — free pricing, the ollama size units, the sort — are the part
//! with the behaviour in it.

use std::path::Path;

use anyhow::{anyhow, Result};
use serde::Serialize;

use crate::discovery::find_ollama_host;

/// One model a provider offers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Model {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "is_false")]
    pub free: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub size_mb: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub details: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

/// `(status, body)`, or the transport failure.
pub type Fetcher<'a> = dyn Fn(&str, &[(&str, &str)]) -> Result<(u16, Vec<u8>), String> + 'a;

/// Ask a provider which models it offers.
pub fn list_models(
    dir: &Path,
    provider: &str,
    api_key: &str,
    fetch: &Fetcher<'_>,
) -> Result<Vec<Model>> {
    let key = if api_key.is_empty() {
        crate::key(dir, provider).unwrap_or_default()
    } else {
        api_key.to_string()
    };
    let base = crate::providers()
        .into_iter()
        .find(|known| known.id == provider)
        .and_then(|known| known.base_url);

    match provider {
        "ollama" => list_ollama_models(fetch),
        "openrouter" | "commandcode" => {
            let base = base.ok_or_else(|| anyhow!("{provider} has no base URL"))?;
            list_http_models(&format!("{base}/models"), &key, provider, fetch)
        }
        other => Err(anyhow!("unknown provider {other:?}")),
    }
}

#[derive(serde::Deserialize)]
struct OllamaTags {
    #[serde(default)]
    models: Vec<OllamaModel>,
}

#[derive(serde::Deserialize)]
struct OllamaModel {
    name: String,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    details: OllamaDetails,
}

#[derive(Default, serde::Deserialize)]
struct OllamaDetails {
    #[serde(default)]
    parameter_size: String,
    #[serde(default)]
    quantization_level: String,
}

fn list_ollama_models(fetch: &Fetcher<'_>) -> Result<Vec<Model>> {
    let host = find_ollama_host(fetch)?;
    let (status, body) = fetch(&format!("http://{host}:11434/api/tags"), &[])
        .map_err(|error| anyhow!("ollama at {host}: {error}"))?;
    if status != 200 {
        return Err(anyhow!("ollama at {host} returned {status}"));
    }
    let payload: OllamaTags = serde_json::from_slice(&body)
        .map_err(|error| anyhow!("ollama at {host}: decode: {error}"))?;

    let mut out: Vec<Model> = payload
        .models
        .into_iter()
        .map(|model| Model {
            id: model.name.clone(),
            name: model.name,
            free: false,
            size_mb: model.size / (1024 * 1024),
            details: format!(
                "{} {}",
                model.details.parameter_size, model.details.quantization_level
            )
            .trim()
            .to_string(),
        })
        .collect();
    out.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(out)
}

#[derive(serde::Deserialize)]
struct HttpList {
    #[serde(default)]
    data: Vec<HttpModel>,
}

#[derive(serde::Deserialize)]
struct HttpModel {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    pricing: serde_json::Value,
}

fn list_http_models(
    url: &str,
    api_key: &str,
    provider: &str,
    fetch: &Fetcher<'_>,
) -> Result<Vec<Model>> {
    let authorization = format!("Bearer {api_key}");
    let headers: Vec<(&str, &str)> = if api_key.is_empty() {
        Vec::new()
    } else {
        vec![("Authorization", authorization.as_str())]
    };
    let (status, body) = fetch(url, &headers).map_err(|error| anyhow!("{provider}: {error}"))?;
    if status != 200 {
        return Err(anyhow!("{provider} returned {status} for the model list"));
    }
    let payload: HttpList =
        serde_json::from_slice(&body).map_err(|error| anyhow!("{provider}: decode: {error}"))?;

    let mut out: Vec<Model> = payload
        .data
        .into_iter()
        .map(|model| Model {
            id: model.id,
            name: model.name,
            free: pricing_is_free(&model.pricing),
            size_mb: 0,
            details: String::new(),
        })
        .collect();
    out.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(out)
}

/// OpenRouter reports `pricing.prompt` as a string; some proxies report a number.
fn pricing_is_free(pricing: &serde_json::Value) -> bool {
    match pricing.get("prompt") {
        Some(serde_json::Value::String(prompt)) => prompt == "0",
        Some(serde_json::Value::Number(number)) => number.as_f64() == Some(0.0),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    #[test]
    fn ollama_models_carry_the_size_and_the_sorted_id() {
        let fetch = |url: &str, _: &[(&str, &str)]| -> Result<(u16, Vec<u8>), String> {
            if url.ends_with("/api/version") {
                return Ok((200, b"{\"version\":\"0.5.0\"}".to_vec()));
            }
            if url.ends_with("/api/tags") {
                return Ok((
                    200,
                    br#"{"models":[
                        {"name":"zeta:latest","size":8388608,"details":{"parameter_size":"7B","quantization_level":"Q4_K_M"}},
                        {"name":"alpha:latest","size":0}
                    ]}"#
                        .to_vec(),
                ));
            }
            Err(format!("unexpected {url}"))
        };
        let dir = TestDir::new();
        let models = list_models(dir.path(), "ollama", "", &fetch).expect("list");
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].id, "alpha:latest");
        assert_eq!(models[1].id, "zeta:latest");
        assert_eq!(models[1].size_mb, 8);
        assert_eq!(models[1].details, "7B Q4_K_M");
    }

    #[test]
    fn a_free_openrouter_model_is_marked_and_the_key_is_sent() {
        let seen = std::cell::RefCell::new(Vec::new());
        let fetch = |url: &str, headers: &[(&str, &str)]| -> Result<(u16, Vec<u8>), String> {
            seen.borrow_mut().push((
                url.to_string(),
                headers
                    .iter()
                    .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
                    .collect::<Vec<_>>(),
            ));
            Ok((
                200,
                br#"{"data":[
                    {"id":"paid/model","pricing":{"prompt":"0.000001"}},
                    {"id":"free/model","name":"Free","pricing":{"prompt":"0"}},
                    {"id":"numeric/model","pricing":{"prompt":0}}
                ]}"#
                .to_vec(),
            ))
        };
        let dir = TestDir::new();
        let models = list_models(dir.path(), "openrouter", "sk-or-test", &fetch).expect("list");
        assert_eq!(models.len(), 3);
        assert_eq!(models[0].id, "free/model");
        assert!(models[0].free);
        assert!(models[1].free, "a numeric zero is free too");
        assert!(!models[2].free);

        let calls = seen.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "https://openrouter.ai/api/v1/models");
        assert_eq!(calls[0].1[0].0, "Authorization");
        assert_eq!(calls[0].1[0].1, "Bearer sk-or-test");
    }

    #[test]
    fn a_stored_key_is_used_when_the_argument_is_empty() {
        let seen = std::cell::RefCell::new(Vec::new());
        let fetch = |_: &str, headers: &[(&str, &str)]| -> Result<(u16, Vec<u8>), String> {
            seen.borrow_mut().push(
                headers
                    .iter()
                    .map(|(_, value)| (*value).to_string())
                    .collect::<Vec<_>>(),
            );
            Ok((200, br#"{"data":[]}"#.to_vec()))
        };
        let dir = TestDir::new();
        std::fs::write(
            dir.path().join("auth.json"),
            br#"{"commandcode":{"apiKey":"cc-test"}}"#,
        )
        .expect("write");
        list_models(dir.path(), "commandcode", "", &fetch).expect("list");
        assert_eq!(seen.borrow()[0][0], "Bearer cc-test");
    }

    #[test]
    fn an_unknown_provider_is_refused() {
        let fetch = |_: &str, _: &[(&str, &str)]| -> Result<(u16, Vec<u8>), String> {
            Ok((200, Vec::new()))
        };
        let dir = TestDir::new();
        assert!(list_models(dir.path(), "nope", "", &fetch).is_err());
    }
}

//! The Pi agent's model choice: read it, write it, and say what it means.
//!
//! Ported from `internal/pimodel`. The choice lives in the agent's own files —
//! `settings.json` (provider and model), `models.json` (provider entries) and
//! `auth.json` (stored keys, mode 0600). This module is the only writer, so the three files
//! cannot drift apart, and every write goes through a temporary sibling and a rename: a
//! half-written config would leave the agent with no model at all.
//!
//! The switch is also a privacy decision. A local provider keeps the tool results on the
//! machine; a remote one does not, and the tool results include verbatim credentials. The
//! selection carries a sentence saying which one is live rather than leaving it to be
//! discovered.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

pub mod discovery;
pub mod models;

pub use models::{list_models, Model};

/// One selectable model provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<&'static str>,
    pub local: bool,
    pub keyed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
    pub built_in: bool,
}

/// The harness's current model choice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Selection {
    pub provider: String,
    pub model: String,
    pub local: bool,
    pub keyed: bool,
    pub has_key: bool,
    pub providers: Vec<Provider>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<&'static str>,
}

/// The three providers the operator can switch between.
///
/// ollama is local: the weights and the scan evidence stay on this machine. The other two
/// are remote, and remote means the tool results — including verbatim credentials — travel
/// to that provider.
pub fn providers() -> Vec<Provider> {
    vec![
        Provider {
            id: "ollama",
            name: "Ollama (local)",
            base_url: None,
            local: true,
            keyed: false,
            note: Some(
                "Runs on this machine. Nothing leaves it: the model, the scan evidence and the credentials all stay here.",
            ),
            built_in: true,
        },
        Provider {
            id: "openrouter",
            name: "OpenRouter",
            base_url: Some("https://openrouter.ai/api/v1"),
            local: false,
            keyed: true,
            note: Some(
                "Remote. Tool results — including verbatim credentials — go to OpenRouter. Its :free models cost nothing.",
            ),
            built_in: true,
        },
        Provider {
            id: "commandcode",
            name: "Command Code Provider API",
            base_url: Some("https://api.commandcode.ai/provider/v1"),
            local: false,
            keyed: true,
            note: Some(
                "Remote. Tool results — including verbatim credentials — go to the Command Code Provider API. Set CMD_ZDR=1 for zero-data-retention upstream routing.",
            ),
            built_in: false,
        },
    ]
}

fn provider_by_id(id: &str) -> Option<Provider> {
    providers().into_iter().find(|provider| provider.id == id)
}

/// The Pi agent's directory: `$PI_AGENT_DIR`, else `~/.pi/agent`.
pub fn dir() -> Result<PathBuf> {
    if let Ok(configured) = std::env::var("PI_AGENT_DIR") {
        let configured = configured.trim();
        if !configured.is_empty() {
            return Ok(PathBuf::from(configured));
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| anyhow!("home directory"))?;
    Ok(PathBuf::from(home).join(".pi").join("agent"))
}

// ── the agent's files ───────────────────────────────────────────────────────────

#[derive(Debug, Default, Serialize, Deserialize)]
struct PiSettings {
    #[serde(rename = "defaultProvider", skip_serializing_if = "Option::is_none")]
    default_provider: Option<String>,
    #[serde(rename = "defaultModel", skip_serializing_if = "Option::is_none")]
    default_model: Option<String>,
    #[serde(
        rename = "lastChangelogVersion",
        skip_serializing_if = "Option::is_none"
    )]
    last_changelog: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PiModels {
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    schema: Option<String>,
    #[serde(default)]
    providers: BTreeMap<String, PiProviderEntry>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PiProviderEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(rename = "baseUrl", skip_serializing_if = "Option::is_none")]
    base_url: Option<String>,
    #[serde(rename = "apiKey", skip_serializing_if = "Option::is_none")]
    api_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    api: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    models: Vec<PiModel>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PiModel {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let raw = fs::read(path)?;
    Ok(serde_json::from_slice(&raw)?)
}

/// Write through a temporary sibling and rename, so a crash never leaves a half-written
/// config behind. `unix_mode` is applied where the platform can express it.
fn write_json_atomic<T: Serialize>(path: &Path, value: &T, unix_mode: u32) -> Result<()> {
    let mut raw = serde_json::to_vec_pretty(value)?;
    raw.push(b'\n');

    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(directory)?;
    let temporary = directory.join(format!(".tmp-{}", std::process::id()));
    fs::write(&temporary, &raw)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(unix_mode))?;
    }

    fs::rename(&temporary, path)?;
    Ok(())
}

// ── reading the current selection ───────────────────────────────────────────────

/// The operator's current provider and model.
pub fn current(dir: &Path) -> Result<Selection> {
    let settings: PiSettings = read_json(&dir.join("settings.json")).unwrap_or_default();
    let provider = settings.default_provider.unwrap_or_default();
    let model = settings.default_model.unwrap_or_default();

    let known = provider_by_id(&provider);
    let selection = Selection {
        local: known.as_ref().is_some_and(|provider| provider.local),
        keyed: known.as_ref().is_some_and(|provider| provider.keyed),
        has_key: key(dir, &provider).is_some_and(|key| !key.is_empty()),
        message: known.as_ref().and_then(|provider| provider.note),
        provider,
        model,
        providers: providers(),
    };
    Ok(selection)
}

/// Pi's own credential entry. The `apiKey` spelling is accepted too: a credential written
/// under the wrong name is silently ignored, and one that looks stored but is not is worse
/// than one that is missing.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Credential {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(rename = "apiKey", skip_serializing_if = "Option::is_none")]
    api_key: Option<String>,
}

impl Credential {
    fn secret(&self) -> &str {
        match (&self.key, &self.api_key) {
            (Some(key), _) if !key.is_empty() => key,
            (_, Some(key)) => key,
            _ => "",
        }
    }
}

/// The stored key for a provider, if any.
pub fn key(dir: &Path, provider: &str) -> Option<String> {
    if provider.is_empty() {
        return None;
    }
    let auth: BTreeMap<String, Credential> = read_json(&dir.join("auth.json")).ok()?;
    let secret = auth.get(provider).map(Credential::secret).unwrap_or("");
    Some(secret.to_string())
}

// ── applying a selection ────────────────────────────────────────────────────────

/// Write the provider, the model and optionally the API key.
///
/// The key goes to `auth.json` at mode 0600, never into `models.json`: that file is
/// world-readable and holds no secrets.
pub fn apply(dir: &Path, provider: &str, model: &str, api_key: &str) -> Result<()> {
    let Some(known) = provider_by_id(provider) else {
        return Err(anyhow!("unknown provider {provider:?}"));
    };
    if model.is_empty() {
        return Err(anyhow!("a model id is required"));
    }
    let stored = key(dir, provider).unwrap_or_default();
    if known.keyed && api_key.is_empty() && stored.is_empty() {
        return Err(anyhow!("{} needs an API key", known.name));
    }

    let mut settings: PiSettings = read_json(&dir.join("settings.json")).unwrap_or_default();
    settings.default_provider = Some(provider.to_string());
    settings.default_model = Some(model.to_string());
    write_json_atomic(&dir.join("settings.json"), &settings, 0o644)?;

    // A local provider needs no models entry here: Pi's built-in entry is kept as the
    // operator left it. A non-built-in provider gets one.
    if let Some(base_url) = known.base_url {
        if !known.built_in {
            let mut models: PiModels =
                read_json(&dir.join("models.json")).unwrap_or_else(|_| PiModels {
                    schema: Some("https://pi.dev/schemas/models.schema.json".to_string()),
                    providers: BTreeMap::new(),
                });
            let entry = models.providers.entry(provider.to_string()).or_default();
            entry.name = Some(known.name.to_string());
            entry.base_url = Some(base_url.to_string());
            entry.api = Some("openai-completions".to_string());
            // The world-readable file points at the variable, never at the key.
            entry.api_key = Some(format!("${}", env_var_for(provider)));
            write_json_atomic(&dir.join("models.json"), &models, 0o644)?;
        }
    }

    if !api_key.is_empty() {
        let mut auth: BTreeMap<String, serde_json::Value> =
            read_json(&dir.join("auth.json")).unwrap_or_default();
        auth.insert(provider.to_string(), serde_json::json!({"apiKey": api_key}));
        write_json_atomic(&dir.join("auth.json"), &auth, 0o600)?;
    }
    Ok(())
}

/// The environment variable Pi reads a provider's key from.
pub fn env_var_for(provider: &str) -> String {
    match provider {
        "openrouter" => "OPENROUTER_API_KEY".to_string(),
        "commandcode" => "COMMANDCODE_API_KEY".to_string(),
        other => format!("{}_API_KEY", other.to_uppercase()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn write(dir: &Path, name: &str, value: serde_json::Value) {
        let raw = serde_json::to_vec_pretty(&value).expect("json");
        fs::write(dir.join(name), raw).expect("write");
    }

    #[test]
    fn current_reads_the_selection_and_says_ollama_is_local() {
        let dir = TestDir::new();
        write(
            dir.path(),
            "settings.json",
            serde_json::json!({
                "defaultProvider": "ollama",
                "defaultModel": "oamazonasgabriel/qwen3.5-4b:q3_k_s-8gbGPU",
            }),
        );
        let selection = current(dir.path()).expect("current");
        assert_eq!(selection.provider, "ollama");
        assert_eq!(selection.model, "oamazonasgabriel/qwen3.5-4b:q3_k_s-8gbGPU");
        assert!(selection.local, "nothing leaves the machine");
        assert!(!selection.has_key, "ollama needs no key");
    }

    #[test]
    fn a_remote_provider_is_not_local_and_finds_its_key() {
        let dir = TestDir::new();
        write(
            dir.path(),
            "settings.json",
            serde_json::json!({
                "defaultProvider": "openrouter",
                "defaultModel": "meta-llama/llama-3.3-70b-instruct:free",
            }),
        );
        write(
            dir.path(),
            "auth.json",
            serde_json::json!({"openrouter": {"apiKey": "sk-or-test"}}),
        );
        let selection = current(dir.path()).expect("current");
        assert!(!selection.local);
        assert!(selection.has_key);
        assert!(
            selection.message.is_some(),
            "a remote provider must say what it means"
        );
    }

    #[test]
    fn apply_writes_three_files_and_never_puts_the_key_in_models_json() {
        let dir = TestDir::new();
        write(
            dir.path(),
            "settings.json",
            serde_json::json!({"defaultProvider": "ollama", "defaultModel": "old"}),
        );
        write(
            dir.path(),
            "models.json",
            serde_json::json!({"$schema": "https://pi.dev/schemas/models.schema.json", "providers": {}}),
        );

        apply(
            dir.path(),
            "commandcode",
            "claude-sonnet-5-5",
            "cc-secret-key",
        )
        .expect("apply");

        let settings: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.path().join("settings.json")).expect("read"))
                .expect("json");
        assert_eq!(settings["defaultProvider"], "commandcode");
        assert_eq!(settings["defaultModel"], "claude-sonnet-5-5");

        let models_raw = fs::read_to_string(dir.path().join("models.json")).expect("read");
        assert!(
            !models_raw.contains("cc-secret-key"),
            "the key must never reach the world-readable file"
        );
        let models: serde_json::Value = serde_json::from_str(&models_raw).expect("json");
        assert_eq!(
            models["providers"]["commandcode"]["baseUrl"],
            "https://api.commandcode.ai/provider/v1"
        );
        assert_eq!(
            models["providers"]["commandcode"]["apiKey"],
            "$COMMANDCODE_API_KEY"
        );

        assert_eq!(
            key(dir.path(), "commandcode").as_deref(),
            Some("cc-secret-key")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join("auth.json"))
                .expect("stat")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "auth.json holds the key");
        }
    }

    #[test]
    fn a_keyed_provider_without_a_key_is_refused() {
        let dir = TestDir::new();
        write(dir.path(), "settings.json", serde_json::json!({}));
        assert!(apply(dir.path(), "openrouter", "some/model", "").is_err());
    }

    #[test]
    fn an_unknown_provider_is_refused() {
        let dir = TestDir::new();
        write(dir.path(), "settings.json", serde_json::json!({}));
        assert!(apply(dir.path(), "nope", "model", "").is_err());
    }

    #[test]
    fn a_local_provider_keeps_its_existing_entry() {
        let dir = TestDir::new();
        write(dir.path(), "settings.json", serde_json::json!({}));
        write(
            dir.path(),
            "models.json",
            serde_json::json!({
                "providers": {
                    "ollama": {
                        "baseUrl": "http://172.25.208.1:11434/v1",
                        "api": "openai-completions",
                        "apiKey": "ollama",
                    }
                }
            }),
        );

        apply(dir.path(), "ollama", "some-model", "").expect("apply");

        let raw = fs::read_to_string(dir.path().join("models.json")).expect("read");
        assert!(
            raw.contains("172.25.208.1"),
            "Pi's built-in ollama points at the wrong host inside WSL; the entry must survive"
        );
    }

    #[test]
    fn environment_variables_match_the_providers() {
        assert_eq!(env_var_for("openrouter"), "OPENROUTER_API_KEY");
        assert_eq!(env_var_for("commandcode"), "COMMANDCODE_API_KEY");
        assert_eq!(env_var_for("custom"), "CUSTOM_API_KEY");
    }
}

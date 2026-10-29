//! The platform's tool registry.
//!
//! Ported from `internal/module`. A module is one tool on the shared dashboard: it
//! declares itself through a descriptor, owns its own routes and tables, and is the unit
//! the tool switcher lists. The host owns the mux, the store and the chrome.
//!
//! The descriptor is also the wire shape `GET /api/modules` returns, so its field names
//! are part of the API — `home_href`, not `home`.
//!
//! **Port note.** Go's `Module` interface also mounts routes (`Register(mux, base)`). The
//! Rust router is a static table, and the only module that owns routes so far is this
//! crate's own host (jsscan). Netvapt's handlers arrive with its crate; until then the
//! registry carries the descriptor and `base()` prefix, which is the part that must not be
//! improvised later. Mounting is a table entry, not a second registry.

use std::error::Error;
use std::fmt;

use serde::Serialize;

/// What a module tells the host about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Descriptor {
    pub id: String,
    pub name: String,
    pub summary: String,
    /// Groups the tool in the picker, e.g. "Web / AppSec" or "Network VAPT". Required:
    /// a tool with no bucket would render headless.
    pub category: String,
    /// Marks the module mounted at the root paths. At most one may be the default.
    #[serde(rename = "default")]
    pub is_default: bool,
    /// The dashboard hash route the switcher opens. Empty means API only.
    #[serde(rename = "home_href")]
    pub home: String,
}

impl Descriptor {
    pub fn new(id: &str, name: &str, summary: &str, category: &str) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            summary: summary.to_string(),
            category: category.to_string(),
            is_default: false,
            home: String::new(),
        }
    }

    pub fn as_default(mut self) -> Self {
        self.is_default = true;
        self
    }

    pub fn with_home(mut self, home: &str) -> Self {
        self.home = home.to_string();
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    InvalidId(String),
    DuplicateId(String),
    SecondDefault(String),
    EmptyCategory(String),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId(id) => write!(
                f,
                "module: id must be 1-32 chars of [a-z0-9_-] and start alphanumeric: {id:?}"
            ),
            Self::DuplicateId(id) => write!(f, "module: duplicate id: {id:?}"),
            Self::SecondDefault(id) => {
                write!(f, "module: a default module is already registered: {id:?}")
            }
            Self::EmptyCategory(id) => write!(f, "module: category is required: {id:?}"),
        }
    }
}

impl Error for RegistryError {}

/// The ordered set of registered modules.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    mods: Vec<Descriptor>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a module.
    ///
    /// Ids must be unique and URL-safe, every module must name a category, and only one
    /// module may be the default.
    pub fn add(&mut self, descriptor: Descriptor) -> Result<(), RegistryError> {
        if !valid_id(&descriptor.id) {
            return Err(RegistryError::InvalidId(descriptor.id));
        }
        if descriptor.category.trim().is_empty() {
            return Err(RegistryError::EmptyCategory(descriptor.id));
        }
        if self.mods.iter().any(|known| known.id == descriptor.id) {
            return Err(RegistryError::DuplicateId(descriptor.id));
        }
        if descriptor.is_default && self.default_module().is_some() {
            let first = self
                .default_module()
                .map(|module| module.id.clone())
                .unwrap_or_default();
            return Err(RegistryError::SecondDefault(first));
        }
        self.mods.push(descriptor);
        Ok(())
    }

    /// The module mounted at the root paths, if any.
    pub fn default_module(&self) -> Option<&Descriptor> {
        self.mods.iter().find(|module| module.is_default)
    }

    /// Every registered module in registration order. Always a slice, so an empty
    /// registry serialises as `[]` and not `null`.
    pub fn descriptors(&self) -> &[Descriptor] {
        &self.mods
    }

    /// The URL prefix a module's routes are mounted under: empty for the default module,
    /// `/api/m/<id>` otherwise. An unknown id yields empty.
    pub fn base(&self, id: &str) -> String {
        match self.mods.iter().find(|module| module.id == id) {
            Some(module) if !module.is_default => format!("/api/m/{id}"),
            _ => String::new(),
        }
    }
}

fn valid_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 32 {
        return false;
    }
    for (index, byte) in id.bytes().enumerate() {
        match byte {
            b'a'..=b'z' | b'0'..=b'9' => {}
            b'-' | b'_' if index > 0 => {}
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jsscan() -> Descriptor {
        Descriptor::new("jsscan", "JS Scanner", "Subdomain…", "Web / AppSec")
            .as_default()
            .with_home("#/scan")
    }

    fn netvapt() -> Descriptor {
        Descriptor::new("netvapt", "Network Recon", "LAN…", "Network VAPT").with_home("#/m/netvapt")
    }

    #[test]
    fn registration_keeps_order_and_reports_the_default() {
        let mut registry = Registry::new();
        registry.add(jsscan()).expect("jsscan");
        registry.add(netvapt()).expect("netvapt");

        let ids: Vec<&str> = registry
            .descriptors()
            .iter()
            .map(|module| module.id.as_str())
            .collect();
        assert_eq!(ids, vec!["jsscan", "netvapt"]);
        assert_eq!(
            registry.default_module().map(|m| m.id.as_str()),
            Some("jsscan")
        );
        assert_eq!(registry.base("jsscan"), "");
        assert_eq!(registry.base("netvapt"), "/api/m/netvapt");
        assert_eq!(registry.base("unknown"), "");
    }

    #[test]
    fn a_second_default_is_refused() {
        let mut registry = Registry::new();
        registry.add(jsscan()).expect("first");
        let error = registry.add(netvapt().as_default()).expect_err("refused");
        assert_eq!(error, RegistryError::SecondDefault("jsscan".to_string()));
    }

    #[test]
    fn ids_must_be_url_safe_and_unique() {
        let mut registry = Registry::new();
        assert!(matches!(
            registry.add(Descriptor::new("Bad Id", "n", "s", "c")),
            Err(RegistryError::InvalidId(_))
        ));
        assert!(matches!(
            registry.add(Descriptor::new("-leading", "n", "s", "c")),
            Err(RegistryError::InvalidId(_))
        ));
        assert!(matches!(
            registry.add(Descriptor::new("ok", "n", "s", "  ")),
            Err(RegistryError::EmptyCategory(_))
        ));

        registry
            .add(Descriptor::new("ok", "n", "s", "c"))
            .expect("first");
        assert!(matches!(
            registry.add(Descriptor::new("ok", "n2", "s", "c")),
            Err(RegistryError::DuplicateId(_))
        ));
    }

    #[test]
    fn the_wire_shape_uses_go_field_names() {
        let value = serde_json::to_value(jsscan()).expect("json");
        assert_eq!(value["home_href"], "#/scan");
        assert!(value.get("home").is_none());
        assert_eq!(value["default"], true);
    }
}

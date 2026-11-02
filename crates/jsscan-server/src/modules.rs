//! The host's module list: what `GET /api/modules` returns.
//!
//! Ported from `cmd/serve/modules.go`. The descriptors are literals, in registration
//! order, and a failure to register is a programming error — Go panics at startup for the
//! same reason, because a dashboard that silently lists fewer tools than it ships is
//! telling the operator something untrue.

use jsscan_module::{Descriptor, Registry};

/// The platform name in the shell, the footer and the page title. Each tool keeps its own
/// name. Go exposes `--brand`; the flag surface arrives with the server CLI at cutover.
pub const DEFAULT_BRAND: &str = "Attack Surface Platform";

/// The tool list, in registration order.
#[allow(clippy::expect_used)]
pub fn registry() -> Registry {
    let mut registry = Registry::new();

    for descriptor in [
        Descriptor::new(
            "jsscan",
            "JS Scanner",
            "Subdomain enumeration, URI crawling, secret detection, TLS analysis and \
             differential auth replay for one target domain.",
            "Web / AppSec",
        )
        .as_default()
        .with_home("#/scan"),
        Descriptor::new(
            "netvapt",
            "VAPT Assistant",
            "Engagement-first network VAPT: discover devices, set scope, run advanced \
             recon, and reason over the evidence with hypotheses and a token budget.",
            "Network VAPT",
        )
        .with_home("#/m/netvapt/engagements"),
    ] {
        registry
            .add(descriptor)
            .expect("the registry is built from literals");
    }

    registry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_the_two_tools_go_ships() {
        let registry = registry();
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
    }

    #[test]
    fn netvapt_mounts_under_its_prefix() {
        assert_eq!(registry().base("netvapt"), "/api/m/netvapt");
        assert_eq!(registry().base("jsscan"), "");
    }
}

//! The live provider model list, with the server's guarded transport.
//!
//! `jsscan-pimodel` owns the parsing and the provider rules; this supplies the
//! one thing it cannot: an HTTP client that goes through netguard and can send
//! the `Authorization` header.

use std::path::Path;

use jsscan_pimodel::Model;

/// Ask `provider` for its models. An empty `api_key` uses the stored key.
pub fn list(dir: &Path, provider: &str, api_key: &str) -> Result<Vec<Model>, String> {
    let fetch = |url: &str, headers: &[(&str, &str)]| -> Result<(u16, Vec<u8>), String> {
        let profile = jsscan_net::client::profile(jsscan_net::client::Stage::Signals, 1);
        let mut session = jsscan_crawl::Session::new();
        let extra: Vec<(String, String)> = headers
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect();
        let fetched = session
            .probe("GET", url, &profile, "jsscan-server/0.1", &extra, &[])
            .map_err(|error| error.to_string())?;
        Ok((fetched.status, fetched.body))
    };
    jsscan_pimodel::list_models(dir, provider, api_key, &fetch).map_err(|error| error.to_string())
}

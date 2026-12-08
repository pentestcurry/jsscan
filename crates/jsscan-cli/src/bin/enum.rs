//! `jsscan-enum` — the enumeration CLI over the ported libraries.
//!
//! Thin by design: the sources, the merge, the comparison and the tool registry
//! are all in `jsscan-enum`; this only wires them to argv and stdout. The fetch
//! is the crawl's own guarded client, so the CLI inherits netguard pinning and
//! the honest agent.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use jsscan_enum::discover::{discover, Source};
use jsscan_enum::sources::{anubis, certspotter, ct, hackertarget, urlscan, wayback};

type Parser_ =
    fn(&str, &str, &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Vec<String>, String>;

struct Http<'a> {
    name: &'static str,
    endpoint: &'static str,
    fetch: &'a dyn Fn(&str) -> Result<Vec<u8>, String>,
    parse: Parser_,
}

impl Source for Http<'_> {
    fn name(&self) -> &str {
        self.name
    }

    fn collect(&self, domain: &str) -> Result<Vec<String>, String> {
        (self.parse)(domain, self.endpoint, self.fetch)
    }
}

/// Every unsigned passive source, with the parser it belongs to.
fn source(name: &str) -> Option<(&'static str, Parser_)> {
    match name {
        "hackertarget" => Some((hackertarget::DEFAULT_ENDPOINT, hackertarget::collect)),
        "wayback" => Some((wayback::DEFAULT_ENDPOINT, wayback::collect)),
        "anubis" => Some((anubis::DEFAULT_ENDPOINT, anubis::collect)),
        "urlscan" => Some((urlscan::DEFAULT_ENDPOINT, urlscan::collect)),
        "ct" => Some((ct::DEFAULT_ENDPOINT, ct::collect)),
        "certspotter" => Some((certspotter::DEFAULT_ENDPOINT, certspotter::collect)),
        _ => None,
    }
}

const ALL_SOURCES: [&str; 6] = [
    "hackertarget",
    "wayback",
    "anubis",
    "urlscan",
    "ct",
    "certspotter",
];

fn fetch_body(url: &str) -> Result<Vec<u8>, String> {
    let profile = jsscan_net::client::profile(jsscan_net::client::Stage::Evidence, 1);
    jsscan_crawl::fetch_url::fetch(url, &profile, "jsscan-cli/0.1")
        .map(|page| page.body)
        .map_err(|error| error.to_string())
}

fn selected_sources(requested: &[String]) -> Result<Vec<&'static str>, String> {
    if requested.is_empty() {
        return Ok(ALL_SOURCES.to_vec());
    }
    let mut out: Vec<&'static str> = Vec::new();
    for name in requested {
        let name = name.trim();
        let Some(canonical) = ALL_SOURCES.iter().find(|known| **known == name).copied() else {
            return Err(format!(
                "unknown source {name:?}; known: {}",
                ALL_SOURCES.join(", ")
            ));
        };
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    Ok(out)
}

fn write_names(path: &PathBuf, names: &[String]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(|error| format!("write {}: {error}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    for name in names {
        writeln!(file, "{name}").map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn emit_json(value: &serde_json::Value) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|error| error.to_string())?
    );
    Ok(())
}

fn tools_for(selected: &[String]) -> Vec<String> {
    if selected.is_empty() {
        return jsscan_enum::tools::RECOMMENDED_TOOLS
            .iter()
            .map(|name| (*name).to_string())
            .collect();
    }
    selected
        .iter()
        .map(|name| name.trim().to_string())
        .collect()
}

#[derive(Parser)]
#[command(
    name = "jsscan-enum",
    version,
    about = "Subdomain enumeration over the ported engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the passive sources and the external tools, and print the merged names.
    Discover {
        domain: String,
        #[arg(long)]
        source: Vec<String>,
        #[arg(long)]
        tool: Vec<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        names: Option<PathBuf>,
    },
    /// Run each source separately and score its exclusive contribution.
    Compare {
        domain: String,
        #[arg(long)]
        source: Vec<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Show the availability of every external enumerator.
    Tools {
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("jsscan-enum: {error}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Discover {
            domain,
            source: requested,
            tool,
            out,
            names,
        } => {
            let selected = selected_sources(&requested)?;
            let fetch = |url: &str| fetch_body(url);
            let mut adapters: Vec<Http<'_>> = Vec::new();
            for &name in &selected {
                let (endpoint, parse) =
                    source(name).ok_or_else(|| format!("unknown source {name}"))?;
                adapters.push(Http {
                    name,
                    endpoint,
                    fetch: &fetch,
                    parse,
                });
            }
            let refs: Vec<&dyn Source> = adapters.iter().map(|a| a as &dyn Source).collect();
            let discovered = discover(&domain, &refs, false)?;

            let tool_names = tools_for(&tool);
            let tool_results = if tool_names.is_empty() {
                Vec::new()
            } else {
                jsscan_runner::tools::run_selected(&domain, &tool_names, Duration::from_secs(120))
            };

            let mut all_names: Vec<String> = discovered
                .names
                .iter()
                .map(|name| name.name.clone())
                .collect();
            for (_, found) in &tool_results {
                all_names.extend(found.iter().cloned());
            }
            all_names.sort();
            all_names.dedup();

            let payload = serde_json::json!({
                "domain": discovered.domain,
                "wildcarded": discovered.wildcarded,
                "names": discovered
                    .names
                    .iter()
                    .map(|name| serde_json::json!({"name": name.name, "sources": name.sources}))
                    .collect::<Vec<_>>(),
                "tools": tool_results
                    .iter()
                    .map(|(name, names)| serde_json::json!({"name": name, "count": names.len()}))
                    .collect::<Vec<_>>(),
                "total": all_names.len(),
                "source_errors": discovered.source_errors
                    .iter()
                    .map(|e| serde_json::json!({"source": e.source, "error": e.error}))
                    .collect::<Vec<_>>(),
                "skipped": discovered.skipped
                    .iter()
                    .map(|s| serde_json::json!({"source": s.source, "reason": s.reason}))
                    .collect::<Vec<_>>(),
                "rejected": discovered.rejected,
            });
            if let Some(path) = &out {
                std::fs::write(
                    path,
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?,
                )
                .map_err(|error| format!("write {}: {error}", path.display()))?;
            } else {
                emit_json(&payload)?;
            }
            if let Some(path) = &names {
                write_names(path, &all_names)?;
            }
            Ok(())
        }
        Command::Compare {
            domain,
            source: requested,
            out,
        } => {
            let selected = selected_sources(&requested)?;
            let fetch = |url: &str| fetch_body(url);
            let mut results = Vec::new();
            for &name in &selected {
                let (endpoint, parse) =
                    source(name).ok_or_else(|| format!("unknown source {name}"))?;
                let adapter = Http {
                    name,
                    endpoint,
                    fetch: &fetch,
                    parse,
                };
                let started = Instant::now();
                let (names, error) = match adapter.collect(&domain) {
                    Ok(names) => (names, None),
                    Err(error) => (Vec::new(), Some(error)),
                };
                results.push(jsscan_enum::compare::SourceResult {
                    name: name.to_string(),
                    names,
                    error,
                    duration_ms: started.elapsed().as_millis() as u64,
                });
            }
            let compared = jsscan_enum::compare::compare(&domain, &results)?;
            let payload = serde_json::to_value(&compared).map_err(|e| e.to_string())?;
            if let Some(path) = &out {
                std::fs::write(
                    path,
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?,
                )
                .map_err(|error| format!("write {}: {error}", path.display()))?;
            } else {
                emit_json(&payload)?;
            }
            Ok(())
        }
        Command::Tools { json } => {
            let registry = jsscan_enum::tools::report_tool_status();
            let kali = jsscan_enum::tools::report_kali_tool_status();
            if json {
                let payload = serde_json::json!({"registry": registry, "kali": kali});
                emit_json(&payload)
            } else {
                for status in &registry {
                    println!(
                        "{:<16} {:<10} {}",
                        status.name,
                        if status.available {
                            "available"
                        } else {
                            "missing"
                        },
                        status.path.as_deref().unwrap_or("")
                    );
                }
                for status in &kali {
                    println!(
                        "{:<16} {:<10} {}",
                        status.name,
                        if status.available {
                            "available"
                        } else {
                            "missing"
                        },
                        status.path.as_deref().unwrap_or("")
                    );
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_takes_the_domain_positionally_and_flags_repeat() {
        let cli = Cli::try_parse_from([
            "jsscan-enum",
            "discover",
            "example.com",
            "--source",
            "ct",
            "--source",
            "certspotter",
            "--tool",
            "subfinder-json",
            "--names",
            "hosts.txt",
        ])
        .expect("parse");
        match cli.command {
            Command::Discover {
                domain,
                source,
                tool,
                out,
                names,
            } => {
                assert_eq!(domain, "example.com");
                assert_eq!(source, vec!["ct", "certspotter"]);
                assert_eq!(tool, vec!["subfinder-json"]);
                assert!(out.is_none());
                assert_eq!(names.expect("names").to_string_lossy(), "hosts.txt");
            }
            _ => panic!("expected discover"),
        }
    }

    #[test]
    fn tools_carries_the_json_flag() {
        let cli = Cli::try_parse_from(["jsscan-enum", "tools", "--json"]).expect("parse");
        match cli.command {
            Command::Tools { json } => assert!(json),
            _ => panic!("expected tools"),
        }
    }
}

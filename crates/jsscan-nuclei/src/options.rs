//! The engine's options, the argument vector they become, and the small pure helpers the
//! runner needs before it spawns anything.
//!
//! The argument order is fixed and tested: the Go runner builds it the same way, and a
//! capture diff is only useful if it is stable. One deliberate difference is variable
//! order — Go iterates a map, so two identical invocations can differ; the port sorts the
//! variables because a nondeterministic command line is not a property worth preserving.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;

/// What the engine is told.
///
/// [`Default::default`] is the zero value (nothing set); the tuned defaults are
/// [`default_options`], which is the Go `DefaultOptions`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub templates_dir: String,
    pub severities: Vec<String>,
    pub tags: Vec<String>,
    pub exclude_tags: Vec<String>,
    pub concurrency: u32,
    pub rate_limit: u32,
    pub timeout: u32,
    pub retries: u32,
    pub silent: bool,
    pub jsonl: bool,
    pub proxy_url: String,
    pub headers: Vec<String>,
    pub variables: BTreeMap<String, String>,
    /// Caps the prioritized target list. Zero means no cap.
    pub max_targets: usize,
}

/// Smart targeting configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SmartOptions {
    pub options: Options,
    pub enable_smart_targeting: bool,
    /// Overrides every target's hints when non-empty.
    pub tech_hints: Vec<String>,
}

/// The Go `DefaultOptions` tuning.
pub fn default_options() -> Options {
    Options {
        concurrency: 25,
        rate_limit: 150,
        timeout: 10,
        retries: 1,
        silent: true,
        jsonl: true,
        ..Options::default()
    }
}

/// The Go `DefaultSmartOptions`: smart targeting on, 500 targets.
pub fn default_smart_options() -> SmartOptions {
    SmartOptions {
        options: Options {
            max_targets: 500,
            ..default_options()
        },
        enable_smart_targeting: true,
        tech_hints: Vec::new(),
    }
}

/// The command line for a scan driven by a target list.
pub fn args_for_list(targets: &[String], opts: &Options) -> Vec<String> {
    let mut args = base_args(opts);
    for target in targets {
        args.push("-u".to_string());
        args.push(target.clone());
    }
    args
}

/// The command line for a scan driven by a target file.
pub fn args_for_file(file: &str, opts: &Options) -> Vec<String> {
    let mut args = vec![
        "-silent".to_string(),
        "-jsonl".to_string(),
        "-no-color".to_string(),
    ];
    args.push("-l".to_string());
    args.push(file.to_string());
    append_tuning(&mut args, opts);
    args
}

fn base_args(opts: &Options) -> Vec<String> {
    let mut args = vec![
        "-silent".to_string(),
        "-jsonl".to_string(),
        "-no-color".to_string(),
    ];
    append_tuning(&mut args, opts);
    args
}

fn append_tuning(args: &mut Vec<String>, opts: &Options) {
    args.push("-timeout".to_string());
    args.push(opts.timeout.to_string());
    args.push("-retries".to_string());
    args.push(opts.retries.to_string());
    args.push("-concurrency".to_string());
    args.push(opts.concurrency.to_string());
    args.push("-rate-limit".to_string());
    args.push(opts.rate_limit.to_string());

    if !opts.templates_dir.is_empty() {
        args.push("-t".to_string());
        args.push(opts.templates_dir.clone());
    }
    if !opts.severities.is_empty() {
        args.push("-severity".to_string());
        args.push(opts.severities.join(","));
    }
    if !opts.tags.is_empty() {
        args.push("-tags".to_string());
        args.push(opts.tags.join(","));
    }
    if !opts.exclude_tags.is_empty() {
        args.push("-exclude-tags".to_string());
        args.push(opts.exclude_tags.join(","));
    }
    if !opts.proxy_url.is_empty() {
        args.push("-proxy".to_string());
        args.push(opts.proxy_url.clone());
    }
    for header in &opts.headers {
        args.push("-H".to_string());
        args.push(header.clone());
    }
    for (key, value) in &opts.variables {
        args.push("-var".to_string());
        args.push(format!("{key}={value}"));
    }
}

/// The domain a pass ran against: the first URL's host, else the first target verbatim.
pub fn extract_domain(targets: &[String]) -> String {
    for target in targets {
        if target.starts_with("http://") || target.starts_with("https://") {
            if let Ok(parsed) = url::Url::parse(target) {
                if let Some(host) = parsed.host_str() {
                    if !host.is_empty() {
                        return match parsed.port() {
                            Some(port) => format!("{host}:{port}"),
                            None => host.to_string(),
                        };
                    }
                }
            }
        }
    }
    targets.first().cloned().unwrap_or_default()
}

/// Extract the engine version from `nuclei -version` output.
///
/// The banner mixes ANSI colour codes with several informational lines, so the line is
/// stripped before the `Version:` marker is searched.
pub fn parse_nuclei_version(output: &str) -> String {
    for line in output.lines() {
        let line = ansi().replace_all(line, "");
        let line = line.trim();
        let Some(index) = line.find("Version:") else {
            continue;
        };
        let version = line[index + "Version:".len()..].trim();
        if !version.is_empty() {
            return version.to_string();
        }
    }
    String::new()
}

/// The ANSI escape stripper, initialised on first use.
fn ansi() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new("\x1b\\[[0-9;]*m").expect("ansi"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_the_tuned_ones() {
        let options = default_options();
        assert_eq!(options.concurrency, 25);
        assert_eq!(options.rate_limit, 150);
        assert_eq!(options.timeout, 10);
        assert_eq!(options.retries, 1);
        assert!(options.silent && options.jsonl);
        assert_eq!(options.max_targets, 0);
    }

    #[test]
    fn smart_defaults_cap_the_target_list() {
        let options = default_smart_options();
        assert!(options.enable_smart_targeting);
        assert_eq!(options.options.max_targets, 500);
    }

    #[test]
    fn the_list_command_puts_targets_last() {
        let mut options = default_options();
        options.templates_dir = "/t".to_string();
        options.severities = vec!["critical".to_string()];
        options.tags = vec!["idor".to_string(), "ssrf".to_string()];
        options.proxy_url = "http://p".to_string();
        options.headers = vec!["X-A: 1".to_string()];
        options.variables.insert("a".to_string(), "b".to_string());

        let args = args_for_list(&["https://a.test/".to_string()], &options);

        assert_eq!(
            args,
            vec![
                "-silent",
                "-jsonl",
                "-no-color",
                "-timeout",
                "10",
                "-retries",
                "1",
                "-concurrency",
                "25",
                "-rate-limit",
                "150",
                "-t",
                "/t",
                "-severity",
                "critical",
                "-tags",
                "idor,ssrf",
                "-proxy",
                "http://p",
                "-H",
                "X-A: 1",
                "-var",
                "a=b",
                "-u",
                "https://a.test/",
            ]
        );
    }

    #[test]
    fn the_file_command_carries_the_list_flag_early() {
        let args = args_for_file("targets.txt", &default_options());
        assert_eq!(
            args[0..5],
            ["-silent", "-jsonl", "-no-color", "-l", "targets.txt"]
        );
        assert!(args.contains(&"-timeout".to_string()));
        assert!(!args.contains(&"-u".to_string()));
    }

    #[test]
    fn the_version_is_read_through_the_colour_codes() {
        let output = "\x1b[34mINF\x1b[0m Nuclei Engine Version: v3.8.0\n\x1b[34mINF\x1b[0m Nuclei Config Directory: /home/kali/.config/nuclei\n";
        assert_eq!(parse_nuclei_version(output), "v3.8.0");
        assert_eq!(parse_nuclei_version(""), "");
        assert_eq!(parse_nuclei_version("no version here"), "");
    }

    #[test]
    fn the_domain_is_the_first_urls_host() {
        assert_eq!(
            extract_domain(&[
                "http://a.example.com/x".to_string(),
                "http://b.example.com".to_string()
            ]),
            "a.example.com"
        );
        assert_eq!(extract_domain(&["not-a-url".to_string()]), "not-a-url");
        assert_eq!(extract_domain(&[]), "");
        assert_eq!(
            extract_domain(&["https://a.test:8443/x".to_string()]),
            "a.test:8443",
            "Go's u.Host keeps the port"
        );
    }
}

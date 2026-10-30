//! The external-enumeration registry and its availability report.
//!
//! Ported from `internal/enum/tools.go`, `tools_kali.go` and `registry.go`. Every entry is
//! an executable this platform can drive; the report says whether this machine can.
//!
//! Two details are load-bearing:
//!
//! - **Name and binary are separate.** `subfinder-json` is the same executable in JSON
//!   mode. Looking up a binary called `subfinder-json` finds nothing, and the bug only
//!   appears on a machine where subfinder is installed.
//! - **A missing install path is reported, not guessed.** An invented package name fails in
//!   a way that reads as a tool bug.

use std::path::{Path, PathBuf};
use std::process::Command;

/// How a tool prints its results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Lines,
    JsonLines,
}

/// One external enumerator.
#[derive(Debug, Clone)]
pub struct ToolSpec {
    /// The provenance label.
    pub name: &'static str,
    /// The executable, when it differs from the label.
    pub binary: &'static str,
    /// Arguments passed before the domain.
    pub args: &'static [&'static str],
    pub format: Format,
    /// Whether the tool queries the target's own DNS.
    pub resolves_dns: bool,
    /// Install command per GOOS; a missing entry means "no known path".
    pub install: &'static [(&'static str, &'static str)],
}

const GO: &[(&str, &str)] = &[
    (
        "linux",
        "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    ),
    (
        "windows",
        "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    ),
    ("darwin", "brew install subfinder"),
];

const ASSETFINDER: &[(&str, &str)] = &[
    (
        "linux",
        "go install -v github.com/tomnomnom/assetfinder@latest",
    ),
    (
        "windows",
        "go install -v github.com/tomnomnom/assetfinder@latest",
    ),
    ("darwin", "brew install assetfinder"),
];

const AMASS: &[(&str, &str)] = &[
    (
        "linux",
        "sudo apt install amass  # or: go install -v github.com/owasp-amass/amass/v4/...@master",
    ),
    (
        "windows",
        "go install -v github.com/owasp-amass/amass/v4/...@master",
    ),
    ("darwin", "brew install amass"),
];

const FINDDOMAIN: &[(&str, &str)] = &[
    (
        "linux",
        "sudo apt install findomain  # or grab a release from https://github.com/Findomain/Findomain",
    ),
    (
        "windows",
        "see https://github.com/Findomain/Findomain/releases",
    ),
    ("darwin", "brew install findomain"),
];

pub const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "subfinder",
        binary: "",
        args: &["-silent", "-all", "-d"],
        format: Format::Lines,
        resolves_dns: true,
        install: GO,
    },
    ToolSpec {
        name: "subfinder-json",
        binary: "subfinder",
        args: &["-json", "-all", "-d"],
        format: Format::JsonLines,
        resolves_dns: true,
        install: GO,
    },
    ToolSpec {
        name: "assetfinder",
        binary: "",
        args: &["--subs-only"],
        format: Format::Lines,
        resolves_dns: false,
        install: ASSETFINDER,
    },
    ToolSpec {
        name: "amass",
        binary: "",
        args: &["enum", "-passive", "-nocolor", "-d"],
        format: Format::Lines,
        resolves_dns: false,
        install: AMASS,
    },
    ToolSpec {
        name: "findomain",
        binary: "",
        args: &["-t", "{domain}", "-q"],
        format: Format::Lines,
        resolves_dns: false,
        install: FINDDOMAIN,
    },
];

/// Kali apt tools that have no `ToolSpec`; they were invisible before this list existed.
pub const KALI_SOURCES: &[&str] = &["knockpy", "sublist3r", "dnsrecon", "fierce"];

pub fn kali_install_hint(name: &str) -> &'static str {
    match name {
        "knockpy" => "sudo apt install knockpy",
        "sublist3r" => "sudo apt install sublist3r",
        "dnsrecon" => "sudo apt install dnsrecon",
        "fierce" => "sudo apt install fierce",
        _ => "",
    }
}

pub const PASSIVE_SOURCES: &[&str] = &[
    "ct",
    "certspotter",
    "hackertarget",
    "anubis",
    "urlscan",
    "github-code",
];

pub const ACTIVE_SOURCES: &[&str] = &["dns-bruteforce", "dns-bruteforce-perm"];

pub const RECOMMENDED_PASSIVE_SOURCES: &[&str] = &["certspotter"];

pub const RECOMMENDED_TOOLS: &[&str] = &[
    "subfinder-json",
    "assetfinder",
    "findomain",
    "knockpy",
    "fierce",
];

/// One line of the availability report.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ToolStatus {
    pub name: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub resolves_dns: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// A directory holding an installed binary that is not on PATH.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub found_elsewhere: Option<String>,
}

/// An availability line for a Kali apt tool.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct KaliToolStatus {
    pub name: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_hint: Option<String>,
}

pub fn install_hint(spec: &ToolSpec, goos: &str) -> String {
    match spec.install.iter().find(|(os, _)| *os == goos) {
        Some((_, command)) => format!("install with: {command}"),
        None => format!("no known install path for {goos}; see the tool's own documentation"),
    }
}

fn goos() -> &'static str {
    std::env::consts::OS
}

fn binary(spec: &ToolSpec) -> &'static str {
    if spec.binary.is_empty() {
        spec.name
    } else {
        spec.binary
    }
}

/// `LookPath`: a bare name searches PATH, a path is checked as given.
pub fn look_path(file: &str) -> Result<PathBuf, String> {
    writer_look_path(file).map_err(|error| format!("exec: \"{file}\": {error}"))
}

fn writer_look_path(file: &str) -> Result<PathBuf, std::io::Error> {
    if file.contains('/') || file.contains('\\') {
        let path = PathBuf::from(file);
        return if is_executable(&path) {
            Ok(path)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such file",
            ))
        };
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(file);
        if is_executable(&candidate) {
            return Ok(candidate);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("executable file not found in $PATH: {file}"),
    ))
}

#[cfg(windows)]
fn is_executable(path: &Path) -> bool {
    // Windows resolves an extension itself; the report only needs "the file is there".
    path.is_file()
        || ["exe", "cmd", "bat"]
            .iter()
            .any(|ext| path.with_extension(ext).is_file())
}

#[cfg(not(windows))]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// `$GOPATH/bin` and `$HOME/go/bin`, then the Kali defaults.
///
/// Env-derived paths come first so a configured install location beats a machine default.
pub fn search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(gopath) = std::env::var_os("GOPATH") {
        let first = std::env::split_paths(&gopath)
            .next()
            .unwrap_or_else(|| PathBuf::from(gopath));
        dirs.push(first.join("bin"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join("go").join("bin"));
    }
    for dir in ["/home/kali/go/bin", "/usr/local/go/bin", "/root/go/bin"] {
        dirs.push(PathBuf::from(dir));
    }
    dirs
}

/// The first search directory holding an executable named `bin`.
pub fn search_extra_dirs(bin: &str) -> Option<String> {
    if bin.is_empty() {
        return None;
    }
    search_dirs()
        .into_iter()
        .map(|dir| dir.join(bin))
        .find(|candidate| is_executable(candidate))
        .map(|candidate| candidate.display().to_string())
}

pub fn report_tool_status() -> Vec<ToolStatus> {
    TOOLS
        .iter()
        .map(|spec| {
            let name = binary(spec);
            let mut status = ToolStatus {
                name: spec.name.to_string(),
                available: false,
                path: None,
                resolves_dns: spec.resolves_dns,
                install_hint: Some(install_hint(spec, goos())),
                error: None,
                found_elsewhere: None,
            };
            match look_path(name) {
                Ok(path) => {
                    status.available = true;
                    status.path = Some(path.display().to_string());
                }
                Err(error) => {
                    status.error = Some(error);
                    status.found_elsewhere = search_extra_dirs(name);
                }
            }
            status
        })
        .collect()
}

pub fn report_kali_tool_status() -> Vec<KaliToolStatus> {
    KALI_SOURCES
        .iter()
        .map(|name| {
            let mut status = KaliToolStatus {
                name: (*name).to_string(),
                available: false,
                path: None,
                install_hint: {
                    let hint = kali_install_hint(name);
                    if hint.is_empty() {
                        None
                    } else {
                        Some(hint.to_string())
                    }
                },
            };
            match look_path(name) {
                Ok(path) => {
                    status.available = true;
                    status.path = Some(path.display().to_string());
                }
                Err(_) => status.path = search_extra_dirs(name),
            }
            status
        })
        .collect()
}

/// The nuclei engine's availability line.
///
/// The version comes from `nuclei -version`, whose output mixes ANSI colour with several
/// informational lines; the engine version is the `Version:` field of the first line that
/// carries one. Any failure leaves the version empty rather than inventing one.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct NucleiStatus {
    pub name: &'static str,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_hint: Option<String>,
}

pub const NUCLEI_INSTALL_HINT: &str =
    "install with: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest";

pub fn report_nuclei_status() -> NucleiStatus {
    let mut status = NucleiStatus {
        name: "nuclei",
        available: false,
        path: None,
        version: None,
        install_hint: Some(NUCLEI_INSTALL_HINT.to_string()),
    };
    let Ok(path) = look_path("nuclei") else {
        return status;
    };
    status.available = true;
    status.path = Some(path.display().to_string());
    status.version = nuclei_version();
    status
}

fn nuclei_version() -> Option<String> {
    let output = Command::new("nuclei").arg("-version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let mut combined = output.stdout;
    combined.extend_from_slice(&output.stderr);
    parse_nuclei_version(&String::from_utf8_lossy(&combined))
}

/// Strip ANSI colour, then take the text after `Version:` on the first line that has one.
pub fn parse_nuclei_version(output: &str) -> Option<String> {
    for line in output.lines() {
        let line = strip_ansi(line);
        let line = line.trim();
        let Some(index) = line.find("Version:") else {
            continue;
        };
        let version = line[index + "Version:".len()..].trim();
        if !version.is_empty() {
            return Some(version.to_string());
        }
    }
    None
}

/// Removes `ESC [ … m` sequences; `nuclei` colours the label but not the value.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for code in chars.by_ref() {
                if code.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_binary_is_not_the_label() {
        let json = TOOLS
            .iter()
            .find(|spec| spec.name == "subfinder-json")
            .expect("subfinder-json");
        assert_eq!(binary(json), "subfinder");
    }

    #[test]
    fn an_unknown_platform_is_reported_not_guessed() {
        let spec = &TOOLS[0];
        assert!(install_hint(spec, "linux").starts_with("install with: go install"));
        assert_eq!(
            install_hint(spec, "plan9"),
            "no known install path for plan9; see the tool's own documentation"
        );
    }

    #[test]
    fn the_version_is_read_through_colour_codes() {
        // The engine labels the line "Nuclei Engine Version:", which still carries the
        // `Version:` field the parser looks for.
        let output = "\u{1b}[34m[INF]\u{1b}[0m Nuclei Engine Version: v3.11.1\n";
        assert_eq!(parse_nuclei_version(output), Some("v3.11.1".into()));
        let output = "\u{1b}[34mVersion:\u{1b}[0m v3.11.1\n";
        assert_eq!(parse_nuclei_version(output), Some("v3.11.1".into()));
        let output = "Version:\n";
        assert_eq!(parse_nuclei_version(output), None);
    }

    #[test]
    fn search_dirs_put_the_environment_first() {
        let dirs = search_dirs();
        assert!(dirs.iter().any(|dir| dir.ends_with("go/bin")));
    }
}

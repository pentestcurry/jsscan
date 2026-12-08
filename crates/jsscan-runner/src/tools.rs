//! Run the external enumerators a scan asks for.
//!
//! The registry lives in `jsscan-enum::tools`; this module is the execution half. Each
//! tool is a separate process, run concurrently and bounded by a per-tool timeout. A tool
//! that is missing, times out, or prints nothing contributes no names and never fails the
//! scan — enumeration is additive, not a gate.
//!
//! Two details carried over from the Go implementation:
//! - `subfinder` and `subfinder-json` are the same executable; only one may run.
//! - Kali tools have awkward CLIs (temporary output files, JSON blobs, prose), so they get
//!   their own parsers instead of the generic line reader.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jsscan_enum::tools::{look_path, Format, ToolSpec, KALI_SOURCES, TOOLS};

/// Run every selected tool. Returns `(source label, raw names)` in completion order.
pub fn run_selected(
    domain: &str,
    selected: &[String],
    timeout: Duration,
) -> Vec<(String, Vec<String>)> {
    if selected.is_empty() || domain.is_empty() {
        return Vec::new();
    }
    let wanted: std::collections::HashSet<&str> = selected.iter().map(String::as_str).collect();
    let prefer_json = wanted.contains("subfinder-json");
    let mut seen_binary: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut handles = Vec::new();

    for spec in TOOLS {
        if !wanted.contains(spec.name) {
            continue;
        }
        // The JSON variant is the richer of the two subfinder modes.
        if prefer_json && spec.name == "subfinder" {
            continue;
        }
        let binary = binary(spec);
        if !seen_binary.insert(binary) {
            continue;
        }
        let domain = domain.to_string();
        handles.push(std::thread::spawn(move || {
            (spec.name.to_string(), run_spec(&domain, spec, timeout))
        }));
    }
    for &name in KALI_SOURCES {
        if !wanted.contains(name) {
            continue;
        }
        let domain = domain.to_string();
        handles.push(std::thread::spawn(move || {
            (name.to_string(), run_kali(&domain, name, timeout))
        }));
    }

    let mut out = Vec::new();
    for handle in handles {
        let (source, result) = handle.join().unwrap_or_else(|_| {
            (
                "tool".to_string(),
                Err("enumeration worker panicked".to_string()),
            )
        });
        match result {
            Ok(names) if !names.is_empty() => out.push((source, names)),
            Ok(_) => {}
            Err(error) => eprintln!("enumeration: {source}: {error}"),
        }
    }
    out
}

/// Run every selected tool, reporting each result the moment it lands.
///
/// [`run_selected`] joins the workers in spawn order, so the caller sees nothing
/// until the slowest tool exits — on upstox that was a silent 186-second gap
/// where the dashboard had no idea enumeration was even running. This variant
/// hands each finished tool to `on_result` immediately.
pub fn run_selected_streaming(
    domain: &str,
    selected: &[String],
    timeout: Duration,
    mut on_result: impl FnMut(&str, &[String]),
) -> Vec<(String, Vec<String>)> {
    if selected.is_empty() || domain.is_empty() {
        return Vec::new();
    }
    let wanted: std::collections::HashSet<&str> = selected.iter().map(String::as_str).collect();
    let prefer_json = wanted.contains("subfinder-json");
    let mut seen_binary: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let (sender, receiver) = std::sync::mpsc::channel::<(String, Result<Vec<String>, String>)>();
    let mut workers = 0usize;

    for spec in TOOLS {
        if !wanted.contains(spec.name) {
            continue;
        }
        if prefer_json && spec.name == "subfinder" {
            continue;
        }
        let binary = binary(spec);
        if !seen_binary.insert(binary) {
            continue;
        }
        let domain = domain.to_string();
        let sender = sender.clone();
        std::thread::spawn(move || {
            let _ = sender.send((spec.name.to_string(), run_spec(&domain, spec, timeout)));
        });
        workers += 1;
    }
    for &name in KALI_SOURCES {
        if !wanted.contains(name) {
            continue;
        }
        let domain = domain.to_string();
        let sender = sender.clone();
        std::thread::spawn(move || {
            let _ = sender.send((name.to_string(), run_kali(&domain, name, timeout)));
        });
        workers += 1;
    }
    drop(sender);

    let mut out = Vec::new();
    for _ in 0..workers {
        let Ok((source, result)) = receiver.recv() else {
            break;
        };
        match result {
            Ok(names) if !names.is_empty() => {
                on_result(&source, &names);
                out.push((source, names));
            }
            Ok(_) => on_result(&source, &[]),
            Err(error) => {
                eprintln!("enumeration: {source}: {error}");
                on_result(&source, &[]);
            }
        }
    }
    out
}

fn binary(spec: &ToolSpec) -> &'static str {
    if spec.binary.is_empty() {
        spec.name
    } else {
        spec.binary
    }
}

fn build_args(spec_args: &[&str], domain: &str) -> Vec<String> {
    let mut args = Vec::with_capacity(spec_args.len() + 1);
    let mut substituted = false;
    for arg in spec_args {
        if arg.contains("{domain}") {
            args.push(arg.replace("{domain}", domain));
            substituted = true;
        } else {
            args.push((*arg).to_string());
        }
    }
    if !substituted {
        args.push(domain.to_string());
    }
    args
}

fn run_spec(domain: &str, spec: &ToolSpec, timeout: Duration) -> Result<Vec<String>, String> {
    let binary = binary(spec);
    let path = look_path(binary).map_err(|_| format!("{binary} is not installed"))?;
    let args = build_args(spec.args, domain);
    let output = run_command(&path, &args, timeout)?;
    Ok(parse_output(spec.format, &output))
}

fn run_kali(domain: &str, name: &str, timeout: Duration) -> Result<Vec<String>, String> {
    let path = look_path(name).map_err(|_| format!("{name} is not installed"))?;
    match name {
        "knockpy" => {
            let output = run_command(
                &path,
                &[
                    "-d".to_string(),
                    domain.to_string(),
                    "--recon".to_string(),
                    "--silent".to_string(),
                    "--json".to_string(),
                ],
                timeout,
            )?;
            let rows: Vec<serde_json::Value> = serde_json::from_str(output.trim())
                .map_err(|error| format!("knockpy decode: {error}"))?;
            Ok(rows
                .iter()
                .filter_map(|row| row["domain"].as_str().map(str::to_string))
                .collect())
        }
        "sublist3r" => {
            let file = temp_path("sublist3r");
            let path_text = file.to_string_lossy().into_owned();
            let _ = run_command(
                &path,
                &[
                    "-d".to_string(),
                    domain.to_string(),
                    "-n".to_string(),
                    "-o".to_string(),
                    path_text,
                ],
                timeout,
            );
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            let _ = std::fs::remove_file(&file);
            Ok(lines(&text))
        }
        "dnsrecon" => {
            let file = temp_path("dnsrecon");
            let path_text = file.to_string_lossy().into_owned();
            let _ = run_command(
                &path,
                &[
                    "-d".to_string(),
                    domain.to_string(),
                    "-k".to_string(),
                    "-j".to_string(),
                    path_text,
                ],
                timeout,
            );
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            let _ = std::fs::remove_file(&file);
            parse_dnsrecon(&text, domain)
        }
        "fierce" => {
            let output = run_command(
                &path,
                &["--domain".to_string(), domain.to_string()],
                timeout,
            )?;
            Ok(parse_fierce(&output, domain))
        }
        _ => Ok(Vec::new()),
    }
}

fn run_command(path: &Path, args: &[String], timeout: Duration) -> Result<String, String> {
    let mut command = Command::new(path);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("starting {}: {error}", path.display()))?;
    let stdout = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
    });
    let stderr = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
    });

    let started = Instant::now();
    let timed_out = loop {
        match child.try_wait() {
            Ok(Some(_)) => break false,
            Ok(None) => {}
            Err(error) => return Err(error.to_string()),
        }
        if started.elapsed() > timeout {
            kill_tree(&mut child);
            break true;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = child.wait();

    let output = stdout
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();
    let errors = stderr
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();
    if timed_out {
        return Err(format!("timed out after {}s", timeout.as_secs()));
    }
    if output.trim().is_empty() && !errors.trim().is_empty() {
        let tail: String = errors.trim().chars().take(200).collect();
        return Err(tail);
    }
    Ok(output)
}

/// Kill the process and, on Unix, its whole process group. A wrapper script that
/// spawned a real binary can otherwise keep the stdout pipe open after the direct
/// child dies, leaving the reader thread blocked past the timeout.
fn kill_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", &format!("-{}", child.id())])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
}

fn temp_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("jsscan-{label}-{}-{nanos}", std::process::id()))
}

fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_output(format: Format, text: &str) -> Vec<String> {
    match format {
        Format::Lines => lines(text),
        Format::JsonLines => text
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line.trim()).ok())
            .filter_map(|row| row["host"].as_str().map(str::to_string))
            .collect(),
    }
}

fn parse_dnsrecon(text: &str, domain: &str) -> Result<Vec<String>, String> {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(text.trim()).map_err(|error| format!("dnsrecon decode: {error}"))?;
    let domain_lc = domain.to_ascii_lowercase();
    let suffix = format!(".{domain_lc}");
    let mut names = Vec::new();
    for row in rows {
        for key in ["name", "domain", "target"] {
            if let Some(value) = row[key].as_str() {
                let low = value.trim().to_ascii_lowercase();
                if low == domain_lc || low.ends_with(&suffix) {
                    names.push(value.to_string());
                }
            }
        }
    }
    Ok(names)
}

fn parse_fierce(text: &str, domain: &str) -> Vec<String> {
    let domain = domain.to_ascii_lowercase();
    let suffix = format!(".{domain}");
    let mut names = Vec::new();
    for line in text.lines() {
        for token in line.split_whitespace() {
            let token = token.trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ':'));
            let low = token.to_ascii_lowercase();
            if !token.is_empty()
                && !token.contains('/')
                && (low == domain || low.ends_with(&suffix))
            {
                names.push(token.to_string());
            }
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_output_reads_lines_and_subfinder_json() {
        assert_eq!(
            parse_output(Format::Lines, "a.example.com\n\n b.example.com \n"),
            vec!["a.example.com", "b.example.com"]
        );
        let json = concat!(
            "{\"host\":\"a.example.com\",\"input\":\"example.com\",\"source\":\"crtsh\"}\n",
            "not json\n",
            "{\"host\":\"b.example.com\"}\n",
        );
        assert_eq!(
            parse_output(Format::JsonLines, json),
            vec!["a.example.com", "b.example.com"]
        );
    }

    #[test]
    fn dnsrecon_rows_take_name_domain_and_target() {
        let rows = r#"[
            {"name":"a.example.com","type":"A"},
            {"domain":"b.example.com"},
            {"target":"ns1.example.com"},
            {"name":"plain"}
        ]"#;
        assert_eq!(
            parse_dnsrecon(rows, "example.com").expect("decode"),
            vec!["a.example.com", "b.example.com", "ns1.example.com"]
        );
    }

    #[test]
    fn dnsrecon_drops_out_of_zone_names() {
        let rows = r#"[
            {"name":"a.example.com","type":"A"},
            {"name":"ns-123.awsdns-45.org","type":"NS"},
            {"target":"sub.example.com.cdn.cloudflare.net","type":"CNAME"},
            {"name":"abc.ap-south-1.elb.amazonaws.com","type":"CNAME"},
            {"domain":"unrelated.test","type":"A"}
        ]"#;
        assert_eq!(
            parse_dnsrecon(rows, "example.com").expect("decode"),
            vec!["a.example.com"]
        );
    }

    #[test]
    fn fierce_keeps_only_hosts_under_the_domain() {
        let text = "NS: ns1.example.com\nFound: a.example.com. b.example.com; evil.test\nSOA: ns1.example.com";
        assert_eq!(
            parse_fierce(text, "example.com"),
            vec![
                "ns1.example.com",
                "a.example.com",
                "b.example.com",
                "ns1.example.com"
            ]
        );
    }

    #[test]
    fn arguments_substitute_or_append_the_domain() {
        assert_eq!(
            build_args(&["-t", "{domain}", "-q"], "example.com"),
            vec!["-t", "example.com", "-q"]
        );
        assert_eq!(
            build_args(&["-silent", "-all", "-d"], "example.com"),
            vec!["-silent", "-all", "-d", "example.com"]
        );
    }
}

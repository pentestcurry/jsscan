//! The DOM a browser builds, out of process, and the canary search over it.
//!
//! Ported from `internal/render`. A headless browser is a different attack surface from
//! an HTTP client: it runs the target's own code, fetches the subresources that code asks
//! for, and cannot be given the crawl's netguard dialer. So it runs as a child process,
//! behind an operator action, with a bounded output and its own process-group kill.
//!
//! The canary half is the part a scan reads: find the inert marker in the rendered DOM and
//! say *where* it landed. It never interprets the marker as markup, and a context is a
//! structural description, not an execution claim.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};

/// Bounds what one render may return. A page larger than this is not a page a route
/// listing can use, and holding it in memory is how a browser pass becomes a memory
/// problem.
pub const MAX_DOM_BYTES: u64 = 8 << 20;

/// The per-URL budget. A page that has not settled by then is still worth the DOM it
/// produced, so the caller keeps whatever arrived before the deadline.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

/// An inert alphanumeric marker: "jsscan" plus eight hex characters. It is fed to the
/// page, never executed as markup.
pub fn new_canary() -> String {
    format!("jsscan{}", random_hex(8))
}

fn random_hex(n: usize) -> String {
    let mut buffer = vec![0u8; n.div_ceil(2)];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut buffer))
        .is_err()
    {
        return "0".repeat(n);
    }
    let encoded: String = buffer.iter().map(|byte| format!("{byte:02x}")).collect();
    encoded[..n].to_string()
}

/// One occurrence of the canary in a rendered DOM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryHit {
    /// A hundred bytes either side of the occurrence, trimmed.
    pub snippet: String,
    /// Where the data landed: a text node, an attribute, a script body, template content
    /// or a textarea.
    pub context: String,
}

/// Up to twenty occurrences, each with a bounded snippet and its structural context.
pub fn find_canary(dom: &str, canary: &str) -> Vec<CanaryHit> {
    if canary.is_empty() || dom.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let bytes = dom.as_bytes();
    let mut offset = 0;

    while out.len() < 20 {
        let Some(found) = dom[offset..].find(canary) else {
            break;
        };
        let index = offset + found;
        offset = index + canary.len();

        let start = index.saturating_sub(100);
        let end = (index + canary.len() + 100).min(bytes.len());
        out.push(CanaryHit {
            snippet: String::from_utf8_lossy(&bytes[start..end])
                .trim()
                .to_string(),
            context: canary_context(dom, index),
        });
    }
    out
}

/// Walk back from the occurrence to the nearest tag. If no `>` sits between that tag and
/// the hit, the canary is inside the tag (an attribute); otherwise it is text inside the
/// last-closed element.
fn canary_context(dom: &str, index: usize) -> String {
    let before = dom[..index].to_lowercase();

    // An unclosed container element owns the hit even when a child element is the nearest
    // closed tag: a canary inside <template><p>…</p></template> is template content, not
    // a rendered text node.
    for element in ["template", "textarea", "script", "style"] {
        let open = before.rfind(&format!("<{element}"));
        let close = before.rfind(&format!("</{element}"));
        if open > close {
            return match element {
                "template" => "template content",
                "textarea" => "textarea",
                "script" => "script body",
                _ => "style body",
            }
            .to_string();
        }
    }

    let last_open = before.rfind('<');
    let last_close = before.rfind('>');
    if last_open > last_close {
        let tag = tag_name(&before[last_open.unwrap_or(0)..]);
        return match tag.as_str() {
            "template" => "template".to_string(),
            "textarea" => "textarea".to_string(),
            "" => "attribute".to_string(),
            _ => format!("attribute <{tag}>"),
        };
    }
    if last_close.is_none() {
        return "text node".to_string();
    }
    let closed_at = last_close.unwrap_or(0);
    let Some(open) = before[..closed_at].rfind('<') else {
        return "text node".to_string();
    };
    match tag_name(&before[open..]).as_str() {
        "script" => "script body".to_string(),
        "style" => "style body".to_string(),
        "template" => "template content".to_string(),
        "textarea" => "textarea".to_string(),
        "" => "text node".to_string(),
        tag => format!("text node of <{tag}>"),
    }
}

/// The element name from a tag fragment such as `<img src=`, `</div>` or `<script>`.
fn tag_name(fragment: &str) -> String {
    let fragment = fragment.trim_start_matches('<').trim_start_matches('/');
    let fragment = fragment.trim_start();
    let end = fragment
        .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .unwrap_or(fragment.len());
    fragment[..end].to_string()
}

/// Locate a headless browser.
///
/// `JSSCAN_BROWSER` wins, so an operator names the binary explicitly; otherwise the usual
/// names are tried, then the Windows install paths a WSL2 session can reach.
pub fn find() -> Result<String> {
    let configured = std::env::var("JSSCAN_BROWSER").unwrap_or_default();
    let configured = configured.trim();
    if !configured.is_empty() {
        return match std::fs::metadata(configured) {
            Ok(metadata) if metadata.is_file() => Ok(configured.to_string()),
            _ => Err(anyhow!(
                "JSSCAN_BROWSER={configured:?} is not a readable file"
            )),
        };
    }

    for name in [
        "google-chrome",
        "chromium",
        "chromium-browser",
        "chrome",
        "microsoft-edge",
    ] {
        if let Some(path) = lookup(name) {
            return Ok(path);
        }
    }
    for path in [
        "/mnt/c/Program Files/Google/Chrome/Application/chrome.exe",
        "/mnt/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
        "/mnt/c/Program Files/Microsoft/Edge/Application/msedge.exe",
    ] {
        if Path::new(path).is_file() {
            return Ok(path.to_string());
        }
    }
    Err(anyhow!(
        "no headless browser found: install chromium, or set JSSCAN_BROWSER to a Chrome/Chromium/Edge binary"
    ))
}

fn lookup(name: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let candidate: PathBuf = directory.join(name);
        if is_executable(&candidate) {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// The browser command line, built apart from `render` so a test can assert the
/// flags without a browser.
///
/// The host pin and the cookies are both scoped to the target: `--host-resolver-rules`
/// pins the URL's host to the address the caller's netguard resolved, and the
/// cookies are `name=value` pairs Chrome sends to the pinned origin — never to a
/// host the resolver rules did not map.
fn chrome_args(
    user_dir: &Path,
    raw_url: &str,
    pin_ip: &str,
    auth_cookies: &[String],
) -> Vec<String> {
    let mut args = vec![
        "--headless=new".to_string(),
        "--disable-gpu".to_string(),
        "--no-sandbox".to_string(),
        "--disable-dev-shm-usage".to_string(),
        "--no-first-run".to_string(),
        "--disable-extensions".to_string(),
        "--disable-background-networking".to_string(),
        "--virtual-time-budget=5000".to_string(),
        format!("--user-data-dir={}", user_dir.display()),
        "--dump-dom".to_string(),
    ];
    if !pin_ip.is_empty() {
        if let Some(host) = host_of(raw_url) {
            args.push(format!("--host-resolver-rules=MAP {host} {pin_ip}"));
        }
    }
    for cookie in auth_cookies {
        let cookie = cookie.trim();
        if !cookie.is_empty() {
            args.push(format!("--cookie={cookie}"));
        }
    }
    args.push(raw_url.to_string());
    args
}

/// Load `raw_url` and return the DOM the browser built.
///
/// `pin_ip`, when set, pins the URL's host to that address with `--host-resolver-rules`,
/// so the browser resolves the host the way the caller's netguard just did instead of
/// asking DNS again and making a rebind possible. The caller resolves; this function
/// never does.
pub fn render(
    browser: &str,
    raw_url: &str,
    pin_ip: &str,
    auth_cookies: &[String],
    timeout: Duration,
) -> Result<String> {
    if browser.trim().is_empty() {
        return Err(anyhow!("no browser"));
    }
    let timeout = if timeout.is_zero() {
        DEFAULT_TIMEOUT
    } else {
        timeout
    };

    let user_dir = std::env::temp_dir().join(format!(
        "jsscan-render-{}-{}",
        std::process::id(),
        random_hex(8)
    ));
    std::fs::create_dir_all(&user_dir)?;

    let mut command = Command::new(browser);
    for arg in chrome_args(&user_dir, raw_url, pin_ip, auth_cookies) {
        command.arg(arg);
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    // Its own process group, so the deadline can take the browser's children with it; a
    // browser that hangs must not outlive the call.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let mut child = command.spawn()?;
    let mut stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;

    // One byte past the cap is enough to know the page was too large, and bounded enough
    // that it never grows with the page.
    let reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout
            .by_ref()
            .take(MAX_DOM_BYTES + 1)
            .read_to_end(&mut buffer);
        buffer
    });

    let started = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(status) => break Some(status),
            None if started.elapsed() >= timeout => break None,
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };

    if status.is_none() {
        kill_process_group(&mut child);
    }
    let data = reader.join().unwrap_or_default();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&user_dir);

    if data.len() as u64 > MAX_DOM_BYTES {
        return Err(anyhow!("rendered DOM exceeded {MAX_DOM_BYTES} bytes"));
    }
    if status.is_none() {
        // Partial DOM beats an empty string: "the page had nothing in it" and "the
        // browser never answered" are different facts.
        if !data.is_empty() {
            return Ok(String::from_utf8_lossy(&data).into_owned());
        }
        return Err(anyhow!("render timed out after {:?}", timeout));
    }
    if !data.is_empty() {
        // Chrome is chatty on stderr and still exits well; the DOM is what decides.
        return Ok(String::from_utf8_lossy(&data).into_owned());
    }

    let status = status.unwrap_or_default();
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let message = first_line(stderr.trim());
    if message.is_empty() {
        Err(anyhow!("render failed: browser exited with {status}"))
    } else {
        Err(anyhow!("render failed: {message}"))
    }
}

fn kill_process_group(child: &mut std::process::Child) {
    let pid = child.id();
    child.kill().ok();
    #[cfg(unix)]
    {
        // The child leads its own group, so signalling the negative pid takes the group
        // with it. An external `kill` keeps this within the workspace's no-unsafe rule.
        let _ = Command::new("kill")
            .arg("-KILL")
            .arg(format!("-{pid}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn host_of(raw_url: &str) -> Option<String> {
    let (_, rest) = raw_url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = host.split(':').next()?;
    (!host.is_empty()).then(|| host.to_string())
}

fn first_line(text: &str) -> String {
    let line = text.split('\n').next().unwrap_or("");
    line.chars().take(300).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_contexts_are_structural_descriptions() {
        let canary = "jsscanabcd1234";
        let cases = [
            (
                format!(r#"<html><body><div class="x">{canary}</div></body></html>"#),
                "text node of <div>",
            ),
            (
                format!(r#"<html><body><img src="{canary}"></body></html>"#),
                "attribute <img>",
            ),
            (
                format!(r#"<html><script>var x = "{canary}";</script></html>"#),
                "script body",
            ),
            (
                format!("<html><template><p>{canary}</p></template></html>"),
                "template content",
            ),
            (
                format!("<html><textarea>{canary}</textarea></html>"),
                "textarea",
            ),
        ];

        for (dom, want) in cases {
            let hits = find_canary(&dom, canary);
            assert_eq!(hits.len(), 1, "{want}");
            assert_eq!(hits[0].context, want);
            assert!(hits[0].snippet.contains(canary));
        }
        assert!(find_canary("<html>clean</html>", canary).is_empty());
    }

    #[test]
    fn a_canary_is_the_marker_plus_eight_hex_characters() {
        let canary = new_canary();
        assert_eq!(canary.len(), 14);
        assert_eq!(&canary[..6], "jsscan");
        assert!(canary[6..].bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    #[cfg(unix)]
    fn stub(body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "jsscan-browser-{}-{}.sh",
            std::process::id(),
            random_hex(6)
        ));
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).expect("write stub");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        path
    }

    #[test]
    fn rendering_without_a_browser_is_an_error() {
        assert!(render("", "https://example.com/", "", &[], Duration::from_secs(1)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_page_over_the_cap_is_an_error_not_a_string() {
        let browser = stub("dd if=/dev/zero bs=1048576 count=10 2>/dev/null | tr '\\0' 'x'");
        let error = render(
            &browser.to_string_lossy(),
            "https://example.com/",
            "",
            &[],
            Duration::from_secs(20),
        )
        .expect_err("cap");
        assert!(error.to_string().contains("exceeded"), "{error}");
        let _ = std::fs::remove_file(browser);
    }

    #[cfg(unix)]
    #[test]
    fn the_dom_that_arrived_is_returned() {
        let browser = stub("printf '<html><body><a href=\"/next\">next</a></body></html>'");
        let dom = render(
            &browser.to_string_lossy(),
            "https://example.com/",
            "",
            &[],
            Duration::from_secs(10),
        )
        .expect("render");
        assert!(dom.contains("/next"), "{dom}");
        let _ = std::fs::remove_file(browser);
    }

    #[cfg(unix)]
    #[test]
    fn a_hanging_browser_is_preempted_by_the_deadline() {
        let browser = stub("sleep 60 & sleep 60");
        let started = Instant::now();
        let result = render(
            &browser.to_string_lossy(),
            "https://example.com/",
            "",
            &[],
            Duration::from_millis(300),
        );
        assert!(result.is_err(), "a hang is an error, not an empty page");
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "the deadline did not preempt the browser"
        );
        let _ = std::fs::remove_file(browser);
    }

    #[test]
    fn a_named_browser_that_is_missing_is_refused() {
        // Not parallel-safe with the test below, so this one restores the variable.
        std::env::set_var("JSSCAN_BROWSER", "/nonexistent/chrome");
        let error = find().expect_err("refused");
        std::env::remove_var("JSSCAN_BROWSER");
        assert!(error.to_string().contains("not a readable file"), "{error}");
    }

    #[test]
    fn chrome_args_carry_cookies_before_the_url_and_keep_the_pin() {
        let dir = Path::new("/tmp/jsscan-render-test");
        let args = chrome_args(
            dir,
            "https://app.example.com/",
            "93.184.216.34",
            &[
                "session=abc".to_string(),
                " ".to_string(),
                "theme=dark".to_string(),
            ],
        );
        let joined = args.join(" ");
        assert!(joined.contains("--cookie=session=abc"), "{args:?}");
        assert!(joined.contains("--cookie=theme=dark"), "{args:?}");
        assert!(
            joined.contains("--host-resolver-rules=MAP app.example.com 93.184.216.34"),
            "{args:?}"
        );
        assert_eq!(
            args.last().map(String::as_str),
            Some("https://app.example.com/")
        );
        let url_at = args
            .iter()
            .position(|a| a == "https://app.example.com/")
            .expect("url arg present");
        let cookie_at = args
            .iter()
            .position(|a| a == "--cookie=session=abc")
            .expect("cookie arg present");
        assert!(cookie_at < url_at, "cookies precede the URL: {args:?}");
    }
}

//! The embedded dashboard: the three files Go embeds, served from the same bytes.
//!
//! The shell is embedded in the binary, so a rebuilt binary serves a different UI while
//! an open tab keeps the old one. The tab then renders yesterday's data and nobody
//! notices — a scan page showing the previous run's counts looks like a data bug, not a
//! stale page. The build stamp is the fix: a hash of the embedded files, served at
//! `/api/build` and substituted into `<meta jsscan-build>` in the shell, so a page that
//! sees two different stamps knows the dashboard moved underneath it.
//!
//! The files are still read from `cmd/serve/ui` rather than copied: the Go binary stays
//! the oracle until cutover, and two copies of a 100 KB `app.js` are two copies that can
//! disagree.

use std::sync::OnceLock;

use crate::Response;

static INDEX: &[u8] = include_bytes!("../../../cmd/serve/ui/index.html");
static APP_JS: &[u8] = include_bytes!("../../../cmd/serve/ui/app.js");
static STYLES: &[u8] = include_bytes!("../../../cmd/serve/ui/styles.css");

/// The three files in the order Go's `fs.WalkDir` visits them.
const FILES: [(&str, &[u8]); 3] = [
    ("app.js", APP_JS),
    ("index.html", INDEX),
    ("styles.css", STYLES),
];

/// The hash of the embedded UI: stable across restarts of the same binary, different when
/// any file changes.
pub fn build_stamp() -> &'static str {
    static STAMP: OnceLock<String> = OnceLock::new();
    STAMP.get_or_init(|| {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        for (name, data) in FILES {
            // The name is hashed too, so a renamed file changes the stamp.
            hasher.update(format!("ui/{name}").as_bytes());
            hasher.update([0]);
            hasher.update(data);
            hasher.update([0]);
        }
        let digest = hasher.finalize();
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        hex[..12].to_string()
    })
}

/// The shell, with the build stamp substituted.
pub fn index() -> Response {
    let body = String::from_utf8_lossy(INDEX).replace("{{BUILD}}", build_stamp());
    Response::html(200, &body).no_store()
}

/// A file under `/assets/`, or the directory listing for the prefix itself.
///
/// An unknown asset is a 404 even though the shell routes every other path to the index:
/// the browser asking for a renamed bundle must learn it is gone, not receive HTML that
/// fails to parse as JavaScript.
pub fn asset(path: &str) -> Response {
    let name = path.trim_start_matches('/');
    for (file, data, content_type) in [
        ("app.js", APP_JS, "text/javascript; charset=utf-8"),
        ("index.html", INDEX, "text/html; charset=utf-8"),
        ("styles.css", STYLES, "text/css; charset=utf-8"),
    ] {
        if name == file {
            return Response {
                status: 200,
                content_type,
                headers: vec![("cache-control", "no-store".to_string())],
                body: data.to_vec(),
            };
        }
    }
    if name.is_empty() {
        return Response {
            status: 200,
            content_type: "text/html; charset=utf-8",
            headers: vec![("cache-control", "no-store".to_string())],
            body: listing().into_bytes(),
        };
    }
    Response::text(404, "404 page not found\n")
}

fn listing() -> String {
    let mut rows = String::new();
    for (name, _) in FILES {
        rows.push_str(&format!("<a href=\"{name}\">{name}</a><br>"));
    }
    format!("<pre>{rows}</pre>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stamp_is_twelve_hex_characters_and_stable() {
        let stamp = build_stamp();
        assert_eq!(stamp.len(), 12);
        assert!(stamp.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            stamp,
            build_stamp(),
            "a restarted server does not nag the page"
        );
    }

    #[test]
    fn the_shell_is_the_embedded_page_with_its_stamp() {
        let page = index();
        assert_eq!(page.status, 200);
        assert_eq!(page.content_type, "text/html; charset=utf-8");
        let body = String::from_utf8_lossy(&page.body);
        assert!(
            !body.contains("{{BUILD}}"),
            "the placeholder must be replaced"
        );
        assert!(body.contains(build_stamp()));
    }

    #[test]
    fn assets_are_typed_and_unknown_ones_are_404() {
        let js = asset("app.js");
        assert_eq!(js.content_type, "text/javascript; charset=utf-8");

        let css = asset("styles.css");
        assert_eq!(css.content_type, "text/css; charset=utf-8");

        assert_eq!(asset("missing.js").status, 404);
        assert_eq!(asset("/").status, 200, "the prefix itself is a listing");
    }
}

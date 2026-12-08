//! Callee classification for the AST walk.
//!
//! The walker itself needs the oxc 0.145 AST in hand; this module is the part that
//! does not — which call sites are request calls, which verb they imply, and which
//! ones load a script the browser runs outside the document. Splitting it out means
//! the rules can be reviewed and tested without a parser, and the walker stays a
//! traversal rather than a pile of string comparisons.
//!
//! Shapes confirmed against `oxc_ast` 0.145:
//! `CallExpression { callee: Expression, arguments: Vec<Argument>, .. }` and
//! `Argument::INHERIT(Expression)` for plain arguments.

/// Is this callee a request call?
///
/// Mirrors `isRequestCall` in `internal/crawl/ast.go`: `fetch`, the `axios` verb
/// family, `XMLHttpRequest.open`, and the jQuery `$.ajax`/`$.get`/`$.post` forms.
pub fn is_request_call(callee: &str) -> bool {
    let callee = callee.trim();
    if callee == "fetch" || callee.ends_with(".fetch") {
        return true;
    }
    if callee == "axios" {
        return true;
    }
    for verb in ["get", "post", "put", "patch", "delete", "head", "request"] {
        if callee == format!("axios.{verb}") || callee.ends_with(&format!(".axios.{verb}")) {
            return true;
        }
    }
    if callee.ends_with(".open") || callee == "open" {
        // XMLHttpRequest.prototype.open("GET", "/api/x")
        return true;
    }
    for verb in ["ajax", "get", "post", "getJSON"] {
        if callee == format!("$.{verb}") || callee == format!("jQuery.{verb}") {
            return true;
        }
    }
    // jsluice matches `.post(...)` on any receiver, not only on axios/$. The bundle
    // diff showed `/graphql` typed "post" for a call whose receiver it does not
    // recognise, so the verb suffix alone is enough here.
    let lower = callee.to_lowercase();
    for verb in ["get", "post", "put", "patch", "delete"] {
        if lower == verb || lower.ends_with(&format!(".{verb}")) {
            return true;
        }
    }
    false
}

/// The HTTP verb a callee implies, if the name carries one.
///
/// This follows **jsluice's observed output**, not an intuition about HTTP. The
/// bundle diff showed Go tagging `fetch` with `GET` and leaving `axios.get` blank;
/// this function originally did the reverse. Copy the reference: a `fetch` is a GET
/// unless its init says otherwise, and an explicit verb in the callee name is left
/// for the verifier to read from the method field.
pub fn verb_for_callee(callee: &str) -> Option<&'static str> {
    let callee = callee.trim();
    if callee == "fetch" || callee.ends_with(".fetch") {
        return Some("GET");
    }
    None
}

/// Does this callee load a script the browser runs outside the document?
///
/// `navigator.serviceWorker.register("/sw.js")`, `importScripts("/a.js")`,
/// `new Worker("/w.js")`. `jsluice`'s URL matchers never see these.
pub fn is_worker_call(callee: &str) -> bool {
    let callee = callee.trim();
    callee.ends_with("serviceWorker.register")
        || callee.ends_with("serviceWorker.ready")
        || callee == "importScripts"
        || callee.ends_with(".importScripts")
        || callee == "Worker"
        || callee == "SharedWorker"
}

/// Does this callee open a realtime channel?
///
/// `new WebSocket(url)`, `new EventSource(url)` and socket.io's `io(url)` are the
/// three the Go crawler recorded as `ws-discovery`. They are not request calls: an
/// HTTP GET cannot confirm them, so their rows stay unverified until the opt-in
/// handshake probe runs.
pub fn is_realtime_call(callee: &str) -> bool {
    let callee = callee.trim();
    matches!(
        callee,
        "WebSocket" | "EventSource" | "io" | "window.io" | "window.WebSocket" | "window.EventSource"
    )
}

/// `XMLHttpRequest.prototype.open(method, url)` puts the verb first and the URL
/// second; every other request call puts the URL first.
pub fn open_call_arguments(method_first: bool) -> (usize, usize) {
    if method_first {
        (1, 0)
    } else {
        (0, 0)
    }
}

//! The AST walk that feeds `routes::accept`.
//!
//! Replaces `jsluice.GetURLs()` plus its template query and the worker-script
//! regexes. Three things are collected:
//!
//! - **String literals**, filtered by `routes::accept` (origin path, in-scope host,
//!   no `EXPR` remnant). A literal's *raw* text is used, so a value with escapes is
//!   read as written — the one place this differs from jsluice, which decodes them.
//!   Recorded as `stringLiteral`.
//! - **Template literals**, via `routes::template_literal_path`, which collapses each
//!   `${…}` to `{}` and drops a leading substitution. Recorded as `templateLiteral`.
//! - **Worker scripts** — `navigator.serviceWorker.register("/sw.js")`,
//!   `importScripts("/a.js")`, `new Worker("/w.js")`. jsluice never sees these
//!   because it only looks at request calls. Recorded as `worker`.
//!
//! The visitor is `oxc_ast_visit`'s; each override calls the matching `walk::*` first
//! so traversal continues into the arguments.

use std::collections::{BTreeMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, BinaryExpression, BinaryOperator, BindingPattern, CallExpression, Expression,
    NewExpression, ObjectProperty, ObjectPropertyKind, PropertyKey, StringLiteral,
    TemplateLiteral, VariableDeclarator,
};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};

use crate::calls::{is_realtime_call, is_request_call, is_worker_call, verb_for_callee};
use crate::routes::{accept, template_literal_path, RouteCandidate, EXPR_TOKEN};

pub struct RouteWalker<'a> {
    source: &'a str,
    source_url: &'a str,
    source_host: &'a str,
    in_scope: &'a [String],
    seen: HashSet<String>,
    pub routes: Vec<RouteCandidate>,
    worker_seen: HashSet<String>,
    worker_scripts: Vec<String>,
    /// Literal value → the name the source binds it to (`apiKey`, `cfg.clientSecret`).
    labels: BTreeMap<String, String>,
}

impl<'a> RouteWalker<'a> {
    pub fn new(
        source: &'a str,
        source_url: &'a str,
        source_host: &'a str,
        in_scope: &'a [String],
    ) -> Self {
        Self {
            source,
            source_url,
            source_host,
            in_scope,
            seen: HashSet::new(),
            routes: Vec::new(),
            worker_seen: HashSet::new(),
            worker_scripts: Vec::new(),
            labels: BTreeMap::new(),
        }
    }

    /// A string literal's value, or a template with no substitutions.
    fn literal_value(&self, expression: &Expression<'a>) -> Option<String> {
        match expression {
            Expression::StringLiteral(literal) => Some(
                self.text(literal.span)
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string(),
            ),
            Expression::TemplateLiteral(template) if template.expressions.is_empty() => {
                Some(self.text(template.span).trim_matches('`').to_string())
            }
            _ => None,
        }
    }

    /// The source text a node covers. Literals are taken from spans rather than
    /// decoded values so a template keeps its backticks and a string keeps its
    /// quoting exactly as written.
    fn text(&self, span: Span) -> &'a str {
        let start = span.start as usize;
        let end = (span.end as usize).min(self.source.len());
        self.source.get(start..end).unwrap_or("")
    }

    fn record(&mut self, raw: &str, method: &str, kind: &str) {
        if let Some(candidate) = accept(
            raw,
            method,
            kind,
            self.source_url,
            self.source_host,
            self.in_scope,
            &mut self.seen,
        ) {
            self.routes.push(candidate);
        }
    }

    /// The first argument rendered as a path candidate.
    ///
    /// String literals lose their quotes: `accept` refuses anything that does not
    /// start with `/` or a scheme, so a raw `"/sw.js"` span is rejected on the call
    /// path and the generic literal visitor then records it with no verb. Found by
    /// diffing against the Go route tests.
    ///
    /// A concatenation becomes `EXPR` operands — `fetch("/api/v1/" + id)` renders as
    /// `/api/v1/EXPR`, which `routes::collapse_expr` turns into `/api/v1/{}`. That is
    /// the Go behaviour and it is worth keeping: the shape is testable even though
    /// the exact path is not.
    fn first_argument_path(&self, arguments: &[Argument<'_>]) -> Option<String> {
        match arguments.first()? {
            Argument::StringLiteral(literal) => Some(
                self.text(literal.span)
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string(),
            ),
            Argument::BinaryExpression(binary) => self.binary_path(binary),
            _ => None,
        }
    }

    /// Render a `+` chain, substituting `EXPR` for operands that are not literals.
    fn binary_path(&self, binary: &BinaryExpression<'_>) -> Option<String> {
        if binary.operator != BinaryOperator::Addition {
            return None;
        }
        let left = self
            .expression_path(&binary.left)
            .unwrap_or_else(|| EXPR_TOKEN.to_string());
        let right = self
            .expression_path(&binary.right)
            .unwrap_or_else(|| EXPR_TOKEN.to_string());
        Some(format!("{left}{right}"))
    }

    /// Every literal path a worker call names: `importScripts("/a.js", "/b.js")`
    /// contributes both, `new Worker(path)` contributes none — a variable has no
    /// URL until the page runs. Template literals are skipped the way Go's
    /// regex skips `${…}`: the shape is not fetchable.
    fn argument_paths(&mut self, arguments: &[Argument<'a>]) -> Vec<String> {
        let mut out = Vec::new();
        for argument in arguments {
            let path = match argument {
                Argument::StringLiteral(_) | Argument::BinaryExpression(_) => {
                    self.argument_path(argument)
                }
                _ => None,
            };
            if let Some(path) = path {
                if self.worker_seen.insert(path.clone()) {
                    out.push(path);
                }
            }
        }
        out
    }

    /// An http(s) URL handed to a realtime API is a websocket URL in disguise
    /// (socket.io is often given the page origin); ws(s) is what the row must say.
    fn realtime_url(raw: &str) -> String {
        if let Some(rest) = raw.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = raw.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            raw.to_string()
        }
    }

    fn argument_path(&self, argument: &Argument<'a>) -> Option<String> {
        match argument {
            Argument::StringLiteral(literal) => Some(
                self.text(literal.span)
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string(),
            ),
            Argument::BinaryExpression(binary) => self.binary_path(binary),
            _ => None,
        }
    }

    /// The verb a fetch init object declares: `fetch(url, {method: "DELETE"})`.
    ///
    /// jsluice reads only the second argument's `method` key; a missing or
    /// non-literal value leaves the callee's default in place.
    fn fetch_init_method(&self, arguments: &[Argument<'a>]) -> Option<String> {
        let Some(Argument::ObjectExpression(object)) = arguments.get(1) else {
            return None;
        };
        for property in &object.properties {
            let ObjectPropertyKind::ObjectProperty(property) = property else {
                continue;
            };
            let key = match &property.key {
                PropertyKey::StaticIdentifier(identifier) => self.text(identifier.span),
                PropertyKey::StringLiteral(literal) => {
                    self.text(literal.span).trim_matches('"').trim_matches('\'')
                }
                _ => continue,
            };
            if !key.eq_ignore_ascii_case("method") {
                continue;
            }
            if let Expression::StringLiteral(literal) = &property.value {
                return Some(
                    self.text(literal.span)
                        .trim_matches('"')
                        .trim_matches('\'')
                        .to_uppercase(),
                );
            }
        }
        None
    }

    fn expression_path(&self, expression: &Expression<'_>) -> Option<String> {
        match expression {
            Expression::StringLiteral(literal) => Some(
                self.text(literal.span)
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string(),
            ),
            Expression::BinaryExpression(binary) => self.binary_path(binary),
            _ => None,
        }
    }
}

impl<'a> Visit<'a> for RouteWalker<'a> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let callee = self.text(it.callee.span()).to_string();

        let (raw, method, kind) = if is_worker_call(&callee) {
            for path in self.argument_paths(&it.arguments) {
                self.worker_scripts.push(path);
            }
            (
                self.first_argument_path(&it.arguments),
                "GET".to_string(),
                "worker".to_string(),
            )
        } else if is_realtime_call(&callee) {
            (
                self.first_argument_path(&it.arguments)
                    .map(|raw| Self::realtime_url(&raw)),
                String::new(),
                "ws".to_string(),
            )
        } else if is_request_call(&callee) {
            // jsluice's fetch matcher reads the init object's `method` key and
            // defaults to GET; every other request call carries no verb. The
            // auth-diff replay sends whatever lands here, so a DELETE must not
            // degrade to GET.
            let method = match verb_for_callee(&callee) {
                Some(verb) => self
                    .fetch_init_method(&it.arguments)
                    .unwrap_or_else(|| verb.to_string()),
                None => String::new(),
            };
            (
                self.first_argument_path(&it.arguments),
                method,
                call_type(&callee),
            )
        } else {
            (None, String::new(), String::new())
        };

        if let Some(raw) = raw {
            self.record(&raw, &method, &kind);
        }

        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        let callee = self.text(it.callee.span()).to_string();
        if is_worker_call(&callee) {
            for path in self.argument_paths(&it.arguments) {
                self.worker_scripts.push(path);
            }
            if let Some(raw) = self.first_argument_path(&it.arguments) {
                self.record(&raw, "GET", "worker");
            }
        } else if is_realtime_call(&callee) {
            if let Some(raw) = self.first_argument_path(&it.arguments) {
                self.record(&Self::realtime_url(&raw), "", "ws");
            }
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        let raw = self.text(it.span).to_string();
        let path = template_literal_path(&raw);
        if !path.is_empty() {
            let trimmed = path.strip_prefix("{}").unwrap_or(&path).to_string();
            if !trimmed.is_empty() {
                self.record(&trimmed, "", "templateLiteral");
            }
        }
        walk::walk_template_literal(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(identifier) = &it.id {
            if let Some(value) = it
                .init
                .as_ref()
                .and_then(|init| self.literal_value(init))
            {
                self.labels.insert(value, self.text(identifier.span).to_string());
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        let key = match &it.key {
            PropertyKey::StaticIdentifier(identifier) => Some(self.text(identifier.span).to_string()),
            PropertyKey::StringLiteral(literal) => Some(
                self.text(literal.span)
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string(),
            ),
            _ => None,
        };
        if let Some(key) = key {
            if let Some(value) = self.literal_value(&it.value) {
                self.labels.insert(value, key);
            }
        }
        walk::walk_object_property(self, it);
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        let raw = self.text(it.span).to_string();
        let value = raw.trim_matches('"').trim_matches('\'').to_string();
        let kind = if value.starts_with("ws://") || value.starts_with("wss://") {
            "ws"
        } else {
            "stringLiteral"
        };
        self.record(&value, "", kind);
        walk::walk_string_literal(self, it);
    }
}

/// Extract every route candidate from one JavaScript body.
pub fn extract_routes(
    source: &str,
    source_url: &str,
    source_host: &str,
    in_scope: &[String],
) -> Vec<RouteCandidate> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::mjs()).parse();

    let mut walker = RouteWalker::new(source, source_url, source_host, in_scope);
    walker.visit_program(&parsed.program);
    walker.routes
}

/// The script URLs a body loads outside the document: `serviceWorker.register`,
/// `importScripts`, `new Worker`/`SharedWorker`. Raw literals only — relative
/// paths stay relative; the caller resolves them against the body URL.
pub fn extract_worker_scripts(source: &str) -> Vec<String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::mjs()).parse();

    let mut walker = RouteWalker::new(source, "", "", &[]);
    walker.visit_program(&parsed.program);
    walker.worker_scripts
}

/// The names a body binds its string literals to: `const apiKey = "…"`,
/// `{clientSecret: "…"}`. The secret engine's label rule consumes this map; a
/// name is evidence, never a verdict on its own.
pub fn extract_labels(source: &str) -> BTreeMap<String, String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::mjs()).parse();

    let mut walker = RouteWalker::new(source, "", "", &[]);
    walker.visit_program(&parsed.program);
    walker.labels
}

/// The type written for a request call.
///
/// jsluice names a bare-`fetch` match "fetch" and an explicit axios match
/// "axios.get", but a plain `.post(` match is named for the verb. Reproduce that:
/// a receiver we recognise by name keeps its full callee, anything else keeps the
/// verb suffix.
fn call_type(callee: &str) -> String {
    let lower = callee.to_lowercase();
    if lower.starts_with("axios") || lower.starts_with('$') || lower == "fetch" {
        return callee.to_string();
    }
    for verb in ["get", "post", "put", "patch", "delete"] {
        if lower.ends_with(&format!(".{verb}")) {
            return verb.to_string();
        }
    }
    callee.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes_of(js: &str) -> Vec<RouteCandidate> {
        extract_routes(
            js,
            "https://app.example.com/main.js",
            "app.example.com",
            &["app.example.com".to_string()],
        )
    }

    #[test]
    fn fetch_init_method_is_kept_on_the_route() {
        // jsluice reads fetch's init object: the verb is part of the route
        // record, and the auth-diff replay sends it instead of defaulting GET.
        let routes = routes_of(r#"fetch("/api/users", {method: "DELETE"}); fetch("/api/ping");"#);
        let method_of = |url: &str| {
            routes
                .iter()
                .find(|route| route.url == url)
                .map(|route| route.method.as_str())
        };
        assert_eq!(method_of("/api/users"), Some("DELETE"));
        assert_eq!(method_of("/api/ping"), Some("GET"));
    }
}

#[test]
fn worker_scripts_collect_literals_only() {
    let scripts = extract_worker_scripts(
        r#"
            navigator.serviceWorker.register("/sw.js");
            importScripts("/vendor/a.js", "/vendor/b.js");
            const w = new Worker('/workers/parse.js');
            const s = new SharedWorker("/workers/shared.js");
            const n = new Worker(workerPath);
            const m = new Worker(getUrl());
            serviceWorker.register(`/tpl/${id}.js`);
            "#,
    );
    for want in [
        "/sw.js",
        "/vendor/a.js",
        "/vendor/b.js",
        "/workers/parse.js",
        "/workers/shared.js",
    ] {
        assert!(
            scripts.iter().any(|s| s == want),
            "missing {want} in {scripts:?}"
        );
    }
    assert_eq!(
        scripts.len(),
        5,
        "variables and templates are not URLs: {scripts:?}"
    );
}

#[test]
fn binding_names_are_collected_for_literals() {
    let labels = extract_labels(
        r#"const apiKey = "Xq7bRt2mK9pLwZ4vN8cYdF3gH6j";
           const cfg = {clientSecret: "Zx8cVb3nM1qWs5eR7tYu9iO0p"};"#,
    );
    assert_eq!(
        labels.get("Xq7bRt2mK9pLwZ4vN8cYdF3gH6j").map(String::as_str),
        Some("apiKey")
    );
    assert_eq!(
        labels.get("Zx8cVb3nM1qWs5eR7tYu9iO0p").map(String::as_str),
        Some("clientSecret")
    );
}

#[test]
fn realtime_calls_and_ws_literals_are_ws_candidates() {
    let routes = extract_routes(
        r#"
        new WebSocket("wss://app.example.com/socket");
        new EventSource("/events");
        io("https://app.example.com/realtime");
        const endpoint = "ws://app.example.com/raw";
        fetch("/api/ordinary");
        "#,
        "https://app.example.com/main.js",
        "app.example.com",
        &["app.example.com".to_string()],
    );
    let ws: Vec<&RouteCandidate> = routes
        .iter()
        .filter(|route| route.candidate_type == "ws")
        .collect();
    for want in [
        "wss://app.example.com/socket",
        "/events",
        "wss://app.example.com/realtime",
        "ws://app.example.com/raw",
    ] {
        assert!(
            ws.iter().any(|route| route.url == want),
            "missing {want} in {ws:?}"
        );
    }
    assert!(
        routes
            .iter()
            .any(|route| route.url == "/api/ordinary" && route.candidate_type != "ws"),
        "an ordinary fetch is not a realtime candidate"
    );
}

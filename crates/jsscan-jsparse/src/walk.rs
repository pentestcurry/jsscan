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

use std::collections::HashSet;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, BinaryExpression, BinaryOperator, CallExpression, Expression, NewExpression,
    StringLiteral, TemplateLiteral,
};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};

use crate::calls::{is_request_call, is_worker_call, verb_for_callee};
use crate::routes::{accept, template_literal_path, RouteCandidate, EXPR_TOKEN};

pub struct RouteWalker<'a> {
    source: &'a str,
    source_url: &'a str,
    source_host: &'a str,
    in_scope: &'a [String],
    seen: HashSet<String>,
    pub routes: Vec<RouteCandidate>,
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
            (
                self.first_argument_path(&it.arguments),
                "GET".to_string(),
                "worker".to_string(),
            )
        } else if is_request_call(&callee) {
            (
                self.first_argument_path(&it.arguments),
                verb_for_callee(&callee).unwrap_or("").to_string(),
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
            if let Some(raw) = self.first_argument_path(&it.arguments) {
                self.record(&raw, "GET", "worker");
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

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        let raw = self.text(it.span).to_string();
        let value = raw.trim_matches('"').trim_matches('\'').to_string();
        self.record(&value, "", "stringLiteral");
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

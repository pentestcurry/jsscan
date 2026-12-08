//! Parameter binding: which names a request actually carries.
//!
//! Ported from the binder half of `internal/crawl/ast.go`. The tree buys three things the
//! regex pass could not:
//!
//! - **the verb**, from the callee (`axios.post`) or from the options object (`fetch`'s
//!   `method`);
//! - **the endpoint**, from the argument that names one;
//! - **body keys told apart from options keys**, by argument position and by the RequestInit
//!   keys themselves — so `headers`, `method` and `body` stop being reported as body
//!   parameters.
//!
//! A name the tree cannot tie to a request is still kept, but only through the gated
//! unbound pass: it runs only when the file produced **no** bound query at all, because a
//! minified bundle's one-letter variables otherwise top the list. A one-character name is
//! dropped only when its value is a concatenation (`"?r="+e`); `?q=dsf` is a real query
//! parameter and stays.

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, CallExpression, Expression, ObjectExpression, ObjectPropertyKind, PropertyKey,
};
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};

use crate::calls::is_request_call;

/// Keys that mark an object as a request's options rather than its body.
const REQUEST_INIT_KEYS: &[&str] = &[
    "method",
    "headers",
    "body",
    "mode",
    "credentials",
    "cache",
    "redirect",
    "referrer",
    "referrerpolicy",
    "integrity",
    "keepalive",
    "signal",
    "window",
    "params",
    "timeout",
    "withcredentials",
    "responsetype",
    "baseurl",
    "auth",
];

/// One parameter, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamCandidate {
    pub name: String,
    /// query | body_json | graphql | path
    pub param_type: &'static str,
    pub source_url: String,
    pub method: String,
    pub endpoint: String,
    pub body_shape: String,
    pub content_type: String,
    /// True when the name is tied to a request target.
    pub bound: bool,
    /// The placeholder kind the name implies (int, uuid, token…).
    pub value_kind: &'static str,
    pub occurrences: i32,
}

/// Extract the bound query and body parameters of one bundle.
pub fn extract(source: &str, source_url: &str) -> Vec<ParamCandidate> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::mjs()).parse();
    let mut walker = ParamWalker {
        source,
        source_url,
        query: Vec::new(),
        body: Vec::new(),
        query_index: std::collections::HashMap::new(),
        body_index: std::collections::HashMap::new(),
    };
    walker.visit_program(&parsed.program);

    let mut out = walker.query;
    out.extend(walker.body);
    out.extend(graphql_params(source, source_url));
    out.extend(path_params(source, source_url));

    // The unbound pass, gated exactly as Go gates it: only a file with no bound query
    // reaches it, because otherwise minified one-letter variables dominate.
    if out.iter().all(|param| param.param_type != "query") {
        for name in unbound_query_names(source) {
            push_unique(&mut out, name, source_url);
        }
    }
    out
}

fn push_unique(out: &mut Vec<ParamCandidate>, name: String, source_url: &str) {
    if out
        .iter()
        .any(|param| param.param_type == "query" && param.name == name)
    {
        return;
    }
    let value_kind = kind_from_name(&name);
    out.push(ParamCandidate {
        name,
        param_type: "query",
        source_url: source_url.to_string(),
        method: String::new(),
        endpoint: String::new(),
        body_shape: String::new(),
        content_type: String::new(),
        bound: false,
        value_kind,
        occurrences: 1,
    });
}

/// `?name=` occurrences anywhere in the bundle.
fn unbound_query_names(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = source.as_bytes();
    let mut index = 0;
    while let Some(offset) = source[index..].find('?') {
        let at = index + offset;
        let rest = &source[at + 1..];
        let name: String = rest
            .chars()
            .take_while(|ch| {
                ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-' || *ch == '[' || *ch == ']'
            })
            .collect();
        let after = &rest[name.len()..];
        if !name.is_empty() && after.starts_with('=') {
            // A one-character name whose value is a concatenation is minified noise.
            let value = after[1..].trim_start();
            let concatenated = value.starts_with('"') && {
                // `"?r="+e`: the literal closes immediately and a `+` follows.
                let closing = value[1..].find('"').map(|pos| pos + 2);
                match closing {
                    Some(end) => value[end..].trim_start().starts_with('+'),
                    None => false,
                }
            };
            if !(name.chars().count() == 1 && concatenated) {
                out.push(name);
            }
        }
        index = at + 1;
        if index >= bytes.len() {
            break;
        }
    }
    out
}

struct ParamWalker<'a> {
    source: &'a str,
    source_url: &'a str,
    query: Vec<ParamCandidate>,
    body: Vec<ParamCandidate>,
    query_index: std::collections::HashMap<String, usize>,
    body_index: std::collections::HashMap<String, usize>,
}

impl<'a> ParamWalker<'a> {
    fn text(&self, span: Span) -> &'a str {
        let start = span.start as usize;
        let end = (span.end as usize).min(self.source.len());
        self.source.get(start..end).unwrap_or("")
    }

    fn add_query(&mut self, name: &str, verb: &str, endpoint: &str) {
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        let key = format!("{name}\u{0}{verb}\u{0}{}", endpoint_path(endpoint));
        if let Some(index) = self.query_index.get(&key).copied() {
            self.query[index].occurrences += 1;
            return;
        }
        self.query_index.insert(key, self.query.len());
        self.query.push(ParamCandidate {
            name: name.to_string(),
            param_type: "query",
            source_url: self.source_url.to_string(),
            method: verb.to_string(),
            endpoint: endpoint.to_string(),
            body_shape: String::new(),
            content_type: String::new(),
            bound: !endpoint.is_empty(),
            value_kind: kind_from_name(name),
            occurrences: 1,
        });
    }

    fn add_body(
        &mut self,
        name: &str,
        verb: &str,
        endpoint: &str,
        shape: &str,
        content_type: &str,
    ) {
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        let key = format!("{name}\u{0}{verb}\u{0}{}", endpoint_path(endpoint));
        if let Some(index) = self.body_index.get(&key).copied() {
            self.body[index].occurrences += 1;
            return;
        }
        self.body_index.insert(key, self.body.len());
        self.body.push(ParamCandidate {
            name: name.to_string(),
            param_type: "body_json",
            source_url: self.source_url.to_string(),
            method: verb.to_string(),
            endpoint: endpoint.to_string(),
            body_shape: shape.to_string(),
            content_type: content_type.to_string(),
            bound: !endpoint.is_empty(),
            value_kind: kind_from_name(name),
            occurrences: 1,
        });
    }
}

impl<'a> Visit<'a> for ParamWalker<'a> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let callee = self.text(it.callee.span()).to_string();
        if is_request_call(&callee) {
            self.bind_call(&callee, it);
        }
        walk::walk_call_expression(self, it);
    }
}

impl<'a> ParamWalker<'a> {
    fn bind_call(&mut self, callee: &str, call: &CallExpression<'a>) {
        let endpoint = call
            .arguments
            .iter()
            .find_map(|argument| stringy(self, argument))
            .unwrap_or_default();
        let lower = callee.to_lowercase();

        // The options object: an object literal carrying a RequestInit key.
        let options = call
            .arguments
            .iter()
            .filter_map(|argument| match argument {
                Argument::ObjectExpression(object) => Some(object),
                _ => None,
            })
            .find(|object| is_options_object(self, object));

        let mut verb = verb_from_callee(&lower);
        if verb.is_empty() {
            if let Some(options) = options {
                verb = property_string(self, options, "method")
                    .unwrap_or_else(|| "GET".to_string())
                    .to_uppercase();
            }
        }
        if verb.is_empty() {
            verb = "GET".to_string();
        }

        let content_type = call
            .arguments
            .iter()
            .filter_map(|argument| match argument {
                Argument::ObjectExpression(object) => Some(object),
                _ => None,
            })
            .find_map(|object| headers_content_type(self, object))
            .unwrap_or_default();

        for name in query_keys_in_url(&endpoint) {
            self.add_query(&name, &verb, &endpoint);
        }
        if let Some(options) = options {
            if let Some(params) = property_object(self, options, "params") {
                for key in object_keys(self, params) {
                    self.add_query(&key, &verb, &endpoint);
                }
            }
        }

        if let Some(options) = options {
            if let Some(body) = property_expression(self, options, "body") {
                let keys = body_keys(self, body);
                let shape = body_shape(self, body, 0);
                for key in keys {
                    self.add_body(&key, &verb, &endpoint, &shape, &content_type);
                }
            }
        }

        // An object argument that is not the options object is the body:
        // `axios.post(url, data)`.
        for argument in &call.arguments {
            let Argument::ObjectExpression(object) = argument else {
                continue;
            };
            if options.is_some_and(|options| std::ptr::eq(options, object)) {
                continue;
            }
            if is_options_object(self, object) {
                continue;
            }
            let shape = object_shape(self, object, 0);
            for key in object_keys(self, object) {
                self.add_body(&key, &verb, &endpoint, &shape, &content_type);
            }
        }
    }
}

fn verb_from_callee(lower: &str) -> String {
    let segment = lower.rsplit('.').next().unwrap_or(lower);
    match segment {
        "get" => "GET",
        "post" => "POST",
        "put" => "PUT",
        "patch" => "PATCH",
        "delete" => "DELETE",
        "head" => "HEAD",
        _ => "",
    }
    .to_string()
}

fn stringy<'a>(walker: &ParamWalker<'a>, argument: &Argument<'a>) -> Option<String> {
    match argument {
        Argument::StringLiteral(literal) => Some(
            walker
                .text(literal.span)
                .trim_matches('"')
                .trim_matches('\'')
                .to_string(),
        ),
        Argument::TemplateLiteral(template) => {
            Some(walker.text(template.span).trim_matches('`').to_string())
        }
        _ => None,
    }
}

fn is_options_object<'a>(walker: &ParamWalker<'a>, object: &ObjectExpression<'a>) -> bool {
    object_keys(walker, object)
        .iter()
        .any(|key| REQUEST_INIT_KEYS.contains(&key.to_lowercase().as_str()))
}

fn object_keys<'a>(walker: &ParamWalker<'a>, object: &ObjectExpression<'a>) -> Vec<String> {
    let mut out = Vec::new();
    for property in &object.properties {
        let ObjectPropertyKind::ObjectProperty(property) = property else {
            continue;
        };
        match &property.key {
            PropertyKey::StaticIdentifier(identifier) => {
                out.push(walker.text(identifier.span).to_string())
            }
            PropertyKey::StringLiteral(literal) => out.push(
                walker
                    .text(literal.span)
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string(),
            ),
            _ => {}
        }
    }
    out
}

fn property_expression<'a, 'b>(
    walker: &ParamWalker<'a>,
    object: &'b ObjectExpression<'a>,
    wanted: &str,
) -> Option<&'b Expression<'a>> {
    for property in &object.properties {
        let ObjectPropertyKind::ObjectProperty(property) = property else {
            continue;
        };
        let key = match &property.key {
            PropertyKey::StaticIdentifier(identifier) => walker.text(identifier.span).to_string(),
            PropertyKey::StringLiteral(literal) => walker
                .text(literal.span)
                .trim_matches('"')
                .trim_matches('\'')
                .to_string(),
            _ => continue,
        };
        if key.eq_ignore_ascii_case(wanted) {
            return Some(&property.value);
        }
    }
    None
}

fn property_string<'a>(
    walker: &ParamWalker<'a>,
    object: &ObjectExpression<'a>,
    wanted: &str,
) -> Option<String> {
    match property_expression(walker, object, wanted)? {
        Expression::StringLiteral(literal) => Some(
            walker
                .text(literal.span)
                .trim_matches('"')
                .trim_matches('\'')
                .to_string(),
        ),
        _ => None,
    }
}

fn property_object<'a, 'b>(
    walker: &ParamWalker<'a>,
    object: &'b ObjectExpression<'a>,
    wanted: &str,
) -> Option<&'b ObjectExpression<'a>> {
    match property_expression(walker, object, wanted)? {
        Expression::ObjectExpression(inner) => Some(inner),
        _ => None,
    }
}

fn headers_content_type<'a>(
    walker: &ParamWalker<'a>,
    object: &ObjectExpression<'a>,
) -> Option<String> {
    let headers = property_object(walker, object, "headers")?;
    for property in &headers.properties {
        let ObjectPropertyKind::ObjectProperty(property) = property else {
            continue;
        };
        let key = match &property.key {
            PropertyKey::StaticIdentifier(identifier) => walker.text(identifier.span).to_string(),
            PropertyKey::StringLiteral(literal) => walker
                .text(literal.span)
                .trim_matches('"')
                .trim_matches('\'')
                .to_string(),
            _ => continue,
        };
        if !key.eq_ignore_ascii_case("content-type") {
            continue;
        }
        if let Expression::StringLiteral(literal) = &property.value {
            return Some(
                walker
                    .text(literal.span)
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string(),
            );
        }
    }
    None
}

/// The keys of a request body: an object literal, or `JSON.stringify({...})`.
fn body_keys<'a>(walker: &ParamWalker<'a>, expression: &Expression<'a>) -> Vec<String> {
    match expression {
        Expression::ObjectExpression(object) => object_keys(walker, object),
        Expression::CallExpression(call) => {
            let callee = walker.text(call.callee.span()).to_lowercase();
            if !callee.ends_with("json.stringify") && !callee.ends_with("json.parse") {
                return Vec::new();
            }
            match call.arguments.first() {
                Some(Argument::ObjectExpression(object)) => object_keys(walker, object),
                Some(Argument::StringLiteral(literal)) => {
                    let text = walker
                        .text(literal.span)
                        .trim_matches('"')
                        .trim_matches('\'');
                    // A stringified body is a JSON string inside the source; read its
                    // top-level keys without requiring the escapes to be decoded.
                    let mut keys = Vec::new();
                    let mut chars = text.chars().peekable();
                    let mut in_string = false;
                    let mut current = String::new();
                    let mut depth = 0i32;
                    while let Some(ch) = chars.next() {
                        match ch {
                            '\\' => {
                                chars.next();
                            }
                            '"' => {
                                if in_string && depth == 1 {
                                    let mut lookahead = chars.clone().peekable();
                                    while lookahead.peek().is_some_and(|c| c.is_whitespace()) {
                                        lookahead.next();
                                    }
                                    if lookahead.peek() == Some(&':') {
                                        keys.push(std::mem::take(&mut current));
                                    }
                                }
                                in_string = !in_string;
                                if in_string {
                                    current.clear();
                                }
                            }
                            '{' | '[' => depth += 1,
                            '}' | ']' => depth -= 1,
                            other => {
                                if in_string && depth == 1 {
                                    current.push(other);
                                }
                            }
                        }
                    }
                    keys
                }
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

/// The shape a body carries: `{name:string,id:int}` style, nested for objects.
fn body_shape(walker: &ParamWalker<'_>, expression: &Expression<'_>, depth: usize) -> String {
    if depth > 2 {
        return String::new();
    }
    let object = match expression {
        Expression::ObjectExpression(object) => object,
        Expression::CallExpression(call) => {
            let callee = walker.text(call.callee.span()).to_lowercase();
            if !callee.ends_with("json.stringify") {
                return String::new();
            }
            match call.arguments.first() {
                Some(Argument::ObjectExpression(object)) => object,
                _ => return String::new(),
            }
        }
        _ => return String::new(),
    };
    object_shape(walker, object, depth)
}

fn object_shape(walker: &ParamWalker<'_>, object: &ObjectExpression<'_>, depth: usize) -> String {
    if depth > 2 {
        return String::new();
    }
    let mut parts = Vec::new();
    for property in &object.properties {
        let ObjectPropertyKind::ObjectProperty(property) = property else {
            continue;
        };
        let key = match &property.key {
            PropertyKey::StaticIdentifier(identifier) => walker.text(identifier.span).to_string(),
            PropertyKey::StringLiteral(literal) => walker
                .text(literal.span)
                .trim_matches('"')
                .trim_matches('\'')
                .to_string(),
            _ => continue,
        };
        let kind = match &property.value {
            Expression::ObjectExpression(inner) => object_shape(walker, inner, depth + 1),
            Expression::ArrayExpression(_) => "array".to_string(),
            Expression::NumericLiteral(_) => "number".to_string(),
            Expression::BooleanLiteral(_) => "bool".to_string(),
            Expression::NullLiteral(_) => "null".to_string(),
            _ => "string".to_string(),
        };
        parts.push(format!("{key}:{kind}"));
    }
    format!("{{{}}}", parts.join(","))
}

/// The query names a URL literal carries.
pub fn query_keys_in_url(endpoint: &str) -> Vec<String> {
    let Some((_, query)) = endpoint.split_once('?') else {
        return Vec::new();
    };
    let query = query.split('#').next().unwrap_or(query);
    query
        .split('&')
        .filter_map(|pair| {
            let name = pair.split('=').next().unwrap_or("");
            if name.is_empty() {
                None
            } else {
                Some(name.to_string())
            }
        })
        .collect()
}

/// GraphQL operations a body declares, as `graphql` parameters.
///
/// Ported from `extractGraphQLParams`. An operation is bound to POST (the transport GraphQL
/// servers accept) and to the endpoint literal the same file names, when it names one. The
/// shape carries the operation and its declared variables — the part of a replay request
/// would actually send.
///
/// Precision gate: the bare `(query|mutation)\s+Name` regex also fires on ordinary
/// English/JS (`querySelector`, minified prose `query and of is…`) in vendor bundles,
/// which used to mint junk fields literally named `and`/`of`/`is`. A match survives
/// only when it carries operation shape (a variable list or a following selection
/// set) or the file names a GraphQL endpoint (the bound case); the name must also
/// not be a stopword and must be ≥3 chars. A bare `query Name` with neither shape
/// nor endpoint is prose, however GraphQL-flavoured the rest of the file is.
pub fn graphql_params(body: &str, source_url: &str) -> Vec<ParamCandidate> {
    if body.is_empty() {
        return Vec::new();
    }
    let endpoint = graphql_endpoint_literal(body);
    let operation = match regex::Regex::new(
        r"(query|mutation)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\(([^)]{0,200})\))?",
    ) {
        Ok(pattern) => pattern,
        Err(_) => return Vec::new(),
    };

    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for captures in operation.captures_iter(body) {
        let name = &captures[2];
        if name.is_empty() || name.len() < 3 || is_graphql_stopword(name) {
            continue;
        }
        if !seen.insert(name.to_string()) {
            continue;
        }
        let kind = &captures[1];
        let variables = captures.get(3).map(|list| list.as_str()).unwrap_or("");
        let has_shape = !variables.trim().is_empty()
            || graphql_followed_by_selection(body, captures.get(0).map(|m| m.end()).unwrap_or(0));
        if endpoint.is_empty() && !has_shape {
            continue;
        }
        out.push(ParamCandidate {
            name: name.to_string(),
            param_type: "graphql",
            source_url: source_url.to_string(),
            method: "POST".to_string(),
            endpoint: endpoint.clone(),
            body_shape: graphql_shape(kind, name, variables),
            content_type: "application/json".to_string(),
            bound: !endpoint.is_empty(),
            value_kind: kind_from_name(name),
            occurrences: 1,
        });
    }
    out
}

/// Whether the text right after a match opens a GraphQL selection set (`{ …`) —
/// allowing whitespace and a fragment/`@directive` interlude in between is overkill;
/// the next non-space char being `{` is the operation-shape signal.
fn graphql_followed_by_selection(body: &str, at: usize) -> bool {
    body.get(at..)
        .map(|rest| rest.trim_start().starts_with('{'))
        .unwrap_or(false)
}

/// English/JS words (and minified-code fragments) that follow the words
/// `query`/`mutation` in prose and comments, plus the keywords themselves.
/// GraphQL operation names are identifiers a developer chose; these are not.
fn is_graphql_stopword(name: &str) -> bool {
    const STOPWORDS: &[&str] = &[
        "and", "of", "is", "the", "to", "a", "an", "in", "on", "for", "with", "by", "at",
        "from", "into", "over", "under", "this", "that", "it", "its", "as", "if", "or",
        "query", "mutation", "subscription", "fragment", "type", "schema", "scalar",
        "enum", "input", "interface", "union", "directive", "extend", "implements",
        "null", "true", "false", "undefined", "function", "return", "throw", "new",
        "var", "let", "const", "class", "string", "number", "boolean", "object",
        "array", "selector", "all", "get", "set", "has", "can", "was", "are", "be",
        "not", "no", "yes", "now", "then", "than", "more", "most", "other", "some",
        "any", "each", "every", "when", "where", "which", "while", "about", "after",
        "before", "between", "through", "during", "error", "errors", "data", "result",
        "results", "value", "values", "name", "names", "key", "keys", "id", "url",
        "e", "t", "n", "x", "el", "s",
    ];
    STOPWORDS.contains(&name.to_ascii_lowercase().as_str())
}

/// The GraphQL endpoint literal this body names, if any.
fn graphql_endpoint_literal(body: &str) -> String {
    let Ok(quoted) = regex::Regex::new(r#"["']([^"']{1,200})["']"#) else {
        return String::new();
    };
    for captures in quoted.captures_iter(body) {
        let value = &captures[1];
        let lower = value.to_lowercase();
        if lower.contains("graphql") || lower.contains("gql") {
            return value.trim_end_matches([' ', '\t', ',']).to_string();
        }
    }
    String::new()
}

/// `{"query":"GetUser","variables":{userId,filters}}`, as the operation declares it.
fn graphql_shape(kind: &str, name: &str, var_list: &str) -> String {
    let mut shape = format!("{{\"{kind}\":\"{name}\"");
    let variables = graphql_variables(var_list);
    if !variables.is_empty() {
        shape.push_str(",\"variables\":{");
        shape.push_str(&variables);
        shape.push('}');
    }
    shape.push('}');
    shape
}

/// The `$name` variables a declaration list carries, capped at ten.
fn graphql_variables(var_list: &str) -> String {
    if var_list.is_empty() {
        return String::new();
    }
    let Ok(variable) = regex::Regex::new(r"\$([A-Za-z_][A-Za-z0-9_]*)") else {
        return String::new();
    };
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for captures in variable.captures_iter(var_list).take(10) {
        let name = &captures[1];
        if name.is_empty() || !seen.insert(name.to_string()) {
            continue;
        }
        out.push(name.to_string());
    }
    out.join(",")
}

/// Path parameters from route templates: `/api/users/:id` and `/api/users/{id}`.
///
/// Ported from `extractPathParams`. The containing template is kept as the endpoint so a
/// skeleton can carry it verbatim; the verb is bound from a router-style declaration in the
/// same file (`router.get("/users/:id", …)`) and left empty when nothing declares it — the
/// active verifier learns the rest.
#[allow(clippy::expect_used)]
pub fn path_params(body: &str, source_url: &str) -> Vec<ParamCandidate> {
    // The reference pattern is `/[:{](name)[}/]`; the trailing class is checked by hand
    // because a placeholder at the end of a literal is not a path parameter in Go either.
    let Ok(pattern) = regex::Regex::new(r"/[:{]([a-zA-Z_][a-zA-Z0-9_]*)") else {
        return Vec::new();
    };
    let verbs = path_verb_declarations(body);
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();

    for captures in pattern.captures_iter(body) {
        let matched = captures.get(0).expect("whole match");
        let name = &captures[1];
        if name.is_empty() {
            continue;
        }
        let terminator = body.as_bytes().get(matched.end()).copied();
        if !matches!(terminator, Some(b'/') | Some(b'}')) {
            continue;
        }
        let endpoint = route_template_around(body, matched.start(), matched.end());
        let key = format!("{name}\u{0}{}", endpoint_path(&endpoint));
        if !seen.insert(key) {
            continue;
        }
        out.push(ParamCandidate {
            name: name.to_string(),
            param_type: "path",
            source_url: source_url.to_string(),
            method: verbs.get(endpoint.trim()).cloned().unwrap_or_default(),
            bound: !endpoint.is_empty(),
            value_kind: kind_from_name(name),
            endpoint,
            body_shape: String::new(),
            content_type: String::new(),
            occurrences: 1,
        });
    }
    out
}

/// Literal route paths and the verb a framework-style receiver gives them.
fn path_verb_declarations(body: &str) -> std::collections::HashMap<String, String> {
    let Ok(pattern) = regex::Regex::new(
        r#"(?i)\.(get|post|put|patch|delete|head|options)\s*\(\s*["'`]([^"'`]{1,150})["'`]"#,
    ) else {
        return std::collections::HashMap::new();
    };
    let mut out = std::collections::HashMap::new();
    for captures in pattern.captures_iter(body) {
        let verb = captures[1].to_uppercase();
        if !matches!(
            verb.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            continue;
        }
        let path = captures[2].trim();
        if path.is_empty() {
            continue;
        }
        out.entry(path.to_string()).or_insert(verb);
    }
    out
}

/// Extend a placeholder match to the nearest string boundary, capped.
///
/// Minified bundles put literals tight together, so a whitespace stop is the honest limit.
fn route_template_around(body: &str, start: usize, end: usize) -> String {
    const MAX_SPAN: usize = 200;
    let bytes = body.as_bytes();
    let boundary = |byte: u8| matches!(byte, b'"' | b'\'' | b'`' | b'\n' | 0x0b);

    let mut left = start;
    while left > 0 && start - left < MAX_SPAN && !boundary(bytes[left - 1]) {
        left -= 1;
    }
    let mut right = end;
    while right < bytes.len() && right - end < MAX_SPAN && !boundary(bytes[right]) {
        right += 1;
    }
    body.get(left..right).unwrap_or("").to_string()
}

/// The placeholder kind a name implies.
///
/// Ported from `KindFromPlaceholderName`. It is a guess by design: the verifier hydrates a
/// path template with a value of this kind, and a wrong guess produces a miss, not a false
/// finding.
pub fn kind_from_name(name: &str) -> &'static str {
    let name = name.to_lowercase();
    if name.contains("uuid") || name.contains("guid") || contains_uuid(&name) {
        return "uuid";
    }
    if name.contains("hash")
        || name.contains("sha")
        || name.contains("md5")
        || name.contains("digest")
    {
        return "hash";
    }
    if name == "date"
        || name == "time"
        || name == "timestamp"
        || name == "ts"
        || name.ends_with("_date")
        || name.ends_with("_time")
        || name.ends_with("_ts")
        || (name.ends_with("at")
            && (name.contains("creat") || name.contains("updat") || name.contains("expir")))
    {
        return "date";
    }
    if name.contains("email") || name.contains("mail") {
        return "email";
    }
    if name.contains("token") || name.contains("key") || name.contains("secret") {
        return "token";
    }
    if name.contains("id")
        || name.contains("num")
        || name.contains("count")
        || name.contains("page")
        || name.contains("limit")
        || name.contains("size")
    {
        return "int";
    }
    "slug"
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` anywhere in the name.
fn contains_uuid(name: &str) -> bool {
    let bytes = name.as_bytes();
    let mut index = 0;
    while index + 36 <= bytes.len() {
        let candidate = &bytes[index..index + 36];
        let shaped = candidate.iter().enumerate().all(|(offset, byte)| {
            if matches!(offset, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        });
        if shaped {
            return true;
        }
        index += 1;
    }
    false
}

/// The endpoint without its query, so `id` in `/users?x=1` and `/users` share a key.
fn endpoint_path(endpoint: &str) -> &str {
    endpoint.split('?').next().unwrap_or(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn by_name(params: &[ParamCandidate], kind: &str, name: &str) -> Option<ParamCandidate> {
        params
            .iter()
            .find(|param| param.param_type == kind && param.name == name)
            .cloned()
    }

    /// Transcribed from `TestASTParamsTellTheOptionsFromTheBody`.
    #[test]
    fn the_options_object_is_not_the_body() {
        let js = r#"
            fetch("/api/v1/orders?status=open&page=2", {
                method: "POST",
                headers: { "X-Auth": "x", "Content-Type": "application/json" },
                credentials: "include",
                body: JSON.stringify({ orderId: 1, customer_ref: 2, profile: { name: "n" } })
            });
            axios.post("/api/v1/items", { item_name: "widget" }, { headers: { "X-Auth": "x" } });
        "#;
        let params = extract(js, "https://example.com/app.js");

        for unwanted in ["headers", "method", "credentials", "body"] {
            assert!(
                by_name(&params, "body_json", unwanted).is_none(),
                "{unwanted} is a request option, not a body parameter: {params:?}"
            );
        }
        for wanted in ["orderId", "customer_ref", "profile", "item_name"] {
            assert!(
                by_name(&params, "body_json", wanted).is_some(),
                "body parameter {wanted} missed: {params:?}"
            );
        }

        let customer = by_name(&params, "body_json", "customer_ref").expect("customer_ref");
        assert_eq!(customer.method, "POST", "the options say so");
        assert!(customer.endpoint.starts_with("/api/v1/orders"));

        let item = by_name(&params, "body_json", "item_name").expect("item_name");
        assert_eq!(item.method, "POST", "the callee says so");
        assert!(item.endpoint.starts_with("/api/v1/items"));

        for name in ["status", "page"] {
            let param = by_name(&params, "query", name).expect(name);
            assert_eq!(param.method, "POST");
            assert!(param.endpoint.starts_with("/api/v1/orders"));
        }
    }

    /// Transcribed from `TestASTUnboundQueryPassIsGated`.
    #[test]
    fn the_unbound_query_pass_is_gated_on_a_bound_query() {
        let params = extract(
            r#"fetch("/api?bound=1"); const noise = "?noise=2";"#,
            "https://app.example.com/app.js",
        );
        let names: Vec<&str> = params
            .iter()
            .filter(|param| param.param_type == "query")
            .map(|param| param.name.as_str())
            .collect();
        assert!(
            names.contains(&"bound"),
            "the bound query was lost: {names:?}"
        );
        assert!(
            !names.contains(&"noise"),
            "the global pass ran although a bound query existed: {names:?}"
        );
    }

    #[test]
    fn a_content_type_decides_the_body_encoding() {
        let js = r#"fetch("/api/x", { method: "PUT", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "a=1" });"#;
        let params = extract(js, "https://a.test/app.js");
        let _ = params;
        // The body is a string, so no keys are claimed; the content type is still read for
        // the calls that do carry an object body.
        let js = r#"fetch("/api/x", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ a: 1 }) });"#;
        let params = extract(js, "https://a.test/app.js");
        let param = by_name(&params, "body_json", "a").expect("a");
        assert_eq!(param.content_type, "application/json");
        assert_eq!(param.body_shape, "{a:number}");
    }

    #[test]
    fn a_placeholder_name_implies_a_value_kind() {
        assert_eq!(kind_from_name("userId"), "int");
        assert_eq!(kind_from_name("email"), "email");
        assert_eq!(kind_from_name("session_token"), "token");
        assert_eq!(kind_from_name("request_id"), "int");
        assert_eq!(kind_from_name("name"), "slug");
        assert_eq!(
            kind_from_name("550e8400-e29b-41d4-a716-446655440000"),
            "uuid"
        );
    }
}

#[test]
fn a_graphql_operation_is_bound_to_its_endpoint_and_variables() {
    let body = r#"
            const endpoint = "/api/graphql";
            const q = `query GetUser($id: ID!, $filters: Filter) { user(id: $id) { name } }`;
            fetch(endpoint, { method: "POST", body: JSON.stringify({ query: q }) });
        "#;
    let params = graphql_params(body, "https://a.test/app.js");
    assert_eq!(params.len(), 1);
    let operation = &params[0];
    assert_eq!(operation.name, "GetUser");
    assert_eq!(operation.param_type, "graphql");
    assert_eq!(operation.method, "POST");
    assert_eq!(operation.endpoint, "/api/graphql");
    assert!(operation.bound, "the file names an endpoint");
    assert_eq!(
        operation.body_shape,
        r#"{"query":"GetUser","variables":{id,filters}}"#
    );
    assert_eq!(operation.content_type, "application/json");
}

#[test]
fn an_operation_without_an_endpoint_is_kept_unbound() {
    let params = graphql_params(
        "mutation CreateOrder($input: OrderInput!) { createOrder(input: $input) { id } }",
        "https://a.test/app.js",
    );
    assert_eq!(params.len(), 1);
    assert!(!params[0].bound, "no endpoint was seen, so none is claimed");
    assert_eq!(
        params[0].body_shape,
        r#"{"mutation":"CreateOrder","variables":{input}}"#
    );
}

#[test]
fn prose_query_words_do_not_become_graphql_fields() {
    // Vendor-bundle noise: English prose around `query`/`mutation`, plus a
    // one-letter operation name. No GraphQL context anywhere in the file.
    let body = concat!(
        "function query(e){return e} ",
        "var s='the query and of is loaded'; ",
        "querySelector('.x'); mutationObserver.observe(t,{}); ",
        "query Q { user { name } }",
    );
    let params = graphql_params(body, "https://a.test/vendor.js");
    assert!(params.is_empty(), "prose must not mint fields: {params:?}");
}

#[test]
fn stopword_operations_are_dropped_even_in_a_graphql_file() {
    // A real endpoint literal is present, but `query and …` prose still must
    // not become a field named `and`.
    let body = concat!(
        "const endpoint = '/api/graphql'; ",
        "query and of is the thing; ",
        "const q = `query GetUser($id: ID!) { user(id: $id) { name } }`;",
    );
    let params = graphql_params(body, "https://a.test/app.js");
    assert_eq!(params.len(), 1, "{params:?}");
    assert_eq!(params[0].name, "GetUser");
    assert!(params[0].bound);
}

#[test]
fn a_bare_unbound_operation_without_shape_is_dropped() {
    // No endpoint, no variables, no selection set — just the words. A gql
    // tag elsewhere in the file opens the context gate, but an unbound
    // shapeless match is still prose.
    let body = "const t = gql`fragment F on T { id }`; query SomethingElse;";
    let params = graphql_params(body, "https://a.test/app.js");
    assert!(params.is_empty(), "{params:?}");
}

#[test]
fn the_variable_list_is_capped_and_deduplicated() {
    let list = "($a: Int, $b: Int, $a: Int)";
    assert_eq!(graphql_variables(list), "a,b");
    let long = "( $v1:Int $v2:Int $v3:Int $v4:Int $v5:Int $v6:Int $v7:Int $v8:Int $v9:Int $v10:Int $v11:Int )";
    assert_eq!(graphql_variables(long).split(',').count(), 10);
}

#[test]
fn a_route_template_yields_a_path_parameter_with_its_verb() {
    // The reference pattern requires a `/` or `}` after the name; a `:id` at the end of a
    // literal is not read as a path parameter in Go either.
    let body = r#"router.get("/api/users/:id/posts", handler);"#;
    let params = path_params(body, "https://a.test/app.js");
    assert_eq!(params.len(), 1);
    assert_eq!(params[0].name, "id");
    assert_eq!(params[0].param_type, "path");
    assert_eq!(params[0].endpoint, "/api/users/:id/posts");
    assert_eq!(params[0].method, "GET", "the declaration names the verb");
    assert!(params[0].bound);
    assert_eq!(params[0].value_kind, "int");
}

#[test]
fn an_undeclared_template_leaves_the_verb_empty() {
    let params = path_params(
        r#"fetch("/api/orders/{orderId}");"#,
        "https://a.test/app.js",
    );
    assert_eq!(params.len(), 1);
    assert_eq!(params[0].name, "orderId");
    assert_eq!(params[0].endpoint, "/api/orders/{orderId}");
    assert_eq!(params[0].method, "", "no declaration, so no claim");
}

#[test]
fn the_same_name_in_two_templates_is_two_parameters() {
    let body = r#"const a = "/users/:id/x"; const b = "/orders/:id/y";"#;
    let params = path_params(body, "https://a.test/app.js");
    assert_eq!(params.len(), 2, "{params:?}");
    let endpoints: Vec<&str> = params.iter().map(|param| param.endpoint.as_str()).collect();
    assert!(endpoints.contains(&"/users/:id/x"));
    assert!(endpoints.contains(&"/orders/:id/y"));
}

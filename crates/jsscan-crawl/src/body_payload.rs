//! Request bodies rendered from an extracted shape.
//!
//! Ported from `internal/crawl/body_payload.go`. A route verifier and an auth-diff
//! replay both need a body a validating server will accept; sending `{}` tests the
//! endpoint's rejection path, not its handler.
//!
//! Three refusals are as important as the rendering:
//!
//! - **A shape that is not the brace/comma tree is refused**, so the caller keeps `{}`
//!   rather than sending an invented object.
//! - **A form body is flattened, not JSON-encoded.** Sending a JSON object under
//!   `application/x-www-form-urlencoded` is a request the API never made.
//! - **Multipart is refused outright.** A boundary and its parts cannot be invented.
//!
//! Leaves carry a typed placeholder: the name picks the kind, a witnessed exemplar wins
//! over the static default, and `"x"` is the last resort.

use serde_json::{Map, Value};

use crate::mutate::{different_value, kind_preference};
use crate::observed::{default_value, kind_from_placeholder_name, ObservedValues};

/// One key of a shape, with whatever is nested under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeField {
    pub name: String,
    pub kids: Vec<ShapeField>,
}

/// Parse the tree `buildBodyShape` emits: `{orderId,customer_ref,profile:{name,email}}`.
pub fn parse_body_shape(shape: &str) -> Option<Vec<ShapeField>> {
    let shape = shape.trim();
    if shape.len() < 2 || !shape.starts_with('{') || !shape.ends_with('}') {
        return None;
    }
    parse_shape_level(&shape[1..shape.len() - 1])
}

fn parse_shape_level(text: &str) -> Option<Vec<ShapeField>> {
    let mut out: Vec<ShapeField> = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;

    let flush = |segment: &str, out: &mut Vec<ShapeField>| -> bool {
        let segment = segment.trim();
        if segment.is_empty() {
            return true;
        }
        match segment.find(':') {
            None => {
                if segment.contains('{') || segment.contains('}') {
                    return false;
                }
                out.push(ShapeField {
                    name: segment.to_string(),
                    kids: Vec::new(),
                });
                true
            }
            Some(colon) => {
                let name = segment[..colon].trim();
                if name.is_empty() {
                    return false;
                }
                match parse_body_shape(&segment[colon + 1..]) {
                    Some(kids) if !kids.is_empty() => {
                        out.push(ShapeField {
                            name: name.to_string(),
                            kids,
                        });
                        true
                    }
                    _ => false,
                }
            }
        }
    };

    for (index, ch) in text.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            ',' if depth == 0 => {
                if !flush(&text[start..index], &mut out) {
                    return None;
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    if !flush(&text[start..], &mut out) {
        return None;
    }
    Some(out)
}

/// Render a JSON body from a shape. `None` means "send `{}`".
pub fn body_payload(shape: &str, observed: &ObservedValues) -> Option<String> {
    let tree = parse_body_shape(shape)?;
    if tree.is_empty() {
        return None;
    }
    let value = shape_value(&tree, observed);
    serde_json::to_string(&value).ok()
}

/// Render a body under the content type the call actually stated.
pub fn body_payload_for(
    shape: &str,
    content_type: &str,
    observed: &ObservedValues,
) -> Option<String> {
    let content_type = content_type.trim().to_lowercase();
    if content_type.contains("multipart/") {
        return None;
    }
    if !content_type.contains("x-www-form-urlencoded") {
        return body_payload(shape, observed);
    }

    let tree = parse_body_shape(shape)?;
    let mut pairs: Vec<(String, String)> = Vec::new();
    for field in &tree {
        if !field.kids.is_empty() {
            continue;
        }
        pairs.push((field.name.clone(), placeholder_value(&field.name, observed)));
    }
    if pairs.is_empty() {
        return None;
    }
    let encoded: Vec<String> = pairs
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect();
    Some(encoded.join("&"))
}

fn shape_value(fields: &[ShapeField], observed: &ObservedValues) -> Value {
    let mut map = Map::new();
    for field in fields {
        if field.kids.is_empty() {
            map.insert(
                field.name.clone(),
                Value::String(placeholder_value(&field.name, observed)),
            );
        } else {
            map.insert(field.name.clone(), shape_value(&field.kids, observed));
        }
    }
    Value::Object(map)
}

/// What a leaf carries: a witnessed exemplar of its kind, else the static default.
fn placeholder_value(name: &str, observed: &ObservedValues) -> String {
    let kind = kind_from_placeholder_name(name);
    if let Some(value) = observed.get(kind) {
        return value.to_string();
    }
    let default = default_value(kind);
    if !default.is_empty() {
        return default.to_string();
    }
    "x".to_string()
}

/// The key that ties a replay target to the body its own extraction recorded.
pub fn body_shape_key(method: &str, endpoint: &str) -> String {
    let mut method = method.trim().to_uppercase();
    if method.is_empty() || method == "?" {
        method = "POST".to_string();
    }
    format!("{method} {}", endpoint_path(endpoint))
}

/// Reduce a stored endpoint or a full URL to the path that keys a body shape.
pub fn endpoint_path(raw: &str) -> String {
    let raw = raw.trim();
    match url::Url::parse(raw) {
        Ok(url) if !url.path().is_empty() => url.path().to_string(),
        _ => raw.to_string(),
    }
}

/// Rewrite one identifier-shaped body value to a different value of the same kind.
///
/// Of several candidates the most unambiguous kind wins, so an int is preferred over a
/// slug. `None` when the body carries nothing identifier-shaped: a mutation with no
/// identifier proves nothing.
pub fn mutate_body_identifier(payload: &[u8], observed: &ObservedValues) -> Option<String> {
    if payload.is_empty() {
        return None;
    }
    let mut body: Value = serde_json::from_slice(payload).ok()?;
    let Value::Object(_) = &body else {
        return None;
    };

    let mut best: Option<(Vec<String>, &'static str, String)> = None;
    collect_identifiers(&body, &mut Vec::new(), &mut best);
    let (path, kind, value) = best?;

    let next = different_value(kind, &value, observed)?;
    if next == value {
        return None;
    }
    set_path(&mut body, &path, Value::String(next))?;
    serde_json::to_string(&body).ok()
}

#[allow(clippy::expect_used)]
fn collect_identifiers(
    value: &Value,
    path: &mut Vec<String>,
    best: &mut Option<(Vec<String>, &'static str, String)>,
) {
    let Value::Object(map) = value else {
        return;
    };
    // Key order makes the choice the same on every run.
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();

    for key in keys {
        let child = map.get(key).expect("key came from the map");
        path.push(key.clone());
        match child {
            Value::Object(_) => collect_identifiers(child, path, best),
            Value::String(text) => {
                let kind = crate::observed::classify_value(text);
                if kind.is_empty() {
                    path.pop();
                    continue;
                }
                let better = match best {
                    None => true,
                    Some((_, current, _)) => kind_preference(kind) < kind_preference(current),
                };
                if better {
                    *best = Some((path.clone(), kind, text.clone()));
                }
            }
            _ => {}
        }
        path.pop();
    }
}

fn set_path(value: &mut Value, path: &[String], replacement: Value) -> Option<()> {
    let mut current = value;
    for key in &path[..path.len().checked_sub(1)?] {
        current = current.get_mut(key)?;
    }
    current
        .as_object_mut()?
        .insert(path.last()?.clone(), replacement);
    Some(())
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed() -> ObservedValues {
        ObservedValues::collect(["https://a.test/users/42/profile", "https://a.test/users/7"])
    }

    #[test]
    fn a_flat_shape_parses() {
        let fields = parse_body_shape("{orderId,customer_ref}").expect("parsed");
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "orderId");
        assert!(fields[0].kids.is_empty());
    }

    #[test]
    fn a_nested_shape_parses() {
        let fields = parse_body_shape("{orderId,profile:{name,email}}").expect("parsed");
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[1].kids.len(), 2);
        assert_eq!(fields[1].kids[1].name, "email");
    }

    #[test]
    fn malformed_shapes_are_refused() {
        for shape in ["", "orderId", "{a", "{a:{b}", "{a:b}"] {
            assert!(
                parse_body_shape(shape).is_none(),
                "{shape} must be refused so the caller keeps {{}}"
            );
        }
    }

    #[test]
    fn a_json_body_uses_typed_placeholders_and_witnessed_values() {
        let body = body_payload("{userId,name}", &observed()).expect("body");
        // `userId` is an int: the crawl witnessed 42, so that value is used.
        assert_eq!(body, r#"{"name":"users","userId":"42"}"#);
    }

    #[test]
    fn a_form_body_is_flattened_not_json_encoded() {
        let body = body_payload_for("{a,b}", "application/x-www-form-urlencoded", &observed())
            .expect("body");
        assert_eq!(body, "a=users&b=users");
    }

    #[test]
    fn multipart_is_refused() {
        assert!(body_payload_for("{a}", "multipart/form-data; boundary=x", &observed()).is_none());
        // An empty tree parses but yields no body: parse_shape is lenient, the renderer\n        // is not. {"{}"} is the shape of a request with no fields.\n        assert!(body_payload("{}", &observed()).is_none());
    }

    #[test]
    fn the_shape_key_uses_the_endpoint_path() {
        assert_eq!(
            body_shape_key("post", "https://a.test/api/users/42"),
            "POST /api/users/42"
        );
        assert_eq!(body_shape_key("?", "/api/x"), "POST /api/x");
    }

    #[test]
    fn mutation_prefers_an_int_over_a_slug() {
        let payload = br#"{"slug":"bottom-left","userId":"42"}"#;
        let mutated = mutate_body_identifier(payload, &observed()).expect("mutated");
        assert!(mutated.contains("\"userId\":\"43\""), "{mutated}");
        assert!(mutated.contains("\"slug\":\"bottom-left\""), "{mutated}");
    }

    #[test]
    fn a_body_with_no_identifier_is_not_mutated() {
        // A plain word is a slug to the classifier, so it *is* an identifier. What the
        // mutator declines is a body whose values classify as nothing at all.
        assert!(mutate_body_identifier(br#"{"label":"Hello, world!"}"#, &observed()).is_none());
        let mutated =
            mutate_body_identifier(br#"{"label":"hello"}"#, &observed()).expect("mutated");
        assert!(mutated.contains("\"hello-2\""), "{mutated}");
    }
}

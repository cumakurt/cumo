// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::collections::BTreeMap;

pub(super) fn resolve<'a>(
    root: &'a Value,
    mut node: &'a Value,
    catalog: &mut Catalog,
) -> Option<&'a Value> {
    let mut seen = BTreeSet::new();
    for _ in 0..16 {
        let Some(reference) = node.get("$ref") else {
            return Some(node);
        };
        let Some(reference) = reference.as_str() else {
            catalog.blocked_refs += 1;
            return None;
        };
        if !reference.starts_with("#/")
            || reference.contains('%')
            || !seen.insert(reference)
            || node.as_object().is_some_and(|object| {
                object
                    .keys()
                    .any(|key| !["$ref", "summary", "description"].contains(&key.as_str()))
            })
        {
            catalog.blocked_refs += 1;
            catalog.note(
                "Remote, cyclic, ambiguous or unsupported references were not resolved or fetched",
            );
            return None;
        }
        node = match root.pointer(&reference[1..]) {
            Some(value) => value,
            None => {
                catalog.blocked_refs += 1;
                return None;
            }
        };
    }
    catalog.blocked_refs += 1;
    catalog.note("Reference depth limit reached");
    None
}
pub(super) fn schema(root: &Value, value: &Value, catalog: &mut Catalog) -> Schema {
    let mut result = Schema {
        kind: "unknown".into(),
        complete: true,
        ..Default::default()
    };
    let Some(node) = resolve(root, value, catalog) else {
        result.complete = false;
        return result;
    };
    if !node.is_object() {
        result.complete = false;
        return result;
    }
    let kind = if let Some(types) = node.get("type").and_then(Value::as_array) {
        let nonnull = types
            .iter()
            .filter_map(Value::as_str)
            .filter(|kind| *kind != "null")
            .collect::<Vec<_>>();
        result.nullable = types.iter().any(|kind| kind.as_str() == Some("null"));
        if nonnull.len() == 1 && types.len() <= 2 {
            nonnull[0]
        } else {
            result.complete = false;
            "unknown"
        }
    } else {
        node.get("type")
            .and_then(Value::as_str)
            .unwrap_or(if node.get("properties").is_some() {
                "object"
            } else {
                "unknown"
            })
    };
    if [
        "string", "integer", "number", "boolean", "object", "array", "null",
    ]
    .contains(&kind)
    {
        result.kind = kind.into();
    } else {
        result.complete = false;
    }
    result.nullable |= node
        .get("nullable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(format) = node.get("format").and_then(Value::as_str) {
        result.format = if [
            "uuid",
            "date",
            "date-time",
            "email",
            "uri",
            "binary",
            "byte",
            "int32",
            "int64",
            "float",
            "double",
            "password",
        ]
        .contains(&format)
        {
            format.into()
        } else {
            "custom".into()
        };
    }
    for (key, target) in [
        ("minimum", &mut result.minimum),
        ("maximum", &mut result.maximum),
    ] {
        if let Some(value) = node.get(key) {
            if let Some(value) = value
                .as_f64()
                .filter(|value| value.is_finite() && value.abs() <= 1e12)
            {
                *target = Some(value);
            } else {
                result.complete = false;
            }
        }
    }
    for (key, target) in [
        ("minLength", &mut result.min_length),
        ("maxLength", &mut result.max_length),
        ("minItems", &mut result.min_items),
        ("maxItems", &mut result.max_items),
    ] {
        if let Some(value) = node.get(key) {
            if let Some(value) = value.as_u64().filter(|v| *v <= 1048576) {
                *target = Some(value as u32);
            } else {
                result.complete = false;
            }
        }
    }
    result.pattern_present = node.get("pattern").is_some();
    if let Some(values) = node.get("enum") {
        if let Some(values) = values.as_array() {
            result.enum_count = values.len().min(128);
            if values.len() > 128 {
                result.complete = false;
            }
        } else {
            result.complete = false;
        }
    }
    if let Some(properties) = node.get("properties").and_then(Value::as_object) {
        result.properties = properties.len().min(128);
        if properties.len() > 128 {
            result.complete = false;
        }
    }
    for key in ["example", "default", "const"] {
        if let Some(value) = node.get(key) {
            example(&mut result, value);
        }
    }
    if let Some(values) = node.get("examples").and_then(Value::as_array) {
        for value in values.iter().take(16) {
            example(&mut result, value);
        }
        if values.len() > 16 {
            result.complete = false;
        }
    }
    if [
        "oneOf",
        "anyOf",
        "allOf",
        "not",
        "if",
        "then",
        "else",
        "dependentSchemas",
        "unevaluatedProperties",
        "exclusiveMinimum",
        "exclusiveMaximum",
    ]
    .iter()
    .any(|key| node.get(key).is_some())
    {
        result.complete = false;
        catalog.note("Advanced schema composition/exclusive constraints are inventoried incompletely; no values were synthesized");
    }
    if result
        .minimum
        .zip(result.maximum)
        .is_some_and(|(min, max)| min > max)
        || result
            .min_length
            .zip(result.max_length)
            .is_some_and(|(min, max)| min > max)
        || result
            .min_items
            .zip(result.max_items)
            .is_some_and(|(min, max)| min > max)
    {
        result.complete = false;
    }
    result
}
fn security(value: Option<&Value>) -> String {
    let Some(value) = value else {
        return "public".into();
    };
    let Some(items) = value.as_array() else {
        return "unknown".into();
    };
    if items.len() > 16
        || items.iter().any(|item| {
            item.as_object().is_none_or(|object| {
                object.len() > 8
                    || object.iter().any(|(key, value)| {
                        !name(key)
                            || value.as_array().is_none_or(|items| {
                                items.len() > 32 || items.iter().any(|v| !v.is_string())
                            })
                    })
            })
        })
    {
        return "unknown".into();
    }
    if items.is_empty()
        || items
            .iter()
            .any(|item| item.as_object().is_some_and(|o| o.is_empty()))
    {
        "public".into()
    } else {
        "protected".into()
    }
}
fn server_url(url: &str) -> (String, String, String) {
    if url.contains(['{', '}', '?', '#']) {
        return (String::new(), "unresolved".into(), String::new());
    }
    if url.starts_with('/') && !url.starts_with("//") {
        if valid_path(url) {
            return (
                url.trim_end_matches('/').into(),
                "relative".into(),
                String::new(),
            );
        }
    } else if let Ok(target) = crate::targets::Target::parse(url)
        && let Some(scheme) = target.scheme.as_deref()
        && valid_path(&target.path)
    {
        let origin = crate::targets::http_url(
            scheme,
            &target.host.to_ascii_lowercase(),
            target
                .port
                .unwrap_or(if scheme == "https" { 443 } else { 80 }),
            "/",
        );
        return (
            target.path.trim_end_matches('/').into(),
            "absolute".into(),
            super::super::frontier::hash(origin.trim_end_matches('/')),
        );
    }
    (String::new(), "unresolved".into(), String::new())
}
fn servers(
    root: &Value,
    item: &Value,
    operation: &Value,
    swagger: bool,
    catalog: &mut Catalog,
) -> Vec<(String, String, String)> {
    if swagger {
        let base = root.get("basePath").and_then(Value::as_str).unwrap_or("/");
        if let Some(host) = root.get("host").and_then(Value::as_str) {
            if let Some(schemes) = root.get("schemes").and_then(Value::as_array)
                && !schemes.is_empty()
            {
                return schemes
                    .iter()
                    .take(4)
                    .map(|scheme| {
                        scheme
                            .as_str()
                            .filter(|v| ["http", "https"].contains(v))
                            .map(|scheme| server_url(&format!("{scheme}://{host}{base}")))
                            .unwrap_or_else(|| server_url("invalid"))
                    })
                    .collect();
            }
            catalog.note("Swagger host without explicit schemes has unresolved transport context");
            let (path, _, _) = server_url(base);
            return vec![(path, "unresolved".into(), String::new())];
        }
        return vec![server_url(base)];
    }
    let Some(value) = operation
        .get("servers")
        .or_else(|| item.get("servers"))
        .or_else(|| root.get("servers"))
    else {
        return vec![server_url("/")];
    };
    let Some(values) = value.as_array() else {
        return vec![server_url("invalid")];
    };
    if values.is_empty() {
        return vec![server_url("/")];
    }
    if values.len() > 4 {
        catalog.note("Only four server variants were inventoried");
    }
    values
        .iter()
        .take(4)
        .map(|server| {
            server
                .get("url")
                .and_then(Value::as_str)
                .map(server_url)
                .unwrap_or_else(|| server_url("invalid"))
        })
        .collect()
}
fn parameters(
    root: &Value,
    item: &Value,
    node: &Value,
    catalog: &mut Catalog,
    operation: &mut Operation,
) {
    let mut parameters = BTreeMap::<(String, String), Input>::new();
    for source in [item.get("parameters"), node.get("parameters")]
        .into_iter()
        .flatten()
    {
        let Some(values) = source.as_array() else {
            operation.complete = false;
            continue;
        };
        if values.len() > 32 {
            operation.complete = false;
            catalog.note("Parameter array limit reached");
        }
        let mut level = BTreeSet::new();
        for value in values.iter().take(32) {
            let Some(value) = resolve(root, value, catalog) else {
                operation.complete = false;
                continue;
            };
            let Some(input_name) = value
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| super::name(name))
            else {
                operation.complete = false;
                continue;
            };
            let Some(location) = value.get("in").and_then(Value::as_str) else {
                operation.complete = false;
                continue;
            };
            let location = match location {
                "path" | "query" | "querystring" | "header" | "cookie" => location,
                "body" | "formData" => {
                    operation.requires_body = true;
                    "body"
                }
                _ => {
                    operation.complete = false;
                    continue;
                }
            };
            let mut summary = schema(root, value.get("schema").unwrap_or(value), catalog);
            if let Some(example_value) = value.get("example") {
                example(&mut summary, example_value);
            }
            if let Some(examples) = value.get("examples").and_then(Value::as_object) {
                for value in examples.values().take(16) {
                    if let Some(value) = value.get("value") {
                        example(&mut summary, value);
                    }
                    if value.get("externalValue").is_some() {
                        catalog.blocked_refs += 1;
                        summary.complete = false;
                    }
                }
            }
            if value
                .get("required")
                .is_some_and(|value| !value.is_boolean())
            {
                operation.complete = false;
            }
            let required = value
                .get("required")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || location == "path";
            if location == "path" && value.get("required").and_then(Value::as_bool) != Some(true) {
                operation.complete = false;
            }
            let key = (location.to_string(), input_name.to_string());
            if !level.insert(key.clone()) {
                operation.complete = false;
            }
            operation.complete &= summary.complete;
            parameters.insert(
                key,
                Input {
                    name: input_name.into(),
                    location: location.into(),
                    required,
                    schema: summary,
                },
            );
        }
    }
    if let Some(body) = node.get("requestBody") {
        operation.requires_body = true;
        if let Some(body) = resolve(root, body, catalog)
            && let Some(content) = body.get("content").and_then(Value::as_object)
        {
            if content.len() > 8 {
                operation.complete = false;
            }
            for (media, value) in content.iter().take(8) {
                if media.len() > 100 || !media.bytes().all(|b| b.is_ascii_graphic()) {
                    operation.complete = false;
                    continue;
                }
                operation.content_types.push(media.clone());
                if let Some(definition) = value
                    .get("schema")
                    .and_then(|value| resolve(root, value, catalog))
                {
                    if let Some(properties) =
                        definition.get("properties").and_then(Value::as_object)
                    {
                        if properties.len() > 24 {
                            operation.complete = false;
                        }
                        for (input_name, value) in properties.iter().take(24) {
                            if !name(input_name) {
                                operation.complete = false;
                                continue;
                            }
                            let summary = schema(root, value, catalog);
                            operation.complete &= summary.complete;
                            let required = definition
                                .get("required")
                                .and_then(Value::as_array)
                                .is_some_and(|items| {
                                    items.iter().any(|v| v.as_str() == Some(input_name))
                                });
                            parameters
                                .entry(("body".into(), input_name.clone()))
                                .or_insert(Input {
                                    name: input_name.clone(),
                                    location: "body".into(),
                                    required,
                                    schema: summary,
                                });
                        }
                    } else {
                        let summary = schema(root, definition, catalog);
                        operation.complete &= summary.complete;
                        parameters
                            .entry(("body".into(), "body".into()))
                            .or_insert(Input {
                                name: "body".into(),
                                location: "body".into(),
                                required: body
                                    .get("required")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                                schema: summary,
                            });
                    }
                } else {
                    operation.complete = false;
                }
            }
        } else {
            operation.complete = false;
        }
    }
    if let Some(consumes) = node
        .get("consumes")
        .or_else(|| root.get("consumes"))
        .and_then(Value::as_array)
    {
        for value in consumes.iter().take(8) {
            if let Some(value) = value
                .as_str()
                .filter(|v| v.len() <= 100 && v.bytes().all(|b| b.is_ascii_graphic()))
            {
                operation.content_types.push(value.into());
            } else {
                operation.complete = false;
            }
        }
    }
    operation.content_types.sort();
    operation.content_types.dedup();
    operation.content_types.truncate(8);
    operation.inputs = parameters.into_values().collect();
    for segment in operation.path.split('/') {
        if segment.starts_with('{')
            && !operation
                .inputs
                .iter()
                .any(|input| input.location == "path" && segment == format!("{{{}}}", input.name))
        {
            operation.complete = false;
        }
    }
}
pub fn parse(root: &Value, path: &str) -> Result<Catalog, String> {
    if !valid_path(path) || path.contains(['{', '}']) {
        return Err("Invalid API document path".into());
    }
    let swagger = root.get("swagger").and_then(Value::as_str) == Some("2.0");
    if !swagger
        && !root
            .get("openapi")
            .and_then(Value::as_str)
            .is_some_and(|v| {
                v.starts_with("3.0.") || v.starts_with("3.1.") || v.starts_with("3.2.")
            })
    {
        return Err("Expected OpenAPI 3.x or Swagger 2.0 JSON".into());
    }
    let paths = root
        .get("paths")
        .and_then(Value::as_object)
        .ok_or("OpenAPI paths object required")?;
    if paths.len() > 200 {
        return Err("OpenAPI input exceeds 200 paths".into());
    }
    let mut catalog = Catalog::new(if swagger { "openapi-2" } else { "openapi-3" }, path);
    let mut evaluated = 0;
    'paths: for (path, item) in paths {
        if path.starts_with("x-") {
            continue;
        }
        if !valid_path(path) {
            catalog.omitted += 1;
            catalog.note("Invalid/noncanonical operation paths were omitted");
            continue;
        }
        let Some(item) = resolve(root, item, &mut catalog) else {
            catalog.omitted += 1;
            continue;
        };
        let standard = [
            "get", "head", "post", "put", "patch", "delete", "options", "trace", "connect", "query",
        ];
        let mut methods = standard
            .iter()
            .filter_map(|method| {
                item.get(method)
                    .map(|node| (method.to_ascii_uppercase(), node))
            })
            .collect::<Vec<_>>();
        let mut conflicting_methods = false;
        if let Some(additional) = item.get("additionalOperations") {
            if let Some(additional) = additional.as_object() {
                for (method, node) in additional.iter().take(32) {
                    if !super::http_method(method)
                        || standard
                            .iter()
                            .any(|standard| method.eq_ignore_ascii_case(standard))
                    {
                        conflicting_methods = true;
                        catalog.omitted += 1;
                        continue;
                    }
                    methods.push((method.clone(), node));
                }
                if additional.len() > 32 {
                    catalog.omitted += additional.len().saturating_sub(32).min(4096);
                }
            } else {
                conflicting_methods = true;
                catalog.omitted += 1;
            }
            catalog.note("Additional HTTP methods are declarations only and are never executed");
        }
        for (method, node) in methods {
            evaluated += 1;
            if evaluated > 512 {
                catalog.note("Operation parsing budget reached");
                catalog.omitted += 1;
                break 'paths;
            }
            if !node.is_object() {
                catalog.omitted += 1;
                continue;
            }
            let operation_name = node
                .get("operationId")
                .and_then(Value::as_str)
                .filter(|value| name(value))
                .unwrap_or("");
            for (prefix, server_kind, server_hash) in
                servers(root, item, node, swagger, &mut catalog)
            {
                let full = format!("{prefix}{path}");
                if !valid_path(&full) {
                    catalog.omitted += 1;
                    continue;
                }
                let mut operation = base("openapi", "http", &method, &full, operation_name);
                operation.complete &= !conflicting_methods;
                operation.security =
                    security(node.get("security").or_else(|| root.get("security")));
                operation.server_kind = server_kind;
                operation.server_origin_hash = server_hash;
                if node.get("$ref").is_some() {
                    operation.complete = false;
                    catalog.blocked_refs += 1;
                }
                if node.get("callbacks").is_some() {
                    catalog
                        .note("Callbacks/webhooks are declarations only and are never contacted");
                }
                parameters(root, item, node, &mut catalog, &mut operation);
                catalog.push(operation);
            }
        }
        if item.get("callbacks").is_some() || root.get("webhooks").is_some() {
            catalog.note("Callbacks/webhooks are declarations only and are never contacted");
        }
    }
    catalog.note("Security and schemas are declarations, not verified access policy; examples/defaults/enum values were discarded");
    catalog.validate()?;
    Ok(catalog)
}

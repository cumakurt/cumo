// SPDX-License-Identifier: AGPL-3.0-only
//! Shared declarative API inventory. Parsing never performs I/O or retains example values.
mod graphql;
mod openapi;
mod services;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub const MAX_OPERATIONS: usize = 64;
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Schema {
    pub kind: String,
    pub format: String,
    pub nullable: bool,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    pub min_length: Option<u32>,
    pub max_length: Option<u32>,
    pub min_items: Option<u32>,
    pub max_items: Option<u32>,
    pub pattern_present: bool,
    pub enum_count: usize,
    pub example_kinds: Vec<String>,
    pub properties: usize,
    pub complete: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub name: String,
    pub location: String,
    pub required: bool,
    pub schema: Schema,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub protocol: String,
    pub kind: String,
    pub method: String,
    pub path: String,
    pub name: String,
    pub security: String,
    pub inputs: Vec<Input>,
    pub content_types: Vec<String>,
    pub requires_body: bool,
    pub server_kind: String,
    pub server_origin_hash: String,
    pub complete: bool,
}
impl Operation {
    pub fn key(&self) -> String {
        super::frontier::hash(&format!(
            "{}|{}|{}|{}|{}|{}",
            self.protocol,
            self.kind,
            self.method,
            self.path,
            if self.protocol == "openapi" {
                ""
            } else {
                &self.name
            },
            self.server_origin_hash
        ))
    }
    pub fn validate(&self) -> Result<(), String> {
        let protocol_matches = match self.protocol.as_str() {
            "openapi" => self.kind == "http" && self.method != "UNKNOWN",
            "graphql" => {
                ["query", "mutation", "subscription"].contains(&self.kind.as_str())
                    && self.method == "UNKNOWN"
            }
            "soap" => self.kind == "soap" && self.method == "UNKNOWN",
            "jsonrpc" => self.kind == "rpc" && self.method == "UNKNOWN",
            _ => false,
        };
        if !protocol_matches
            || !["openapi", "graphql", "soap", "jsonrpc"].contains(&self.protocol.as_str())
            || !["http", "query", "mutation", "subscription", "rpc", "soap"]
                .contains(&self.kind.as_str())
            || !http_method(&self.method)
            || !valid_path(&self.path)
            || (!self.name.is_empty() && !name(&self.name))
            || !["public", "protected", "unknown"].contains(&self.security.as_str())
            || !["relative", "absolute", "unresolved"].contains(&self.server_kind.as_str())
            || (!self.server_origin_hash.is_empty() && !digest(&self.server_origin_hash))
            || (self.server_kind == "absolute" && self.server_origin_hash.is_empty())
            || self.inputs.len() > 24
            || self.content_types.len() > 8
            || self
                .content_types
                .iter()
                .any(|value| value.len() > 100 || !value.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err("Invalid API operation metadata".into());
        }
        let mut names = BTreeSet::new();
        for input in &self.inputs {
            if !name(&input.name)
                || ![
                    "path",
                    "query",
                    "querystring",
                    "header",
                    "cookie",
                    "body",
                    "argument",
                    "rpc",
                    "message",
                ]
                .contains(&input.location.as_str())
                || !names.insert((&input.location, &input.name))
            {
                return Err("Invalid or duplicate API input".into());
            }
            let schema = &input.schema;
            if ![
                "string", "integer", "number", "boolean", "object", "array", "null", "unknown",
            ]
            .contains(&schema.kind.as_str())
                || schema.format.len() > 80
                || !schema
                    .format
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_[]!-".contains(&b))
                || schema.enum_count > 128
                || schema.properties > 128
                || schema.example_kinds.len() > 7
                || schema.example_kinds.iter().any(|kind| {
                    ![
                        "string",
                        "number",
                        "boolean",
                        "object",
                        "array",
                        "null",
                        "graphql_literal",
                    ]
                    .contains(&kind.as_str())
                })
                || [schema.minimum, schema.maximum]
                    .into_iter()
                    .flatten()
                    .any(|v| !v.is_finite() || v.abs() > 1e12)
                || [
                    schema.min_length,
                    schema.max_length,
                    schema.min_items,
                    schema.max_items,
                ]
                .into_iter()
                .flatten()
                .any(|v| v > 1048576)
            {
                return Err("Invalid API schema summary".into());
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub version: u8,
    pub dialect: String,
    pub source_path: String,
    pub operations: Vec<Operation>,
    pub blocked_refs: usize,
    pub omitted: usize,
    pub notes: Vec<String>,
}
impl Catalog {
    pub fn new(dialect: &str, path: &str) -> Self {
        Self {
            version: 1,
            dialect: dialect.into(),
            source_path: path.into(),
            operations: vec![],
            blocked_refs: 0,
            omitted: 0,
            notes: vec![],
        }
    }
    pub fn note(&mut self, message: &str) {
        if self.notes.len() < 12 && !self.notes.iter().any(|old| old == message) {
            self.notes.push(message.into());
        }
    }
    pub fn push(&mut self, mut operation: Operation) {
        let used = self
            .operations
            .iter()
            .map(|operation| operation.inputs.len())
            .sum::<usize>();
        if used + operation.inputs.len() > 256 {
            operation.inputs.truncate(256usize.saturating_sub(used));
            operation.complete = false;
            self.note("Input inventory limit reached; incomplete definitions are not automatically executed");
        }
        if operation.inputs.len() > 24 {
            operation.inputs.truncate(24);
            operation.complete = false;
            self.note("Per-operation input limit reached");
        }
        if self.operations.len() >= MAX_OPERATIONS {
            self.omitted += 1;
            return;
        }
        if let Some(old) = self
            .operations
            .iter_mut()
            .find(|old| old.key() == operation.key())
        {
            if *old != operation {
                old.complete = false;
                old.security = "unknown".into();
                self.note("Conflicting operation declarations require explicit review");
            }
            return;
        }
        self.operations.push(operation);
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1
            || ![
                "openapi-2",
                "openapi-3",
                "graphql-introspection",
                "graphql-sdl",
                "wsdl-1",
                "wsdl-2",
                "openrpc-1",
            ]
            .contains(&self.dialect.as_str())
            || !valid_path(&self.source_path)
            || self.source_path.contains(['{', '}'])
            || self.operations.len() > 64
            || self.blocked_refs > 4096
            || self.omitted > 4096
            || self.notes.len() > 12
            || self
                .notes
                .iter()
                .any(|note| note.len() > 240 || note.chars().any(char::is_control))
        {
            return Err("Invalid API catalog envelope".into());
        }
        let mut keys = BTreeSet::new();
        let mut inputs = 0;
        for operation in &self.operations {
            operation.validate()?;
            if !keys.insert(operation.key()) {
                return Err("Duplicate API operation identity".into());
            }
            inputs += operation.inputs.len();
        }
        if inputs > 256 {
            return Err("API input budget exceeded".into());
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    pub format: String,
    pub path: String,
    pub document: String,
}
pub fn preview(request: Preview) -> Result<Catalog, String> {
    if request.document.len() > 32768
        || !valid_path(&request.path)
        || request.path.contains(['{', '}'])
    {
        return Err("API preview requires at most 32 KiB and a concrete canonical path without query values".into());
    }
    let mut catalog = match request.format.as_str() {
        "openapi" => openapi(&strict(&request.document)?, &request.path)?,
        "graphql_introspection" => {
            graphql::introspection(&strict(&request.document)?, &request.path)?
        }
        "graphql_sdl" => graphql::sdl(&request.document, &request.path)?,
        "wsdl" => services::wsdl(request.document.as_bytes(), &request.path)?,
        "openrpc" => services::openrpc(&strict(&request.document)?, &request.path)?,
        _ => return Err("Unsupported API contract format".into()),
    };
    catalog.operations.sort_by_key(Operation::key);
    catalog.validate()?;
    Ok(catalog)
}
fn strict(document: &str) -> Result<Value, String> {
    crate::native_metadata::json_with_limit::<512>(document.as_bytes(), 32768)
        .map_err(|_| "Invalid, ambiguous or oversized API JSON".into())
}
pub fn openapi(root: &Value, path: &str) -> Result<Catalog, String> {
    openapi::parse(root, path)
}
pub fn detect(body: &[u8], path: &str, media: &str) -> Option<Result<Catalog, String>> {
    if body.len() > 32768 {
        return None;
    }
    if media == "application/json" || media.ends_with("+json") {
        let root = crate::native_metadata::json_with_limit::<512>(body, 32768).ok()?;
        if root.get("openapi").is_some() || root.get("swagger").is_some() {
            return Some(openapi(&root, path));
        }
        if root.pointer("/data/__schema").is_some() || root.get("__schema").is_some() {
            return Some(graphql::introspection(&root, path));
        }
        if root.get("openrpc").is_some() {
            return Some(services::openrpc(&root, path));
        }
    }
    if ["application/xml", "text/xml", "application/wsdl+xml"].contains(&media) {
        return Some(services::wsdl(body, path));
    }
    if ["application/graphql", "application/graphql-schema"].contains(&media) {
        return Some(graphql::sdl(std::str::from_utf8(body).ok()?, path));
    }
    None
}
pub fn valid_path(path: &str) -> bool {
    super::scope::normalize(path).as_deref() == Some(path)
        && !path.contains('?')
        && path.len() <= 1024
        && path.split('/').all(|segment| {
            if segment.contains(['{', '}']) {
                segment.starts_with('{')
                    && segment.ends_with('}')
                    && name(&segment[1..segment.len().saturating_sub(1)])
            } else {
                true
            }
        })
}
pub fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.$[]".contains(&b))
}
pub fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
pub fn template_matches(template: &str, path: &str) -> bool {
    if !valid_path(template) || !valid_path(path) || path.contains(['{', '}']) {
        return false;
    }
    let left = template.split('/').collect::<Vec<_>>();
    let right = path.split('/').collect::<Vec<_>>();
    left.len() == right.len()
        && left.iter().zip(right).all(|(template, value)| {
            if template.starts_with('{') {
                !value.is_empty()
            } else {
                *template == value
            }
        })
}
fn value_kind(value: &Value) -> String {
    match value {
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Bool(_) => "boolean",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
        Value::Null => "null",
    }
    .into()
}
fn example(schema: &mut Schema, value: &Value) {
    let kind = value_kind(value);
    if !schema.example_kinds.contains(&kind) {
        schema.example_kinds.push(kind);
    }
}
fn base(protocol: &str, kind: &str, method: &str, path: &str, name: &str) -> Operation {
    Operation {
        protocol: protocol.into(),
        kind: kind.into(),
        method: method.into(),
        path: path.into(),
        name: name.into(),
        security: "unknown".into(),
        inputs: vec![],
        content_types: vec![],
        requires_body: false,
        server_kind: "relative".into(),
        server_origin_hash: String::new(),
        complete: true,
    }
}

fn http_method(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

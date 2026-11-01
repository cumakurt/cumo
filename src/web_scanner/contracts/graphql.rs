// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::collections::BTreeMap;
fn gql_name(value: &str) -> bool {
    name(value)
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
fn introspection_type(value: &Value, depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    match value.get("kind")?.as_str()? {
        "NON_NULL" => Some(format!(
            "{}!",
            introspection_type(value.get("ofType")?, depth + 1)?
        )),
        "LIST" => Some(format!(
            "[{}]",
            introspection_type(value.get("ofType")?, depth + 1)?
        )),
        "SCALAR" | "OBJECT" | "ENUM" | "INPUT_OBJECT" | "INTERFACE" | "UNION" => value
            .get("name")?
            .as_str()
            .filter(|value| gql_name(value) && value.len() <= 64)
            .map(str::to_owned),
        _ => None,
    }
}
fn summary(repr: &str) -> Schema {
    let bare = repr.trim_end_matches('!');
    let kind = if bare.starts_with('[') {
        "array"
    } else {
        match bare {
            "Int" => "integer",
            "Float" => "number",
            "Boolean" => "boolean",
            "String" | "ID" => "string",
            _ => "unknown",
        }
    };
    Schema {
        kind: kind.into(),
        format: repr.into(),
        complete: kind != "unknown",
        ..Default::default()
    }
}
pub fn introspection(root: &Value, path: &str) -> Result<Catalog, String> {
    let schema = root
        .pointer("/data/__schema")
        .or_else(|| root.get("__schema"))
        .ok_or("GraphQL __schema object required")?;
    let types = schema
        .get("types")
        .and_then(Value::as_array)
        .ok_or("GraphQL introspection types array required")?;
    if types.len() > 256 {
        return Err("GraphQL type inventory exceeds 256 entries".into());
    }
    let mut catalog = Catalog::new("graphql-introspection", path);
    let mut type_names = BTreeSet::new();
    for value in types {
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .ok_or("Invalid GraphQL type name")?;
        if !gql_name(name) || !type_names.insert(name) {
            return Err("Ambiguous GraphQL type name".into());
        }
    }
    for (key, kind) in [
        ("queryType", "query"),
        ("mutationType", "mutation"),
        ("subscriptionType", "subscription"),
    ] {
        let Some(root_type) = schema.get(key).filter(|node| !node.is_null()) else {
            continue;
        };
        let root_name = root_type
            .get("name")
            .and_then(Value::as_str)
            .ok_or("Invalid GraphQL root type")?;
        let definition = types
            .iter()
            .find(|node| {
                node.get("name").and_then(Value::as_str) == Some(root_name)
                    && node.get("kind").and_then(Value::as_str) == Some("OBJECT")
            })
            .ok_or("GraphQL root definition unavailable")?;
        let fields = definition
            .get("fields")
            .and_then(Value::as_array)
            .ok_or("GraphQL root fields required")?;
        if fields.len() > 128 {
            return Err("GraphQL root field budget exceeded".into());
        }
        let mut names = BTreeSet::new();
        for field in fields {
            let field_name = field
                .get("name")
                .and_then(Value::as_str)
                .filter(|value| gql_name(value))
                .ok_or("Invalid GraphQL field name")?;
            if !names.insert(field_name) {
                return Err("Duplicate GraphQL root field".into());
            }
            let mut operation = base("graphql", kind, "UNKNOWN", path, field_name);
            operation.requires_body = true;
            let args = field
                .get("args")
                .and_then(Value::as_array)
                .ok_or("GraphQL field args array required")?;
            if args.len() > 24 {
                operation.complete = false;
            }
            for arg in args.iter().take(24) {
                let arg_name = arg
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|value| gql_name(value))
                    .ok_or("Invalid GraphQL argument name")?;
                let repr =
                    introspection_type(arg.get("type").ok_or("GraphQL argument type required")?, 0)
                        .filter(|value| value.len() <= 80)
                        .ok_or("Unsupported GraphQL input type")?;
                let default = arg
                    .get("defaultValue")
                    .is_some_and(|value| !value.is_null());
                let mut shape = summary(&repr);
                if default {
                    shape.example_kinds.push("graphql_literal".into());
                }
                operation.inputs.push(Input {
                    name: arg_name.into(),
                    location: "argument".into(),
                    required: repr.ends_with('!') && !default,
                    schema: shape,
                });
            }
            catalog.push(operation);
        }
    }
    catalog.note("GraphQL root fields/arguments were inventoried; no introspection query, selection set, mutation or subscription was executed");
    catalog.validate()?;
    Ok(catalog)
}
#[derive(Clone, Debug)]
enum Token {
    Name(String),
    Mark(char),
    Value(String),
}
fn tokens(source: &str) -> Result<Vec<Token>, String> {
    if source.len() > 32768 {
        return Err("GraphQL SDL exceeds 32 KiB".into());
    }
    let bytes = source.as_bytes();
    let mut at = 0;
    let mut out = Vec::new();
    while at < bytes.len() {
        match bytes[at] {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => at += 1,
            b'#' => {
                while at < bytes.len() && bytes[at] != b'\n' {
                    at += 1;
                }
            }
            b'"' => {
                let block = bytes.get(at..at + 3) == Some(b"\"\"\"");
                at += if block { 3 } else { 1 };
                let mut closed = false;
                while at < bytes.len() {
                    if bytes[at] == b'\\' {
                        at += 2;
                        continue;
                    }
                    if (block && bytes.get(at..at + 3) == Some(b"\"\"\""))
                        || (!block && bytes[at] == b'"')
                    {
                        at += if block { 3 } else { 1 };
                        closed = true;
                        break;
                    }
                    if !block && (bytes[at] < 32) {
                        return Err("Invalid GraphQL string".into());
                    }
                    at += 1;
                }
                if !closed {
                    return Err("Unclosed GraphQL description/default".into());
                }
                out.push(Token::Value("string".into()));
            }
            byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                let start = at;
                while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                    at += 1;
                }
                let value = &source[start..at];
                if !gql_name(value) {
                    return Err("GraphQL identifier limit exceeded".into());
                }
                out.push(Token::Name(value.into()));
            }
            byte if byte.is_ascii_digit() || byte == b'-' => {
                let start = at;
                at += 1;
                while at < bytes.len()
                    && (bytes[at].is_ascii_digit() || b".eE+-".contains(&bytes[at]))
                {
                    at += 1;
                }
                if serde_json::from_str::<serde_json::Number>(&source[start..at]).is_err() {
                    return Err("Invalid GraphQL number literal".into());
                }
                out.push(Token::Value("number".into()));
            }
            byte if b"!$():=@[]{|}&".contains(&byte) => {
                out.push(Token::Mark(char::from(byte)));
                at += 1;
            }
            _ => return Err("Unsupported GraphQL SDL token".into()),
        }
        if out.len() > 8192 {
            return Err("GraphQL token budget exceeded".into());
        }
    }
    Ok(out)
}
struct Parser {
    tokens: Vec<Token>,
    at: usize,
}
impl Parser {
    fn mark(&mut self, expected: char) -> bool {
        if matches!(self.tokens.get(self.at),Some(Token::Mark(value)) if *value==expected) {
            self.at += 1;
            true
        } else {
            false
        }
    }
    fn name(&mut self) -> Result<String, String> {
        if let Some(Token::Name(value)) = self.tokens.get(self.at) {
            self.at += 1;
            Ok(value.clone())
        } else {
            Err("GraphQL name expected".into())
        }
    }
    fn expect(&mut self, mark: char) -> Result<(), String> {
        if self.mark(mark) {
            Ok(())
        } else {
            Err("Unsupported GraphQL SDL structure".into())
        }
    }
    fn description(&mut self) {
        while matches!(self.tokens.get(self.at),Some(Token::Value(value)) if value=="string") {
            self.at += 1;
        }
    }
    fn ty(&mut self, depth: usize) -> Result<String, String> {
        if depth > 8 {
            return Err("GraphQL type nesting budget exceeded".into());
        }
        let mut value = if self.mark('[') {
            let inner = self.ty(depth + 1)?;
            self.expect(']')?;
            format!("[{inner}]")
        } else {
            self.name()?
        };
        if self.mark('!') {
            value.push('!');
        }
        if value.len() > 80 {
            return Err("GraphQL type length exceeded".into());
        }
        Ok(value)
    }
    fn literal(&mut self, depth: usize) -> Result<String, String> {
        if depth > 8 {
            return Err("GraphQL literal depth exceeded".into());
        }
        if self.mark('[') {
            while !self.mark(']') {
                self.literal(depth + 1)?;
            }
            return Ok("array".into());
        }
        if self.mark('{') {
            while !self.mark('}') {
                self.name()?;
                self.expect(':')?;
                self.literal(depth + 1)?;
            }
            return Ok("object".into());
        }
        let kind = match self.tokens.get(self.at) {
            Some(Token::Value(kind)) => kind.clone(),
            Some(Token::Name(value)) if value == "true" || value == "false" => "boolean".into(),
            Some(Token::Name(value)) if value == "null" => "null".into(),
            Some(Token::Name(_)) => "graphql_literal".into(),
            _ => return Err("Unsupported GraphQL default literal".into()),
        };
        self.at += 1;
        Ok(kind)
    }
    fn directives(&mut self) -> Result<(), String> {
        while self.mark('@') {
            self.name()?;
            if self.mark('(') {
                while !self.mark(')') {
                    self.name()?;
                    self.expect(':')?;
                    self.literal(0)?;
                }
            }
        }
        Ok(())
    }
}
pub fn sdl(source: &str, path: &str) -> Result<Catalog, String> {
    let mut parser = Parser {
        tokens: tokens(source)?,
        at: 0,
    };
    let mut roots = BTreeMap::from([
        ("query".to_owned(), "Query".to_owned()),
        ("mutation".into(), "Mutation".into()),
        ("subscription".into(), "Subscription".into()),
    ]);
    let mut object_types = BTreeSet::new();
    let mut schema_seen = false;
    let mut definitions = BTreeMap::<String, Vec<(String, Vec<Input>)>>::new();
    let mut catalog = Catalog::new("graphql-sdl", path);
    while parser.at < parser.tokens.len() {
        parser.description();
        if parser.at == parser.tokens.len() {
            break;
        }
        let keyword = parser.name()?;
        if keyword == "schema" {
            if schema_seen {
                return Err("Duplicate GraphQL schema definition".into());
            }
            schema_seen = true;
            roots.clear();
            parser.directives()?;
            parser.expect('{')?;
            while !parser.mark('}') {
                let kind = parser.name()?;
                if !["query", "mutation", "subscription"].contains(&kind.as_str()) {
                    return Err("Invalid GraphQL schema root".into());
                }
                parser.expect(':')?;
                let name = parser.name()?;
                if roots.insert(kind, name).is_some() {
                    return Err("Duplicate GraphQL schema root".into());
                }
            }
        } else if keyword == "type" || keyword == "input" || keyword == "interface" {
            let type_name = parser.name()?;
            if keyword == "type" {
                object_types.insert(type_name.clone());
            }
            if matches!(parser.tokens.get(parser.at),Some(Token::Name(value)) if value=="implements")
            {
                parser.at += 1;
                parser.mark('&');
                parser.name()?;
                while parser.mark('&') {
                    parser.name()?;
                }
            }
            parser.directives()?;
            parser.expect('{')?;
            let mut fields = Vec::new();
            let mut field_names = BTreeSet::new();
            while !parser.mark('}') {
                parser.description();
                let field = parser.name()?;
                if !field_names.insert(field.clone()) {
                    return Err("Duplicate GraphQL field".into());
                }
                let mut args = Vec::new();
                if parser.mark('(') {
                    while !parser.mark(')') {
                        parser.description();
                        let name = parser.name()?;
                        parser.expect(':')?;
                        let repr = parser.ty(0)?;
                        let mut schema = summary(&repr);
                        let default = parser.mark('=');
                        if default {
                            schema.example_kinds.push(parser.literal(0)?);
                        }
                        parser.directives()?;
                        args.push(Input {
                            name,
                            location: "argument".into(),
                            required: repr.ends_with('!') && !default,
                            schema,
                        });
                        if args.len() > 24 {
                            return Err("GraphQL argument limit exceeded".into());
                        }
                    }
                }
                parser.expect(':')?;
                parser.ty(0)?;
                if parser.mark('=') {
                    parser.literal(0)?;
                }
                parser.directives()?;
                fields.push((field, args));
                if fields.len() > 128 {
                    return Err("GraphQL field budget exceeded".into());
                }
            }
            if definitions.len() >= 128 || definitions.insert(type_name, fields).is_some() {
                return Err("Duplicate or oversized GraphQL type inventory".into());
            }
        } else if keyword == "scalar" {
            parser.name()?;
            parser.directives()?;
        } else if keyword == "enum" {
            parser.name()?;
            parser.directives()?;
            parser.expect('{')?;
            while !parser.mark('}') {
                parser.description();
                parser.name()?;
                parser.directives()?;
            }
        } else if keyword == "union" {
            parser.name()?;
            parser.directives()?;
            parser.expect('=')?;
            parser.mark('|');
            parser.name()?;
            while parser.mark('|') {
                parser.name()?;
            }
        } else {
            return Err("Unsupported SDL definition; extensions/directive definitions need a complete GraphQL parser".into());
        }
    }
    for (kind, root_type) in roots {
        if let Some(fields) = definitions.get(&root_type) {
            if !object_types.contains(&root_type) {
                return Err("GraphQL root must be an object type".into());
            }
            for (name, args) in fields {
                let mut operation = base("graphql", &kind, "UNKNOWN", path, name);
                operation.requires_body = true;
                operation.inputs = args.clone();
                catalog.push(operation);
            }
        }
    }
    catalog.note("Conservative SDL subset inventory; descriptions/default values discarded, directives do not prove authorization, no GraphQL operation executed");
    catalog.validate()?;
    Ok(catalog)
}

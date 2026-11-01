// SPDX-License-Identifier: AGPL-3.0-only
//! Exact operator-approved login POST shapes; the caller owns the one-use window.
use serde::{Deserialize, de};
use std::collections::BTreeMap;

const MAX_BODY: usize = 8192;
const MAX_FIELDS: usize = 32;
/// Leaves are the only declared values; containers must stay shallow enough to
/// keep recursive declaration and matching bounded.
const MAX_LEAVES: usize = 32;
const MAX_DEPTH: usize = 8;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Permit {
    pub path: String,
    pub encoding: Encoding,
    /// Every declared field is required. Null permits a current dynamic string;
    /// a string pins its exact value, including the empty string.
    #[serde(default, deserialize_with = "optional_fields")]
    pub fields: Option<BTreeMap<String, Option<String>>>,
    /// Nested declaration for `json` permits; mutually exclusive with `fields`.
    #[serde(default, deserialize_with = "optional_body")]
    pub body: Option<Declared>,
}

/// Declared JSON shape: leaves are dynamic-current-string or exact-fixed-string.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Declared {
    Dynamic,
    Fixed(String),
    Object(BTreeMap<String, Declared>),
    Array(Vec<Declared>),
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Encoding {
    Form,
    Json,
    Multipart,
}
impl Encoding {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Form => "application/x-www-form-urlencoded",
            Self::Json => "application/json",
            Self::Multipart => "multipart/form-data",
        }
    }
}

/// Canonical body plus the exact content type the native transport must send.
/// Only multipart derives its content type from the declared boundary.
pub(crate) struct Authorized {
    pub content_type: String,
    pub body: String,
}

fn optional_fields<'de, D: de::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, Option<String>>>, D::Error> {
    struct Fields;
    impl<'de> de::Visitor<'de> for Fields {
        type Value = BTreeMap<String, Option<String>>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded map of unique approved login fields")
        }
        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut values = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, Option<String>>()? {
                if values.len() >= MAX_FIELDS || values.insert(key, value).is_some() {
                    return Err(de::Error::custom(
                        "Duplicate or excessive approved login fields",
                    ));
                }
            }
            Ok(values)
        }
    }
    deserializer.deserialize_map(Fields).map(Some)
}

fn optional_body<'de, D: de::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Declared>, D::Error> {
    let declared = Declared::deserialize(deserializer)?;
    if matches!(declared, Declared::Object(_) | Declared::Array(_)) {
        Ok(Some(declared))
    } else {
        Err(de::Error::custom(
            "Login body declaration must be an object or array",
        ))
    }
}

/// A declaration is parsed with a shared leaf counter and depth so nesting can
/// never bypass the same bounds the flat field map enforces.
struct ShapeSeed<'a> {
    leaves: &'a mut usize,
    depth: usize,
}
impl<'de> de::DeserializeSeed<'de> for ShapeSeed<'_> {
    type Value = Declared;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Declared, D::Error> {
        deserializer.deserialize_any(ShapeVisitor {
            leaves: self.leaves,
            depth: self.depth,
        })
    }
}

struct ShapeVisitor<'a> {
    leaves: &'a mut usize,
    depth: usize,
}
impl ShapeVisitor<'_> {
    fn leaf<E: de::Error>(&mut self) -> Result<(), E> {
        *self.leaves += 1;
        if *self.leaves > MAX_LEAVES {
            return Err(de::Error::custom("Excessive approved login body leaves"));
        }
        Ok(())
    }
}
impl<'de> de::Visitor<'de> for ShapeVisitor<'_> {
    type Value = Declared;
    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("null, string, object or array login body declaration")
    }
    fn visit_unit<E: de::Error>(mut self) -> Result<Self::Value, E> {
        self.leaf()?;
        Ok(Declared::Dynamic)
    }
    fn visit_str<E: de::Error>(mut self, value: &str) -> Result<Self::Value, E> {
        if !field_value(value) {
            return Err(de::Error::custom("Invalid fixed login body value"));
        }
        self.leaf()?;
        Ok(Declared::Fixed(value.to_owned()))
    }
    fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        if self.depth >= MAX_DEPTH {
            return Err(de::Error::custom("Excessive login body nesting"));
        }
        let mut members = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if !field_name(&key) || members.len() >= MAX_LEAVES || members.contains_key(&key) {
                return Err(de::Error::custom(
                    "Duplicate, invalid or excessive login body members",
                ));
            }
            let value = map.next_value_seed(ShapeSeed {
                leaves: &mut *self.leaves,
                depth: self.depth + 1,
            })?;
            members.insert(key, value);
        }
        Ok(Declared::Object(members))
    }
    fn visit_seq<S: de::SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
        if self.depth >= MAX_DEPTH {
            return Err(de::Error::custom("Excessive login body nesting"));
        }
        let mut items = Vec::new();
        while let Some(value) = seq.next_element_seed(ShapeSeed {
            leaves: &mut *self.leaves,
            depth: self.depth + 1,
        })? {
            if items.len() >= MAX_LEAVES {
                return Err(de::Error::custom("Excessive login body array length"));
            }
            items.push(value);
        }
        Ok(Declared::Array(items))
    }
}
impl<'de> Deserialize<'de> for Declared {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut leaves = 0;
        de::DeserializeSeed::deserialize(
            ShapeSeed {
                leaves: &mut leaves,
                depth: 0,
            },
            deserializer,
        )
    }
}

fn field_name(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}
fn field_value(value: &str) -> bool {
    value.len() <= MAX_BODY && !value.chars().any(char::is_control)
}

impl Declared {
    /// Defensive re-check of an already-deserialized declaration; also measures
    /// the fixed payload so pinned values cannot exceed the body bound.
    fn count(&self, leaves: &mut usize, fixed_bytes: &mut usize, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        match self {
            Self::Dynamic => {
                *leaves += 1;
                true
            }
            Self::Fixed(value) => {
                if !field_value(value) {
                    return false;
                }
                *leaves += 1;
                *fixed_bytes += value.len();
                true
            }
            Self::Object(members) => members.iter().all(|(key, member)| {
                field_name(key) && member.count(leaves, fixed_bytes, depth + 1)
            }),
            Self::Array(items) => items
                .iter()
                .all(|item| item.count(leaves, fixed_bytes, depth + 1)),
        }
    }
}

impl Permit {
    pub fn validate(&self, root: &str) -> Result<(), String> {
        if !super::super::valid_path(&self.path) || !super::super::within(root, &self.path) {
            return Err(
                "Login POST permission requires a scoped path and one explicit body declaration"
                    .into(),
            );
        }
        match (&self.fields, &self.body) {
            (Some(fields), None) => {
                if fields.is_empty()
                    || fields.len() > MAX_FIELDS
                    || fields.iter().any(|(key, value)| {
                        !field_name(key) || value.as_ref().is_some_and(|value| !field_value(value))
                    })
                {
                    return Err(
                        "Login POST permission requires bounded explicit string fields".into(),
                    );
                }
            }
            (None, Some(body)) if matches!(self.encoding, Encoding::Json) => {
                let (mut leaves, mut fixed_bytes) = (0, 0);
                if !matches!(body, Declared::Object(_) | Declared::Array(_))
                    || !body.count(&mut leaves, &mut fixed_bytes, 0)
                    || leaves == 0
                    || leaves > MAX_LEAVES
                    || fixed_bytes > MAX_BODY
                {
                    return Err(
                        "Login POST permission requires a bounded nested string body".into(),
                    );
                }
            }
            _ => {
                return Err(
                    "Login POST permission requires exactly one of fields or json body".into(),
                );
            }
        }
        Ok(())
    }

    /// Return a canonical body only after every field and fixed constraint matches.
    /// Browser headers are not trusted; form/json use the declared encoding, while
    /// multipart keeps only a validated boundary from the submitted content type.
    pub fn authorized(
        &self,
        path: &str,
        content_type: Option<&str>,
        body: Option<&str>,
    ) -> Result<Authorized, String> {
        self.validate("/")?;
        if path != self.path {
            return Err(
                "Login POST path or content type did not match its explicit permission".into(),
            );
        }
        let body = body
            .filter(|body| !body.is_empty() && body.len() <= MAX_BODY)
            .ok_or("Login POST body was absent or exceeded its bound")?;
        match (self.encoding, &self.body) {
            (Encoding::Form, None) => {
                content_type_check(content_type, self.encoding.content_type())?;
                let values = parse_form(body)?;
                if !matches_flat(self.fields.as_ref(), &values) {
                    return Err("Login POST fields did not match their explicit permission".into());
                }
                finish(
                    values
                        .iter()
                        .map(|(key, value)| format!("{}={}", encode_form(key), encode_form(value)))
                        .collect::<Vec<_>>()
                        .join("&"),
                    self.encoding.content_type(),
                )
            }
            (Encoding::Json, Some(declared)) => {
                content_type_check(content_type, self.encoding.content_type())?;
                let json = parse_json_shape(body, declared)?;
                finish(
                    serde_json::to_string(&json)
                        .map_err(|_| "Login POST JSON could not be encoded")?,
                    self.encoding.content_type(),
                )
            }
            (Encoding::Json, None) => {
                content_type_check(content_type, self.encoding.content_type())?;
                let values = parse_json(body)?;
                if !matches_flat(self.fields.as_ref(), &values) {
                    return Err("Login POST fields did not match their explicit permission".into());
                }
                finish(
                    serde_json::to_string(&values)
                        .map_err(|_| "Login POST JSON could not be encoded")?,
                    self.encoding.content_type(),
                )
            }
            (Encoding::Multipart, None) => {
                let boundary = multipart_boundary(content_type)?;
                let values = parse_multipart(body, &boundary)?;
                if !matches_flat(self.fields.as_ref(), &values) {
                    return Err("Login POST fields did not match their explicit permission".into());
                }
                finish(
                    serialize_multipart(&boundary, &values),
                    &format!("multipart/form-data; boundary={boundary}"),
                )
            }
            // `validate` rejects a declared body with form or multipart encoding.
            _ => Err("Login POST permission requires exactly one of fields or json body".into()),
        }
    }

    /// Body-only convenience for tests that assert canonical bodies.
    #[cfg(test)]
    pub fn authorize(
        &self,
        path: &str,
        content_type: Option<&str>,
        body: Option<&str>,
    ) -> Result<String, String> {
        Ok(self.authorized(path, content_type, body)?.body)
    }
}

fn valid_content_type(content_type: Option<&str>, expected: &str) -> bool {
    let Some(content_type) =
        content_type.filter(|value| value.len() <= 128 && !value.chars().any(char::is_control))
    else {
        return false;
    };
    let mut parts = content_type.split(';');
    if !parts
        .next()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
    {
        return false;
    }
    if let Some(parameter) = parts.next() {
        let Some((name, value)) = parameter.trim().split_once('=') else {
            return false;
        };
        if !name.trim().eq_ignore_ascii_case("charset")
            || !(value.trim().eq_ignore_ascii_case("utf-8")
                || value.trim().eq_ignore_ascii_case("\"utf-8\""))
        {
            return false;
        }
    }
    parts.next().is_none()
}

fn content_type_check(submitted: Option<&str>, expected: &str) -> Result<(), String> {
    if valid_content_type(submitted, expected) {
        Ok(())
    } else {
        Err("Login POST path or content type did not match its explicit permission".into())
    }
}

fn finish(body: String, content_type: &str) -> Result<Authorized, String> {
    if body.len() > MAX_BODY {
        return Err("Canonical login POST body exceeded its bound".into());
    }
    Ok(Authorized {
        content_type: content_type.into(),
        body,
    })
}

/// RFC 2046 boundary characters, excluding the trailing-space exception.
fn valid_boundary(value: &str) -> bool {
    (1..=70).contains(&value.len())
        && !value.ends_with(' ')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b))
}

fn multipart_boundary(content_type: Option<&str>) -> Result<String, String> {
    let invalid = || "Login POST multipart content type requires one bounded boundary".to_string();
    let value = content_type
        .filter(|value| value.len() <= 200 && !value.chars().any(char::is_control))
        .ok_or_else(invalid)?;
    let mut parts = value.split(';');
    if !parts
        .next()
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("multipart/form-data"))
    {
        return Err(invalid());
    }
    let mut boundary = None;
    for part in parts {
        let (name, value) = part.trim().split_once('=').ok_or_else(invalid)?;
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(value);
        if !name.trim().eq_ignore_ascii_case("boundary")
            || boundary.is_some()
            || !valid_boundary(value)
        {
            return Err(invalid());
        }
        boundary = Some(value.to_string());
    }
    boundary.ok_or_else(invalid)
}

fn disposition_name(line: &str) -> Result<String, String> {
    let invalid = || "Login POST multipart part requires one plain form-data name".to_string();
    let (name, parameters) = line.split_once(':').ok_or_else(invalid)?;
    if !name.trim().eq_ignore_ascii_case("content-disposition") {
        return Err(invalid());
    }
    let mut parts = parameters.split(';');
    if !parts
        .next()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("form-data"))
    {
        return Err(invalid());
    }
    let mut field = None;
    for part in parts {
        let (name, value) = part.trim().split_once('=').ok_or_else(invalid)?;
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .ok_or_else(invalid)?;
        if !name.trim().eq_ignore_ascii_case("name")
            || field.is_some()
            || value.contains(['"', '\\', '\r', '\n'])
        {
            return Err(invalid());
        }
        field = Some(value.to_string());
    }
    field.ok_or_else(invalid)
}

/// Parse only plain multipart/form-data fields: no files, no per-part headers,
/// no duplicated names. Values remain exact strings and are never coerced.
fn parse_multipart(body: &str, boundary: &str) -> Result<BTreeMap<String, String>, String> {
    let invalid = || "Login POST multipart body did not match its bound fields".to_string();
    let delimiter = format!("--{boundary}");
    let marker = format!("\r\n{delimiter}");
    let mut rest = body.strip_prefix(&delimiter).ok_or_else(invalid)?;
    let mut values = BTreeMap::new();
    loop {
        if let Some(tail) = rest.strip_prefix("--") {
            if tail.is_empty() || tail == "\r\n" || tail == "\n" {
                break;
            }
            return Err(invalid());
        }
        rest = rest.strip_prefix("\r\n").ok_or_else(invalid)?;
        let (headers, after) = rest.split_once("\r\n\r\n").ok_or_else(invalid)?;
        let mut lines = headers.split("\r\n");
        let line = lines.next().ok_or_else(invalid)?;
        if lines.next().is_some() {
            return Err(invalid());
        }
        let name = disposition_name(line)?;
        let (value, tail) = after.split_once(&marker).ok_or_else(invalid)?;
        if !field_name(&name)
            || !field_value(value)
            || values.len() >= MAX_FIELDS
            || values.insert(name, value.into()).is_some()
        {
            return Err(invalid());
        }
        rest = tail;
    }
    Ok(values)
}

fn serialize_multipart(boundary: &str, values: &BTreeMap<String, String>) -> String {
    let mut output = String::new();
    for (name, value) in values {
        output.push_str(&format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        ));
    }
    output.push_str(&format!("--{boundary}--\r\n"));
    output
}

fn matches_flat(
    fields: Option<&BTreeMap<String, Option<String>>>,
    values: &BTreeMap<String, String>,
) -> bool {
    let Some(fields) = fields else {
        return false;
    };
    values.len() == fields.len()
        && values.iter().all(|(key, value)| {
            field_name(key)
                && field_value(value)
                && fields
                    .get(key)
                    .is_some_and(|fixed| fixed.as_ref().is_none_or(|fixed| fixed == value))
        })
}

/// Validate the submitted JSON against the declared nested shape without
/// coercing any value; the parsed `Value` is re-serialized canonically.
fn parse_json_shape(body: &str, declared: &Declared) -> Result<serde_json::Value, String> {
    let json = crate::native_metadata::json_with_limit::<MAX_LEAVES>(body.as_bytes(), MAX_BODY)
        .map_err(|_| "Login POST JSON was invalid or ambiguous")?;
    let mut leaves = 0;
    match_shape(&json, declared, &mut leaves, 0)?;
    Ok(json)
}

fn match_shape(
    submitted: &serde_json::Value,
    declared: &Declared,
    leaves: &mut usize,
    depth: usize,
) -> Result<(), String> {
    const MISMATCH: &str = "Login POST JSON did not match its declared body shape";
    if depth > MAX_DEPTH {
        return Err(MISMATCH.into());
    }
    match declared {
        Declared::Dynamic => {
            let value = submitted.as_str().ok_or(MISMATCH)?;
            if !field_value(value) {
                return Err(MISMATCH.into());
            }
            *leaves += 1;
        }
        Declared::Fixed(fixed) => {
            let value = submitted.as_str().ok_or(MISMATCH)?;
            if value != fixed {
                return Err(MISMATCH.into());
            }
            *leaves += 1;
        }
        Declared::Object(members) => {
            let object = submitted.as_object().ok_or(MISMATCH)?;
            if object.len() != members.len() {
                return Err(MISMATCH.into());
            }
            for (key, member) in members {
                let value = object.get(key).ok_or(MISMATCH)?;
                match_shape(value, member, leaves, depth + 1)?;
            }
        }
        Declared::Array(items) => {
            let array = submitted.as_array().ok_or(MISMATCH)?;
            if array.len() != items.len() {
                return Err(MISMATCH.into());
            }
            for (value, item) in array.iter().zip(items) {
                match_shape(value, item, leaves, depth + 1)?;
            }
        }
    }
    if *leaves > MAX_LEAVES {
        return Err(MISMATCH.into());
    }
    Ok(())
}

fn parse_json(body: &str) -> Result<BTreeMap<String, String>, String> {
    let json = crate::native_metadata::json_with_limit::<MAX_FIELDS>(body.as_bytes(), MAX_BODY)
        .map_err(|_| "Login POST JSON was invalid or ambiguous")?;
    let object = json
        .as_object()
        .ok_or("Login POST JSON must be a flat string-valued object")?;
    object
        .iter()
        .map(|(key, value)| {
            value
                .as_str()
                .map(|value| (key.clone(), value.to_owned()))
                .ok_or_else(|| "Login POST JSON must be a flat string-valued object".into())
        })
        .collect()
}

fn parse_form(body: &str) -> Result<BTreeMap<String, String>, String> {
    let mut values = BTreeMap::new();
    for pair in body.split('&') {
        let (key, value) = pair
            .split_once('=')
            .ok_or("Login POST form field was malformed")?;
        let key = decode_form(key)?;
        let value = decode_form(value)?;
        if values.len() >= MAX_FIELDS || values.insert(key, value).is_some() {
            return Err("Login POST form fields were duplicated or exceeded their bound".into());
        }
    }
    Ok(values)
}
fn decode_form(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => decoded.push(b' '),
            b'%' => {
                let hex = |byte: u8| match byte {
                    b'0'..=b'9' => Some(byte - b'0'),
                    b'a'..=b'f' => Some(byte - b'a' + 10),
                    b'A'..=b'F' => Some(byte - b'A' + 10),
                    _ => None,
                };
                let high = bytes.get(index + 1).and_then(|byte| hex(*byte));
                let low = bytes.get(index + 2).and_then(|byte| hex(*byte));
                let (Some(high), Some(low)) = (high, low) else {
                    return Err("Login POST form encoding was malformed".into());
                };
                decoded.push(high * 16 + low);
                index += 2;
            }
            byte => decoded.push(byte),
        }
        index += 1;
    }
    String::from_utf8(decoded).map_err(|_| "Login POST form was not UTF-8".into())
}
fn encode_form(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte as char);
        } else if byte == b' ' {
            encoded.push('+');
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    fn permission(encoding: &str) -> Permit {
        serde_json::from_value(serde_json::json!({
            "path":"/app/login", "encoding":encoding,
            "fields":{"identity":null,"csrf":null,"operation":"sign-in","empty":""}
        }))
        .unwrap()
    }

    #[test]
    fn multipart_permission_accepts_only_plain_declared_fields() {
        let permit = permission("multipart");
        permit.validate("/app").unwrap();
        let boundary = "----cumoFormBoundary";
        let content_type = format!("multipart/form-data; boundary={boundary}");
        let delimiter = format!("--{boundary}");
        let part = |name: &str, value: &str| {
            format!(
                "{delimiter}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
        };
        let submitted = format!(
            "{}{}{}{}{delimiter}--\r\n",
            part("identity", "person"),
            part("operation", "sign-in"),
            part("csrf", "current"),
            part("empty", ""),
        );
        let authorized = permit
            .authorized("/app/login", Some(&content_type), Some(&submitted))
            .unwrap();
        assert_eq!(authorized.content_type, content_type);
        assert_eq!(
            authorized.body,
            format!(
                "{}{}{}{}{delimiter}--\r\n",
                part("csrf", "current"),
                part("empty", ""),
                part("identity", "person"),
                part("operation", "sign-in"),
            )
        );
        assert!(
            permit
                .authorized("/app/login", None, Some(&submitted))
                .is_err()
        );
        assert!(
            permit
                .authorized(
                    "/app/login",
                    Some("multipart/form-data; boundary=one; boundary=two"),
                    Some(&submitted)
                )
                .is_err()
        );
        assert!(
            permit
                .authorized(
                    "/app/login",
                    Some("multipart/form-data; boundary=bad\r\nInjected: 1"),
                    Some(&submitted)
                )
                .is_err()
        );
        // Files, extra per-part headers, duplicate names, missing/extra fields and
        // truncated bodies never match the explicit declaration.
        let valid = format!(
            "{}{}{}{}{delimiter}--\r\n",
            part("identity", "person"),
            part("operation", "sign-in"),
            part("csrf", "current"),
            part("empty", ""),
        );
        let rejects = [
            valid.replace(
                &part("identity", "person"),
                &format!("{delimiter}\r\nContent-Disposition: form-data; name=\"identity\"; filename=\"x\"\r\n\r\nperson\r\n"),
            ),
            valid.replace(
                &part("identity", "person"),
                &format!("{delimiter}\r\nContent-Disposition: form-data; name=\"identity\"\r\nContent-Type: text/plain\r\n\r\nperson\r\n"),
            ),
            valid.replace(
                &part("identity", "person"),
                &format!("{}{}", part("identity", "person"), part("identity", "person")),
            ),
            valid.replace(&part("identity", "person"), ""),
            valid.replace(
                &part("operation", "sign-in"),
                &format!("{}{}", part("operation", "sign-in"), part("extra", "x")),
            ),
            valid.trim_end_matches(&format!("{delimiter}--\r\n")).to_string(),
        ];
        for body in rejects {
            assert!(
                permit
                    .authorized("/app/login", Some(&content_type), Some(&body))
                    .is_err(),
                "multipart mismatch was accepted"
            );
        }
        assert!(
            permission("multipart")
                .authorize("/app/login", Some("application/json"), Some("{}"))
                .is_err()
        );
        let with_body: Permit = serde_json::from_value(serde_json::json!({
            "path":"/app/login","encoding":"multipart",
            "fields":{"identity":null},"body":{"identity":null}
        }))
        .unwrap();
        assert!(with_body.validate("/app").is_err());
    }

    #[test]
    fn form_permission_uses_current_values_and_pins_fixed_fields() {
        let permit = permission("form");
        permit.validate("/app").unwrap();
        let body = permit.authorize("/app/login", Some("application/x-www-form-urlencoded; charset=UTF-8"),
            Some("identity=person%2Btest%40example.invalid&operation=sign-in&csrf=current%2Fvalue&empty=")).unwrap();
        assert_eq!(
            body,
            "csrf=current%2Fvalue&empty=&identity=person%2Btest%40example.invalid&operation=sign-in"
        );
        let next = permit.authorize(
            "/app/login",
            Some(permit.encoding.content_type()),
            Some("identity=person&operation=sign-in&csrf=rotated&empty="),
        );
        assert!(next.is_ok());
        assert!(permit.validate("/application").is_err());
    }
    #[test]
    fn json_permission_canonicalizes_only_flat_unambiguous_strings() {
        let permit = permission("json");
        let body = permit
            .authorize(
                "/app/login",
                Some("APPLICATION/JSON; charset=\"utf-8\""),
                Some(r#"{"operation":"sign-in","identity":"person","empty":"","csrf":"current"}"#),
            )
            .unwrap();
        assert_eq!(
            body,
            r#"{"csrf":"current","empty":"","identity":"person","operation":"sign-in"}"#
        );
        for body in [
            r#"{"operation":"sign-in","identity":"person","empty":"","csrf":"a","csrf":"b"}"#,
            r#"{"operation":"sign-in","identity":"person","empty":"","csrf":null}"#,
            r#"{"operation":"sign-in","identity":"person","empty":"","csrf":42}"#,
            r#"{"operation":"sign-in","identity":"person","empty":"","csrf":true}"#,
            r#"{"operation":"sign-in","identity":"person","empty":"","csrf":{"value":"x"}}"#,
            r#"{"operation":"sign-in","identity":"person","empty":"","csrf":["x"]}"#,
            r#"{"operation":"sign-in","identity":"person","empty":"","csrf":"x"} {}"#,
            "[]",
            "null",
            "{",
        ] {
            assert!(
                permit
                    .authorize("/app/login", Some("application/json"), Some(body))
                    .is_err()
            );
        }
    }
    #[test]
    fn permission_rejects_unknown_missing_duplicate_or_malformed_fields() {
        let permit = permission("form");
        for body in [
            "identity=a&operation=sign-out&csrf=b&empty=",
            "identity=a&operation=sign-in&csrf=b",
            "identity=a&operation=sign-in&csrf=b&empty=&extra=c",
            "identity=a&operation=sign-in&csrf=b&empty=&%63srf=c",
            "identity=a&operation=sign-in&csrf=b&empty=&",
            "identity=a&operation=sign-in&csrf=b&empty",
            "identity=a&operation=sign-in&csrf=%&empty=",
            "identity=a&operation=sign-in&csrf=%F&empty=",
            "identity=a&operation=sign-in&csrf=%GG&empty=",
            "identity=a&operation=sign-in&csrf=%FF&empty=",
            "identity=a&operation=sign-in&csrf=%00&empty=",
            "identity=a&operation=sign-in&csrf=%0D%0A&empty=",
        ] {
            assert!(
                permit
                    .authorize(
                        "/app/login",
                        Some(permit.encoding.content_type()),
                        Some(body)
                    )
                    .is_err()
            );
        }
    }
    #[test]
    fn permission_rejects_wrong_path_encoding_ambiguous_metadata_and_oversized_bodies() {
        let permit = permission("form");
        let body = "identity=a&operation=sign-in&csrf=b&empty=";
        for path in [
            "/app/login?continue=1",
            "/app/login/",
            "/other",
            "https://other.invalid/app/login",
        ] {
            assert!(
                permit
                    .authorize(path, Some(permit.encoding.content_type()), Some(body))
                    .is_err()
            );
        }
        for content_type in [
            None,
            Some(""),
            Some("application/json"),
            Some("multipart/form-data"),
            Some("application/x-www-form-urlencoded,application/json"),
            Some("application/x-www-form-urlencoded; charset=latin1"),
            Some("application/x-www-form-urlencoded; charset=utf-8; charset=utf-8"),
            Some("application/x-www-form-urlencoded; boundary=x"),
            Some("application/x-www-form-urlencoded\r\n"),
        ] {
            assert!(
                permit
                    .authorize("/app/login", content_type, Some(body))
                    .is_err()
            );
        }
        for body in [None, Some(""), Some(&"a".repeat(MAX_BODY + 1))] {
            assert!(
                permit
                    .authorize("/app/login", Some(permit.encoding.content_type()), body)
                    .is_err()
            );
        }
        let oversized_canonical = format!(
            "identity={}&operation=sign-in&csrf=b&empty=",
            "é".repeat(1500)
        );
        assert!(oversized_canonical.len() < MAX_BODY);
        assert!(
            permit
                .authorize(
                    "/app/login",
                    Some(permit.encoding.content_type()),
                    Some(&oversized_canonical)
                )
                .is_err()
        );
    }
    #[test]
    fn permission_schema_rejects_duplicates_and_invalid_definitions() {
        assert!(serde_json::from_str::<Permit>(r#"{"path":"/app/login","encoding":"form","fields":{"identity":null,"identity":"fixed"}}"#).is_err());
        assert!(serde_json::from_str::<Permit>(r#"{"path":"/app/login","encoding":"form","fields":{"identity":null},"unexpected":true}"#).is_err());
        for (key, value) in [
            ("", None),
            ("control\n", None),
            ("identity", Some("control\0")),
        ] {
            let mut permit = permission("form");
            permit
                .fields
                .as_mut()
                .unwrap()
                .insert(key.into(), value.map(str::to_owned));
            assert!(permit.validate("/app").is_err());
        }
        let mut permit = permission("form");
        permit.fields.as_mut().unwrap().clear();
        assert!(permit.validate("/app").is_err());
        permit.fields = Some(
            (0..=MAX_FIELDS)
                .map(|index| (format!("field{index}"), None))
                .collect(),
        );
        assert!(permit.validate("/app").is_err());
        let mut permit = permission("form");
        permit.path = "/app/../login".into();
        assert!(permit.validate("/app").is_err());
    }

    #[test]
    fn permission_preserves_form_value_semantics_and_honors_exact_body_bound() {
        let mut permit = permission("form");
        permit.fields = Some(BTreeMap::from([("identity".into(), None)]));
        assert_eq!(
            permit
                .authorize(
                    "/app/login",
                    Some(permit.encoding.content_type()),
                    Some("identity=hello+world%2B%3D%26%C3%A9")
                )
                .unwrap(),
            "identity=hello+world%2B%3D%26%C3%A9"
        );
        let body = format!("identity={}", "a".repeat(MAX_BODY - "identity=".len()));
        assert_eq!(body.len(), MAX_BODY);
        assert_eq!(
            permit
                .authorize(
                    "/app/login",
                    Some(permit.encoding.content_type()),
                    Some(&body)
                )
                .unwrap()
                .len(),
            MAX_BODY
        );
        assert!(
            permit
                .authorize(
                    "/app/login",
                    Some(permit.encoding.content_type()),
                    Some(&(body + "a"))
                )
                .is_err()
        );
    }

    fn body_permission() -> Permit {
        serde_json::from_value(serde_json::json!({
            "path":"/app/login", "encoding":"json",
            "body":{"username":null,"password":null,"profile":{"locale":"en"},"roles":[]}
        }))
        .unwrap()
    }

    #[test]
    fn declared_body_accepts_and_canonicalizes_nested_objects_and_arrays() {
        let permit = body_permission();
        permit.validate("/app").unwrap();
        assert_eq!(
            permit
                .authorize(
                    "/app/login",
                    Some("application/json"),
                    Some(r#"{"username":"person","password":"secret","profile":{"locale":"en"},"roles":[]}"#)
                )
                .unwrap(),
            r#"{"password":"secret","profile":{"locale":"en"},"roles":[],"username":"person"}"#
        );
        for body in [
            r#"{"username":"person","password":"secret","profile":{"locale":"tr"},"roles":[]}"#,
            r#"{"username":"person","password":null,"profile":{"locale":"en"},"roles":[]}"#,
            r#"{"username":"person","password":"secret","profile":{"locale":"en"},"roles":[]} {}"#,
            "[]",
            "null",
            "{",
        ] {
            assert!(
                permit
                    .authorize("/app/login", Some("application/json"), Some(body))
                    .is_err()
            );
        }
        let arrays = serde_json::from_value::<Permit>(serde_json::json!({
            "path":"/app/login", "encoding":"json",
            "body":{"user":null,"roles":[null,"admin"],"profile":{"locale":"en"}}
        }))
        .unwrap();
        assert_eq!(
            arrays
                .authorize(
                    "/app/login",
                    Some("application/json"),
                    Some(
                        r#"{"user":"person","roles":["viewer","admin"],"profile":{"locale":"en"}}"#
                    )
                )
                .unwrap(),
            r#"{"profile":{"locale":"en"},"roles":["viewer","admin"],"user":"person"}"#
        );
    }

    #[test]
    fn declared_body_rejects_extra_missing_and_changed_shapes() {
        let permit = body_permission();
        for body in [
            // Extra key.
            r#"{"username":"person","password":"secret","profile":{"locale":"en","extra":"x"},"roles":[]}"#,
            // Missing key.
            r#"{"username":"person","profile":{"locale":"en"},"roles":[]}"#,
            // Leaf type changes: number, boolean, object and array where a string is required.
            r#"{"username":42,"password":"secret","profile":{"locale":"en"},"roles":[]}"#,
            r#"{"username":true,"password":"secret","profile":{"locale":"en"},"roles":[]}"#,
            r#"{"username":{"value":"person"},"password":"secret","profile":{"locale":"en"},"roles":[]}"#,
            r#"{"username":["person"],"password":"secret","profile":{"locale":"en"},"roles":[]}"#,
            // Container type changes.
            r#"{"username":"person","password":"secret","profile":"en","roles":[]}"#,
            r#"{"username":"person","password":"secret","profile":{"locale":"en"},"roles":"admin"}"#,
        ] {
            assert!(
                permit
                    .authorize("/app/login", Some("application/json"), Some(body))
                    .is_err(),
                "accepted {body}"
            );
        }
        let arrays = serde_json::from_value::<Permit>(serde_json::json!({
            "path":"/app/login", "encoding":"json",
            "body":{"user":null,"roles":[null,"admin"]}
        }))
        .unwrap();
        for body in [
            r#"{"user":"person","roles":["admin"]}"#,
            r#"{"user":"person","roles":["viewer","admin","extra"]}"#,
            r#"{"user":"person","roles":["viewer","viewer"]}"#,
        ] {
            assert!(
                arrays
                    .authorize("/app/login", Some("application/json"), Some(body))
                    .is_err(),
                "accepted {body}"
            );
        }
    }

    #[test]
    fn declared_body_requires_exactly_one_declaration_and_json_encoding() {
        for value in [
            serde_json::json!({
                "path":"/app/login", "encoding":"json",
                "fields":{"username":null}, "body":{"username":null}
            }),
            serde_json::json!({"path":"/app/login", "encoding":"json"}),
            serde_json::json!({"path":"/app/login", "encoding":"form", "body":{"username":null}}),
            serde_json::json!({"path":"/app/login", "encoding":"json", "fields":{}}),
            serde_json::json!({"path":"/app/login", "encoding":"json", "body":{}}),
            serde_json::json!({"path":"/app/login", "encoding":"json", "body":{"empty":[]}}),
        ] {
            let permit: Permit = serde_json::from_value(value).unwrap();
            assert!(permit.validate("/app").is_err());
            assert!(
                permit
                    .authorize(
                        "/app/login",
                        Some(permit.encoding.content_type()),
                        Some(r#"{"username":"person"}"#)
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn declared_body_schema_rejects_unrepresentable_values_and_bounds() {
        for body in [
            serde_json::json!({"path":"/app/login","encoding":"json","body":{"username":42}}),
            serde_json::json!({"path":"/app/login","encoding":"json","body":{"username":true}}),
            serde_json::json!({"path":"/app/login","encoding":"json","body":{"username":1.5}}),
            serde_json::json!({"path":"/app/login","encoding":"json","body":{"items":[null,42]}}),
        ] {
            assert!(serde_json::from_value::<Permit>(body).is_err());
        }
        assert!(
            serde_json::from_str::<Permit>(
                r#"{"path":"/app/login","encoding":"json","body":{"a":null,"a":"fixed"}}"#
            )
            .is_err()
        );
        // An explicit null declaration is ambiguous rather than absent.
        assert!(
            serde_json::from_str::<Permit>(
                r#"{"path":"/app/login","encoding":"json","fields":null,"body":{"a":null}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<Permit>(
                r#"{"path":"/app/login","encoding":"json","body":null}"#
            )
            .is_err()
        );
        let too_many = (0..=MAX_LEAVES)
            .map(|index| (format!("field{index}"), serde_json::Value::Null))
            .collect::<serde_json::Map<_, _>>();
        assert!(
            serde_json::from_value::<Permit>(serde_json::json!({
                "path":"/app/login","encoding":"json","body":too_many
            }))
            .is_err()
        );
        let too_deep = format!(
            r#"{{"path":"/app/login","encoding":"json","body":{}null{}}}"#,
            "[".repeat(MAX_DEPTH + 1),
            "]".repeat(MAX_DEPTH + 1)
        );
        assert!(serde_json::from_str::<Permit>(&too_deep).is_err());
        // Submitted bodies stay inside the same byte bound as flat permits.
        let permit = body_permission();
        let oversized = format!(
            r#"{{"username":"{}","password":"secret","profile":{{"locale":"en"}},"roles":[]}}"#,
            "a".repeat(MAX_BODY)
        );
        assert!(
            permit
                .authorize("/app/login", Some("application/json"), Some(&oversized))
                .is_err()
        );
    }
}

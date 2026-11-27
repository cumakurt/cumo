// SPDX-License-Identifier: AGPL-3.0-only
//! Local build-output review. Parse keys in memory and discard all key material.
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
};

const LIMIT: usize = 8 * 1024 * 1024;
const LABELS: [&str; 4] = [
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
];

fn contains_key(text: &str, attempts: &mut usize) -> Result<bool, String> {
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        rest = &rest[start + "-----BEGIN ".len()..];
        let Some(label) = LABELS.iter().find(|label| {
            rest.strip_prefix(**label)
                .is_some_and(|s| s.starts_with("-----"))
        }) else {
            continue;
        };
        let end = format!("-----END {label}-----");
        let next = rest.find("-----BEGIN ").unwrap_or(rest.len());
        let window = rest.get(..next).unwrap_or_default();
        let Some(at) = window.find(&end) else {
            continue;
        };
        if at > 16_384 {
            continue;
        }
        if *attempts == 32 {
            return Err("Private-key parse limit reached; artifact review incomplete".into());
        }
        *attempts += 1;
        let pem = format!("-----BEGIN {}", &window[..at + end.len()])
            .replace("\\r", "")
            .replace("\\n", "\n");
        let mut child = Command::new("openssl")
            .args(["pkey", "-noout", "-passin", "pass:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "OpenSSL is required to validate a candidate key")?;
        let written = child
            .stdin
            .take()
            .ok_or("Missing OpenSSL input")?
            .write_all(pem.as_bytes());
        let status = child.wait().map_err(|_| "OpenSSL did not finish")?;
        if status.success() {
            written.map_err(|_| "Unable to supply complete key to OpenSSL")?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn json_key(value: &Value, attempts: &mut usize) -> Result<bool, String> {
    match value {
        Value::String(text) => contains_key(text, attempts),
        Value::Array(items) => {
            for child in items {
                if json_key(child, attempts)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Object(items) => {
            for child in items.values() {
                if json_key(child, attempts)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

pub fn inspect(path: &Path) -> Result<Value, String> {
    let mut body = String::new();
    let file = File::open(path).map_err(|_| "Cannot open build artifact")?;
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= LIMIT as u64)
    {
        return Err("Expected a regular build artifact of at most 8 MiB".into());
    }
    file.take((LIMIT + 1) as u64)
        .read_to_string(&mut body)
        .map_err(|_| "Expected a UTF-8 build artifact")?;
    if body.len() > LIMIT {
        return Err("Build artifact exceeds 8 MiB".into());
    }
    let mut attempts = 0;
    let location = match path.extension().and_then(|s| s.to_str()) {
        Some("map") => {
            let map: Value = serde_json::from_str(&body).map_err(|_| "Invalid source map JSON")?;
            if map["version"] != 3 || map.get("sections").is_some() {
                return Err("Expected a flat v3 source map".into());
            }
            let mut location = None;
            if let Some(sources) = map.get("sourcesContent").filter(|v| !v.is_null()) {
                for (i, source) in sources
                    .as_array()
                    .ok_or("Invalid sourcesContent")?
                    .iter()
                    .enumerate()
                {
                    if source.is_null() {
                        continue;
                    }
                    if contains_key(
                        source.as_str().ok_or("Invalid embedded source")?,
                        &mut attempts,
                    )? {
                        location = Some(format!("sourcesContent[{i}]"));
                        break;
                    }
                }
            }
            location
        }
        Some("json") => {
            let value: Value = serde_json::from_str(&body).map_err(|_| "Invalid build JSON")?;
            json_key(&value, &mut attempts)?.then(|| "JSON string".into())
        }
        Some("js" | "mjs" | "cjs") => {
            contains_key(&body, &mut attempts)?.then(|| "JavaScript".into())
        }
        _ => return Err("Select a .map, .json, .js, .mjs or .cjs build artifact".into()),
    };
    Ok(
        json!({"artifact":path,"rule":"embedded-private-key","matched":location.is_some(),"reviewed_build_sha256":location.as_ref().map(|_|crate::operations::hash(body.as_bytes())),"location":location}),
    )
}

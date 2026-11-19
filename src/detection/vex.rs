// SPDX-License-Identifier: AGPL-3.0-only
//! Review publisher assertions against exact package IDs in stored evidence.
use crate::fingerprint::PackageEvidence;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = 1024 * 1024;
const CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";
const MAX_DOCS: usize = 32;
const MAX_STATEMENTS: usize = 512;
const MAX_ASSERTIONS: usize = 2048;
const MAX_ROWS: usize = 100;
const MAX_SOURCES: usize = 8;
const MAX_LIBRARY_EVIDENCE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Affected,
    Fixed,
    NotAffected,
    UnderInvestigation,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct Assertion {
    package_id: String,
    cve: String,
    status: Status,
    rationale: String,
    timestamp: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    id: String,
    author: String,
    timestamp: String,
    version: u64,
    digest: String,
    reviewed_at: u64,
    assertions: Vec<Assertion>,
}

fn bounded(value: &str, limit: usize) -> bool {
    !value.trim().is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
}

fn is_cve(value: &str) -> bool {
    let Some((year, number)) = value.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
        return false;
    };
    year.len() == 4
        && (4..=16).contains(&number.len())
        && year
            .bytes()
            .chain(number.bytes())
            .all(|byte| byte.is_ascii_digit())
}

/// This is an exact-identifier subset. Neither ranges nor unversioned IDs can match.
/// Byte-identical matches keep qualifiers and subpaths as part of the identity.
pub fn valid_package_id(id: &str) -> bool {
    if id.len() > 1024 || !id.is_ascii() {
        return false;
    }
    let Some((kind, remainder)) = id.strip_prefix("pkg:").and_then(|s| s.split_once('/')) else {
        return false;
    };
    let bare = remainder.split(['?', '#']).next().unwrap_or("");
    let Some((name, version)) = bare.split_once('@') else {
        return false;
    };
    if kind.is_empty()
        || !kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        || name
            .split('/')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
        || version.is_empty()
        || version.contains(['@', '/'])
        || remainder.ends_with(['?', '#'])
        || remainder.matches('?').count() > 1
        || remainder.matches('#').count() > 1
    {
        return false;
    }
    let mut bytes = remainder.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let pair = (bytes.next(), bytes.next());
            let hex = |n: u8| (n as char).to_digit(16);
            if !matches!(pair, (Some(hi), Some(lo)) if hex(hi).zip(hex(lo)).is_some_and(|(hi, lo)| {
                let decoded = (hi * 16 + lo) as u8;
                !decoded.is_ascii_control() && decoded != b'*'
            })) {
                return false;
            }
        } else if !byte.is_ascii_alphanumeric()
            && !matches!(
                byte,
                b'.' | b'-' | b'_' | b'~' | b'+' | b':' | b'/' | b'@' | b'?' | b'=' | b'&' | b'#'
            )
        {
            return false;
        }
    }
    true
}

fn package_id(product: &Value) -> Option<&str> {
    // Hash-qualified statements need artifact hash evidence in addition to a PURL.
    if product
        .get("hashes")
        .is_some_and(|hashes| !hashes.as_object().is_some_and(|h| h.is_empty()))
    {
        return None;
    }
    let id = product["@id"].as_str().filter(|s| s.starts_with("pkg:"));
    let alternate = product.get("identifiers").and_then(|ids| ids.get("purl"));
    if let Some(alternate) = alternate {
        let alternate = alternate.as_str()?;
        if id.is_some_and(|id| id != alternate) {
            return None;
        }
        return valid_package_id(alternate).then_some(alternate);
    }
    id.filter(|id| valid_package_id(id))
}

pub struct Import {
    pub reviewed: bool,
    pub document: Value,
}

pub fn decode_import(body: &[u8]) -> Result<Import, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        reviewed: bool,
        document: String,
    }
    if body.len() > MAX_BYTES * 2 + 1024 {
        return Err("OpenVEX import request exceeds its size limit".into());
    }
    let input: Request =
        serde_json::from_slice(body).map_err(|_| "Invalid OpenVEX import request")?;
    let document =
        crate::native_metadata::json_with_limit::<512>(input.document.as_bytes(), MAX_BYTES)
            .map_err(|_| "Invalid, ambiguous or oversized OpenVEX JSON")?;
    Ok(Import {
        reviewed: input.reviewed,
        document,
    })
}

fn metadata<'a>(value: &'a Value, key: &str, max: usize) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .filter(|s| bounded(s, max))
        .ok_or_else(|| format!("Missing or invalid OpenVEX {key}"))
}

fn rationale(value: &Value, status: Status) -> Result<String, String> {
    let mut parts = Vec::new();
    for key in [
        "justification",
        "impact_statement",
        "action_statement",
        "status_notes",
    ] {
        if let Some(text) = value.get(key) {
            let text = text.as_str().ok_or("Invalid OpenVEX rationale")?.trim();
            if text.is_empty() {
                continue;
            }
            if !bounded(text, 2000) {
                return Err("Invalid or oversized OpenVEX rationale".into());
            }
            parts.push(text);
        }
    }
    if status == Status::NotAffected
        && !["justification", "impact_statement"]
            .iter()
            .any(|key| value[key].as_str().is_some_and(|s| !s.trim().is_empty()))
    {
        return Err("OpenVEX not_affected requires a justification or impact statement".into());
    }
    let rationale = parts.join(" · ");
    if rationale.len() > 4000 {
        return Err("OpenVEX combined rationale exceeds 4000 bytes".into());
    }
    Ok(rationale)
}

pub fn parse(input: Import, reviewed_at: u64) -> Result<(Document, usize), String> {
    if !input.reviewed {
        return Err("Confirm that the advisory source was reviewed before import".into());
    }
    let value = input.document;
    if value["@context"].as_str() != Some(CONTEXT) {
        return Err("OpenVEX v0.2.0 is required".into());
    }
    let id = metadata(&value, "@id", 512)?.to_owned();
    let author = metadata(&value, "author", 256)?.to_owned();
    let timestamp = metadata(&value, "timestamp", 80)?.to_owned();
    let version = value["version"]
        .as_u64()
        .filter(|v| (1..=u32::MAX as u64).contains(v))
        .ok_or("OpenVEX requires a positive document version")?;
    let statements = value["statements"]
        .as_array()
        .filter(|s| !s.is_empty() && s.len() <= MAX_STATEMENTS)
        .ok_or("OpenVEX requires 1–512 statements")?;
    let mut assertions = BTreeSet::new();
    let mut skipped = 0;
    for statement in statements {
        let cve = statement["vulnerability"]["name"]
            .as_str()
            .filter(|name| is_cve(name));
        let Some(cve) = cve else {
            skipped += 1;
            continue;
        };
        let status: Status = serde_json::from_value(statement["status"].clone())
            .map_err(|_| "Invalid OpenVEX status")?;
        let rationale = rationale(statement, status)?;
        let stamp = if statement.get("timestamp").is_some() {
            metadata(statement, "timestamp", 80)?
        } else {
            &timestamp
        };
        let products = statement["products"]
            .as_array()
            .filter(|products| !products.is_empty() && products.len() <= 256)
            .ok_or("OpenVEX requires 1–256 products for each supported statement")?;
        for product in products {
            let Some(package_id) = package_id(product) else {
                skipped += 1;
                continue;
            };
            assertions.insert(Assertion {
                package_id: package_id.into(),
                cve: cve.into(),
                status,
                rationale: rationale.clone(),
                timestamp: stamp.into(),
            });
            if assertions.len() > MAX_ASSERTIONS {
                return Err("Too many exact OpenVEX assertions".into());
            }
        }
    }
    if assertions.is_empty() {
        return Err("OpenVEX has no supported exact versioned package and CVE assertions".into());
    }
    let digest = crate::operations::hash(&serde_json::to_vec(&value).map_err(|e| e.to_string())?);
    Ok((
        Document {
            id,
            author,
            timestamp,
            version,
            digest,
            reviewed_at,
            assertions: assertions.into_iter().collect(),
        },
        skipped,
    ))
}

pub fn validate(documents: &[Document]) -> Result<(), String> {
    let mut ids = BTreeSet::new();
    if documents.len() > MAX_DOCS
        || documents.iter().map(|d| d.assertions.len()).sum::<usize>() > MAX_ASSERTIONS
        || documents
            .iter()
            .flat_map(|d| &d.assertions)
            .map(|a| a.package_id.len() + a.cve.len() + a.rationale.len() + a.timestamp.len())
            .sum::<usize>()
            > MAX_LIBRARY_EVIDENCE_BYTES
        || documents.iter().any(|d| {
            !ids.insert(&d.id)
                || !bounded(&d.id, 512)
                || !bounded(&d.author, 256)
                || !bounded(&d.timestamp, 80)
                || !(1..=u32::MAX as u64).contains(&d.version)
                || d.digest.len() != 64
                || !d.digest.bytes().all(|b| b.is_ascii_hexdigit())
                || d.reviewed_at == 0
                || d.assertions.is_empty()
                || d.assertions.iter().any(|a| {
                    !valid_package_id(&a.package_id)
                        || !is_cve(&a.cve)
                        || !bounded(&a.timestamp, 80)
                        || (a.rationale.is_empty() && a.status == Status::NotAffected)
                        || (!a.rationale.is_empty() && !bounded(&a.rationale, 4000))
                })
        })
    {
        return Err("Invalid or oversized reviewed OpenVEX library".into());
    }
    Ok(())
}

#[derive(Serialize)]
pub struct Summary<'a> {
    id: &'a str,
    author: &'a str,
    timestamp: &'a str,
    version: u64,
    digest: &'a str,
    reviewed_at: u64,
    assertions: usize,
}

impl Document {
    pub fn summary(&self) -> Summary<'_> {
        Summary {
            id: &self.id,
            author: &self.author,
            timestamp: &self.timestamp,
            version: self.version,
            digest: &self.digest,
            reviewed_at: self.reviewed_at,
            assertions: self.assertions.len(),
        }
    }
}

pub fn insert(documents: &mut Vec<Document>, document: Document) -> Result<Summary<'_>, String> {
    if let Some(index) = documents.iter().position(|d| d.id == document.id) {
        let old = &documents[index];
        if old.digest == document.digest {
            return Ok(documents[index].summary());
        }
        if old.author != document.author || old.version >= document.version {
            return Err(
                "Use a newer version from the same advisory author or remove the existing document"
                    .into(),
            );
        }
        let mut next = documents.clone();
        next[index] = document;
        validate(&next)?;
        *documents = next;
        return Ok(documents[index].summary());
    }
    let mut next = documents.clone();
    next.push(document);
    validate(&next)?;
    *documents = next;
    Ok(documents.last().unwrap().summary())
}

pub fn remove(documents: &mut Vec<Document>, id: &str, digest: &str) -> Result<(), String> {
    let index = documents
        .iter()
        .position(|d| d.id == id && d.digest == digest)
        .ok_or("The reviewed OpenVEX document changed; refresh the list before removing it")?;
    documents.remove(index);
    Ok(())
}

#[derive(Serialize)]
pub struct Source<'a> {
    document_id: &'a str,
    author: &'a str,
    document_version: u64,
    timestamp: &'a str,
    status: Status,
    rationale: &'a str,
}

#[derive(Serialize)]
pub struct AssessmentRow<'a> {
    package_id: &'a str,
    cve: &'a str,
    // Null when reviewed assertions for the same exact identity disagree.
    status: Option<Status>,
    conflict: bool,
    source_count: usize,
    sources: Vec<Source<'a>>,
}

#[derive(Serialize)]
pub struct Assessment<'a> {
    pub rows: Vec<AssessmentRow<'a>>,
    pub total: usize,
    pub conflicts: usize,
    pub exact_inventory_ids: usize,
    pub truncated: bool,
}

pub fn assess<'a>(
    documents: &'a [Document],
    inventory: &[PackageEvidence],
    cve: Option<&str>,
) -> Assessment<'a> {
    let ids: BTreeSet<_> = inventory
        .iter()
        .filter_map(|p| p.purl.as_deref())
        .filter(|id| valid_package_id(id))
        .collect();
    let mut grouped: BTreeMap<_, (BTreeSet<Status>, Vec<_>, usize)> = BTreeMap::new();
    for document in documents {
        for assertion in &document.assertions {
            if cve.is_some_and(|cve| cve != assertion.cve)
                || !ids.contains(assertion.package_id.as_str())
            {
                continue;
            }
            let (statuses, sources, source_count) = grouped
                .entry((assertion.package_id.as_str(), assertion.cve.as_str()))
                .or_default();
            statuses.insert(assertion.status);
            *source_count += 1;
            if sources.len() < MAX_SOURCES {
                sources.push(Source {
                    document_id: &document.id,
                    author: &document.author,
                    document_version: document.version,
                    timestamp: &assertion.timestamp,
                    status: assertion.status,
                    rationale: &assertion.rationale,
                });
            }
        }
    }
    let total = grouped.len();
    let conflicts = grouped
        .values()
        .filter(|(statuses, _, _)| statuses.len() > 1)
        .count();
    let rows = grouped
        .into_iter()
        .take(MAX_ROWS)
        .map(
            |((package_id, cve), (statuses, sources, source_count))| AssessmentRow {
                package_id,
                cve,
                status: (statuses.len() == 1).then(|| *statuses.first().unwrap()),
                conflict: statuses.len() > 1,
                sources,
                source_count,
            },
        )
        .collect();
    Assessment {
        rows,
        total,
        conflicts,
        exact_inventory_ids: ids.len(),
        truncated: total > MAX_ROWS,
    }
}

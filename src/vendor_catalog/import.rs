// SPDX-License-Identifier: AGPL-3.0-only
//! Rust importer for an operator-supplied vendor catalog directory.
//!
//! Reads `<dir>/Vulnerabilities.db` through [`super::sqlite`] and the exported
//! `*-acx.json` version-fingerprint tables, then produces the two embedded
//! documents consumed at runtime. No third-party tool or interpreter is used.

use super::{
    Application, CatalogDocument, FingerprintApp, FingerprintDocument, FingerprintNode,
    FingerprintPair, Source, VendorVulnerability, VersionList,
};
use crate::vendor_catalog::sqlite::{Database, Value, column};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const MAX_TITLE: usize = 240;
const MAX_FIX: usize = 240;
const MAX_CWE: usize = 200;
const MAX_VECTOR: usize = 140;
const MAX_CVES: usize = 8;
const MAX_NAME: usize = 120;
const MAX_PROBE_PATHS: usize = 8;

/// Explicit aliases where Cumo's observation name differs from the catalog's
/// display string. Only resolved when the key belongs to one application.
const COMMON_ALIASES: &[(&str, &[&str])] = &[
    ("apache", &["apache http server", "apache httpd", "httpd"]),
    (
        "iis",
        &[
            "microsoft iis",
            "microsoft-iis",
            "internet information services",
        ],
    ),
    ("tomcat", &["apache tomcat"]),
    ("nextjsreactframework", &["next.js", "nextjs", "next js"]),
    ("bootstrap.js", &["bootstrap"]),
    ("java servlet", &["jakarta servlet", "servlet"]),
    ("werkzeug", &["werkzeug wsgi"]),
    ("lighttpd", &["lighttpd"]),
    ("gunicorn", &["gunicorn"]),
];

fn norm(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn bounded(value: &str, limit: usize) -> String {
    value
        .replace('\0', " ")
        .trim()
        .chars()
        .take(limit)
        .collect()
}

fn text(row: &[Value], index: Option<usize>) -> String {
    index
        .and_then(|index| row.get(index))
        .and_then(Value::text)
        .unwrap_or_default()
        .to_owned()
}

fn integer(row: &[Value], index: Option<usize>) -> Option<i64> {
    index
        .and_then(|index| row.get(index))
        .and_then(Value::integer)
}

fn sha256_hex(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("Read {}: {error}", path.display()))?;
    Ok(crate::digest::sha256(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn cves_from(refers: &str) -> Vec<String> {
    let upper = refers.to_ascii_uppercase();
    let mut found = Vec::new();
    let mut at = 0usize;
    while let Some(offset) = upper[at..].find("CVE-") {
        let start = at + offset;
        at = start + 4;
        let rest = &upper[start + 4..];
        let mut cursor = 0usize;
        while rest.as_bytes().get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        if cursor != 4 || rest.as_bytes().get(cursor) != Some(&b'-') {
            continue;
        }
        cursor += 1;
        let digest_start = cursor;
        while rest.as_bytes().get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        let digits = cursor - digest_start;
        if !(4..=7).contains(&digits) {
            continue;
        }
        // Only accept a token that ends at a non-identifier boundary.
        if rest
            .as_bytes()
            .get(cursor)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_')
        {
            continue;
        }
        let candidate = bounded(&upper[start..start + 4 + cursor], 20);
        if !found.iter().any(|value| value == &candidate) {
            found.push(candidate);
        }
        if found.len() >= MAX_CVES {
            break;
        }
    }
    found
}

#[cfg(test)]
pub fn cves_from_for_test(value: &str) -> Vec<String> {
    cves_from(value)
}

struct Interner {
    values: Vec<String>,
    index: BTreeMap<String, usize>,
}
impl Interner {
    fn new() -> Self {
        Self {
            values: Vec::new(),
            index: BTreeMap::new(),
        }
    }
    fn intern(&mut self, value: &str) -> Option<usize> {
        if value.is_empty() {
            return None;
        }
        if let Some(index) = self.index.get(value) {
            return Some(*index);
        }
        let index = self.values.len();
        self.values.push(value.to_owned());
        self.index.insert(value.to_owned(), index);
        Some(index)
    }
}

fn table_columns(
    database: &Database,
    name: &str,
    required: &[&str],
) -> Result<Vec<Option<usize>>, String> {
    let table = database
        .table(name)
        .ok_or_else(|| format!("Vendor catalog is missing the {name} table"))?;
    let mut indices = Vec::with_capacity(required.len());
    for field in required {
        match column(table, field) {
            Some(index) => indices.push(Some(index)),
            None => {
                return Err(format!("Vendor catalog table {name} has no {field} column"));
            }
        }
    }
    Ok(indices)
}

/// Build both documents in memory. Deterministic for a fixed input directory.
pub fn build(directory: &Path) -> Result<(CatalogDocument, FingerprintDocument), String> {
    let db_path = directory.join("Vulnerabilities.db");
    if !db_path.exists() {
        return Err(format!("Missing {}", db_path.display()));
    }
    let database = Database::open(&db_path)?;

    let application_columns = table_columns(
        &database,
        "Applications",
        &["ID", "Name", "DisplayName", "Type", "OfficialSite"],
    )?;
    let version_columns =
        table_columns(&database, "Versions", &["Application", "Ordinal", "Name"])?;
    let vulnerability_columns = table_columns(
        &database,
        "Vulnerabilities",
        &[
            "ID",
            "Application",
            "Title",
            "Severity",
            "CVSS",
            "CVSSv3",
            "CWEIDs",
            "Refers",
            "Fix",
            "FromVersion",
            "ToVersion",
        ],
    )?;

    let mut applications = Vec::new();
    let mut application_ids = BTreeSet::new();
    for row in database.rows(
        database
            .table("Applications")
            .ok_or("Applications table unavailable")?,
    )? {
        let Some(id) = integer(&row, application_columns[0]) else {
            continue;
        };
        let name = bounded(&text(&row, application_columns[1]), MAX_NAME);
        let display = bounded(&text(&row, application_columns[2]), 180);
        if id <= 0 || name.is_empty() || !application_ids.insert(id) {
            continue;
        }
        applications.push(Application {
            id,
            name: name.clone(),
            display_name: if display.is_empty() { name } else { display },
            kind: bounded(&text(&row, application_columns[3]), MAX_NAME),
            site: bounded(&text(&row, application_columns[4]), 240),
            aliases: Vec::new(),
        });
    }
    if applications.is_empty() {
        return Err("Vendor catalog has no applications".into());
    }

    // Resolve alias keys; only keys owned by exactly one application are kept.
    //
    // The legacy `Name` column is kept only for non-plugin rows. WordPress
    // plugin and theme rows sometimes store a short internal slug (a plugin
    // stored as `ghost`) that would otherwise match an unrelated product Cumo
    // observes by that word. Those rows keep their full display name instead.
    let plugin_type = |kind: &str| {
        let kind = kind.to_ascii_lowercase();
        kind.contains("wordpress plugin") || kind.contains("wordpress theme")
    };
    let mut owners: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    let mut keys_by_app: BTreeMap<i64, BTreeSet<String>> = BTreeMap::new();
    for application in &applications {
        let mut keys = BTreeSet::from([norm(&application.display_name)]);
        if !plugin_type(&application.kind) {
            keys.insert(norm(&application.name));
        }
        for (owner, aliases) in COMMON_ALIASES {
            let owner = *owner;
            if norm(&application.name) == owner || norm(&application.display_name) == owner {
                for alias in *aliases {
                    keys.insert(norm(alias));
                }
            }
        }
        keys.remove("");
        for key in &keys {
            owners
                .entry(key.clone())
                .or_default()
                .insert(application.id);
        }
        keys_by_app.insert(application.id, keys);
    }
    for application in &mut applications {
        let keys = keys_by_app.remove(&application.id).unwrap_or_default();
        application.aliases = keys
            .into_iter()
            .filter(|key| owners.get(key).is_some_and(|ids| ids.len() == 1))
            .collect();
    }

    let mut version_lists: BTreeMap<i64, Vec<(i64, String)>> = BTreeMap::new();
    for row in database.rows(
        database
            .table("Versions")
            .ok_or("Versions table unavailable")?,
    )? {
        let (Some(app), Some(ordinal)) = (
            integer(&row, version_columns[0]),
            integer(&row, version_columns[1]),
        ) else {
            continue;
        };
        let name = bounded(&text(&row, version_columns[2]), 80);
        if app <= 0 || ordinal <= 0 || name.is_empty() || !application_ids.contains(&app) {
            continue;
        }
        version_lists.entry(app).or_default().push((ordinal, name));
    }
    let version_lists = version_lists
        .into_iter()
        .map(|(app, mut versions)| {
            versions.sort_by_key(|(ordinal, _)| *ordinal);
            VersionList { app, versions }
        })
        .collect::<Vec<_>>();

    let mut vectors = Interner::new();
    let mut cwes = Interner::new();
    let mut fixes = Interner::new();
    let mut vulnerabilities = Vec::new();
    let mut inverted = 0usize;
    for row in database.rows(
        database
            .table("Vulnerabilities")
            .ok_or("Vulnerabilities table unavailable")?,
    )? {
        let (Some(id), Some(app), Some(severity), Some(from), Some(to)) = (
            integer(&row, vulnerability_columns[0]),
            integer(&row, vulnerability_columns[1]),
            integer(&row, vulnerability_columns[3]),
            integer(&row, vulnerability_columns[9]),
            integer(&row, vulnerability_columns[10]),
        ) else {
            continue;
        };
        if !application_ids.contains(&app) || id <= 0 {
            continue;
        }
        // Three stored rows have inverted bounds; they cannot describe a range.
        if from <= 0 || to <= 0 || from > to {
            inverted += 1;
            continue;
        }
        let title = bounded(&text(&row, vulnerability_columns[2]), MAX_TITLE);
        if title.is_empty() {
            continue;
        }
        let vector = bounded(&text(&row, vulnerability_columns[5]), MAX_VECTOR);
        let vector = if vector.is_empty() {
            bounded(&text(&row, vulnerability_columns[4]), MAX_VECTOR)
        } else {
            vector
        };
        let severity = severity.clamp(0, 5) as u8;
        vulnerabilities.push(VendorVulnerability {
            id,
            app,
            title,
            severity,
            vector: vectors.intern(&vector),
            cwe: cwes.intern(&bounded(&text(&row, vulnerability_columns[6]), MAX_CWE)),
            cves: cves_from(&text(&row, vulnerability_columns[7])),
            fix: fixes.intern(&bounded(&text(&row, vulnerability_columns[8]), MAX_FIX)),
            from_ordinal: from,
            to_ordinal: to,
        });
    }
    if vulnerabilities.is_empty() {
        return Err("Vendor catalog has no usable vulnerability ranges".into());
    }

    let database_sha256 = sha256_hex(&db_path)?;
    let catalog = CatalogDocument {
        schema: 1,
        source: Source {
            database: "Vulnerabilities.db".into(),
            database_sha256,
            database_bytes: std::fs::metadata(&db_path)
                .map_err(|error| format!("Read {}: {error}", db_path.display()))?
                .len(),
            applications: applications.len(),
            versions: version_lists.iter().map(|list| list.versions.len()).sum(),
            vulnerabilities: vulnerabilities.len(),
            paths: 0,
            notes: "Version bounds are vendor ordinals matched inclusively. A match is a version-based candidate, not an executed check.".into(),
        },
        applications,
        version_lists,
        vectors: vectors.values,
        cwes: cwes.values,
        fixes: fixes.values,
        vulnerabilities,
    };
    if inverted > 0 {
        eprintln!("Vendor import: skipped {inverted} vulnerability rows with inverted bounds");
    }
    let fingerprints = build_fingerprints(directory, &catalog)?;
    Ok((catalog, fingerprints))
}

fn safe_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 220
        && !path.contains('?')
        && !path.contains('#')
        && !path.contains("..")
        && !path.contains('\0')
        && path.bytes().all(|byte| (32..127).contains(&byte))
}

fn path_rank(path: &str, hash_count: usize) -> (std::cmp::Reverse<usize>, u8, u8, u8, usize) {
    let extension = path
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default();
    let static_penalty = u8::from(!matches!(
        extension.as_str(),
        "txt" | "js" | "css" | "xml" | "json" | "html"
    ));
    let image_penalty = u8::from(matches!(
        extension.as_str(),
        "png" | "gif" | "jpg" | "jpeg" | "ico" | "svg"
    ));
    let php_penalty = u8::from(extension == "php");
    (
        std::cmp::Reverse(hash_count),
        static_penalty,
        image_penalty,
        php_penalty,
        path.len(),
    )
}

fn build_fingerprints(
    directory: &Path,
    catalog: &CatalogDocument,
) -> Result<FingerprintDocument, String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(directory)
        .map_err(|error| format!("Read {}: {error}", directory.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with("-acx.json"))
        })
        .collect();
    files.sort();
    if files.is_empty() {
        return Err(format!(
            "No *-acx.json fingerprint tables found in {}",
            directory.display()
        ));
    }

    let mut owners: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    for application in &catalog.applications {
        for key in [norm(&application.name), norm(&application.display_name)] {
            if !key.is_empty() {
                owners.entry(key).or_default().insert(application.id);
            }
        }
    }
    let by_id = catalog
        .applications
        .iter()
        .map(|application| (application.id, application))
        .collect::<BTreeMap<_, _>>();

    let mut apps = Vec::new();
    let mut sources = Vec::new();
    let mut paths = 0usize;
    for file in files {
        let bytes =
            std::fs::read(&file).map_err(|error| format!("Read {}: {error}", file.display()))?;
        let document: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|error| format!("Invalid fingerprint table {}: {error}", file.display()))?;
        let Some(name) = document.get("Name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(nodes) = document
            .get("VersionNodes")
            .and_then(serde_json::Value::as_array)
        else {
            continue;
        };
        let base = name.strip_suffix("-acx").unwrap_or(name);
        let candidates = owners
            .get(&norm(base))
            .or_else(|| owners.get(&norm(&base.replace('-', " "))))
            .cloned()
            .unwrap_or_default();
        if candidates.len() != 1 {
            eprintln!(
                "Vendor import: skipping {} (no unambiguous catalog application for {base})",
                file.display()
            );
            continue;
        }
        let application = match candidates.iter().next().and_then(|id| by_id.get(id)) {
            Some(application) => *application,
            None => continue,
        };
        let mut fingerprints = Vec::new();
        let mut hash_counts: BTreeMap<String, usize> = BTreeMap::new();
        for node in nodes {
            let versions = node
                .get("Versions")
                .and_then(serde_json::Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(|value| bounded(value, 80))
                        .filter(|value| !value.is_empty())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let mut pairs = Vec::new();
            if let Some(entries) = node
                .get("PathHashPairs")
                .and_then(serde_json::Value::as_array)
            {
                for entry in entries {
                    let Some(path) = entry.get("Path").and_then(serde_json::Value::as_str) else {
                        continue;
                    };
                    let Some(hash) = entry.get("Hash").and_then(serde_json::Value::as_str) else {
                        continue;
                    };
                    if !safe_path(path)
                        || hash.len() != 64
                        || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                    {
                        continue;
                    }
                    *hash_counts.entry(path.to_owned()).or_default() += 1;
                    pairs.push(FingerprintPair {
                        path: path.to_owned(),
                        hash: hash.to_ascii_lowercase(),
                    });
                }
            }
            if !versions.is_empty() && !pairs.is_empty() {
                fingerprints.push(FingerprintNode { versions, pairs });
            }
        }
        if fingerprints.is_empty() {
            continue;
        }
        let mut ranked = hash_counts.into_iter().collect::<Vec<_>>();
        ranked.sort_by(|(left_path, left_count), (right_path, right_count)| {
            path_rank(left_path, *left_count)
                .cmp(&path_rank(right_path, *right_count))
                .then_with(|| left_path.cmp(right_path))
        });
        let probe_paths = ranked
            .into_iter()
            .take(MAX_PROBE_PATHS)
            .map(|(path, _)| path)
            .collect::<Vec<_>>();
        paths += fingerprints
            .iter()
            .map(|node| node.pairs.len())
            .sum::<usize>();
        apps.push(FingerprintApp {
            app: application.id,
            name: application.display_name.clone(),
            aliases: vec![norm(&application.name), norm(&application.display_name)],
            probe_paths,
            fingerprints,
        });
        sources.push(serde_json::json!({
            "file": file.file_name().and_then(|name| name.to_str()).unwrap_or_default(),
            "sha256": sha256_hex(&file)?,
            "bytes": bytes.len(),
        }));
    }
    if apps.is_empty() {
        return Err("No fingerprint table matched a catalog application".into());
    }
    Ok(FingerprintDocument {
        schema: 1,
        source: Source {
            database: "exported *-acx.json fingerprint tables".into(),
            database_sha256: String::new(),
            database_bytes: 0,
            applications: apps.len(),
            versions: apps.iter().map(|app| app.fingerprints.len()).sum(),
            vulnerabilities: 0,
            paths,
            notes: "Path/hash pairs corroborate a version for an already observed application. A hash match is not proof of a unique or vulnerable release.".into(),
        },
        apps,
    })
}

/// Build and write both embedded resources. Returns a short human summary.
pub fn write(directory: &Path, resources: &Path, check: bool) -> Result<String, String> {
    let (catalog, fingerprints) = build(directory)?;
    let mut summary = format!(
        "{} applications, {} versions, {} vulnerabilities; {} fingerprinted applications, {} nodes, {} path/hash pairs",
        catalog.source.applications,
        catalog.source.versions,
        catalog.source.vulnerabilities,
        fingerprints.source.applications,
        fingerprints.source.versions,
        fingerprints.source.paths,
    );
    for (name, payload) in [
        (
            "vendor-vulnerability-catalog.json",
            serde_json::to_vec(&catalog).map_err(|error| error.to_string())?,
        ),
        (
            "vendor-version-fingerprints.json",
            serde_json::to_vec(&fingerprints).map_err(|error| error.to_string())?,
        ),
    ] {
        let path = resources.join(name);
        if check {
            let existing = std::fs::read(&path).unwrap_or_default();
            if existing != payload {
                return Err(format!("{} is out of date", path.display()));
            }
        } else {
            std::fs::create_dir_all(resources)
                .map_err(|error| format!("Create {}: {error}", resources.display()))?;
            std::fs::write(&path, &payload)
                .map_err(|error| format!("Write {}: {error}", path.display()))?;
            summary.push_str(&format!("; wrote {} ({} bytes)", name, payload.len()));
        }
    }
    Ok(summary)
}

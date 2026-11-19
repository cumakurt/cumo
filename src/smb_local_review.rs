// SPDX-License-Identifier: AGPL-3.0-only
//! Count indicators in text supplied by the local file picker.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOTAL_TEXT_BYTES: usize = 1024 * 1024;
const MAX_FILE_BYTES: usize = 256 * 1024;
const MAX_FILES: usize = 20;
const MAX_FILENAME_BYTES: usize = 255;
const MAX_KEYWORD_BYTES: usize = 256;
const MAX_EXTENSIONS: usize = 20;
const MAX_EXTENSION_BYTES: usize = 32;

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
enum Category {
    #[serde(rename = "private_key_labels")]
    PrivateKey,
    #[serde(rename = "credential_field_labels")]
    Credential,
    #[serde(rename = "contact_field_labels")]
    Contact,
}

const CATEGORIES: [Category; 3] = [
    Category::PrivateKey,
    Category::Credential,
    Category::Contact,
];

fn default_categories() -> Vec<Category> {
    CATEGORIES.to_vec()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default)]
    keyword: String,
    #[serde(default)]
    extensions: Vec<String>,
    #[serde(default = "default_categories")]
    categories: Vec<Category>,
    files: Vec<LocalFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalFile {
    name: String,
    text: String,
}

#[derive(Serialize)]
struct ReviewedFile {
    name: String,
    matches: usize,
    indicators: BTreeMap<Category, usize>,
}

pub(crate) fn review(body: &[u8]) -> Result<Value, String> {
    if body.len() > MAX_REQUEST_BYTES {
        return Err("Local review request exceeds 2 MiB".into());
    }
    let request: Request =
        serde_json::from_slice(body).map_err(|_| "Invalid local file review request")?;
    if request.files.is_empty() || request.files.len() > MAX_FILES {
        return Err("Select 1 to 20 local text files".into());
    }
    if request.keyword.len() > MAX_KEYWORD_BYTES {
        return Err("Search phrase exceeds 256 bytes".into());
    }
    let extensions = extensions(&request.extensions)?;
    if request.categories.len() > CATEGORIES.len() {
        return Err("Select at most three indicator categories".into());
    }
    let categories = request.categories.into_iter().collect::<BTreeSet<_>>();
    let keyword = request.keyword.to_lowercase();
    let mut total_bytes = 0;
    for file in &request.files {
        if !valid_filename(&file.name) {
            return Err("Use a filename without a directory path".into());
        }
        if file.text.len() > MAX_FILE_BYTES {
            return Err("Each local text file must fit within 256 KiB".into());
        }
        if file.text.contains('\0') {
            return Err("Local review accepts UTF-8 text files".into());
        }
        total_bytes += file.text.len();
    }
    if total_bytes > MAX_TOTAL_TEXT_BYTES {
        return Err("Local text batch exceeds 1 MiB".into());
    }
    let submitted = request.files.len();
    let files = request
        .files
        .into_iter()
        .filter(|file| {
            let name = file.name.to_lowercase();
            extensions.is_empty() || extensions.iter().any(|extension| name.ends_with(extension))
        })
        .map(|file| {
            let text = file.text.to_lowercase();
            let matches = if keyword.is_empty() {
                0
            } else {
                text.matches(&keyword).count()
            };
            let mut indicators = categories
                .iter()
                .copied()
                .map(|category| (category, 0))
                .collect::<BTreeMap<_, _>>();
            if !indicators.is_empty() {
                for line in text.lines() {
                    if let Some(count) =
                        marker_category(line).and_then(|category| indicators.get_mut(&category))
                    {
                        *count += 1;
                    }
                }
            }
            ReviewedFile {
                name: file.name,
                matches,
                indicators,
            }
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "inspected": files.len(),
        "skipped": submitted - files.len(),
        "files": files,
    }))
}

fn valid_filename(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= MAX_FILENAME_BYTES
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

fn extensions(values: &[String]) -> Result<BTreeSet<String>, String> {
    if values.len() > MAX_EXTENSIONS {
        return Err("Select at most 20 file extensions".into());
    }
    values
        .iter()
        .map(|value| {
            let value = value.trim();
            let extension = value.strip_prefix('.').unwrap_or(value);
            if extension.len() > MAX_EXTENSION_BYTES
                || !extension.split('.').all(|segment| {
                    !segment.is_empty()
                        && segment
                            .chars()
                            .all(|ch| ch.is_alphanumeric() || matches!(ch, '-' | '_'))
                })
            {
                return Err("Use literal file extensions such as txt, csv or log".into());
            }
            Ok(format!(".{}", extension.to_lowercase()))
        })
        .collect()
}

fn marker_category(line: &str) -> Option<Category> {
    match line.trim() {
        "-----begin private key-----"
        | "-----begin encrypted private key-----"
        | "-----begin rsa private key-----"
        | "-----begin ec private key-----"
        | "-----begin openssh private key-----" => Some(Category::PrivateKey),
        line => {
            let (label, _) = line.trim_start_matches('{').split_once([':', '='])?;
            match label.trim().trim_matches(['"', '\'']) {
                "password" | "passwd" | "client_secret" | "api_key" | "access_token" => {
                    Some(Category::Credential)
                }
                "email" | "email_address" | "contact_email" => Some(Category::Contact),
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_extensions_and_counts_literal_case_insensitive_matches() {
        let result = review(
            br#"{
                "keyword":"[Sample]",
                "extensions":[".txt","config.log"],
                "categories":[],
                "files":[
                    {"name":"one.TXT","text":"[sample] [SAMPLE] other text"},
                    {"name":"two.CONFIG.LOG","text":"sample"},
                    {"name":"three.md","text":"[Sample]"}
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(
            result,
            json!({
                "inspected":2,"skipped":1,
                "files":[{"name":"one.TXT","matches":2,"indicators":{}},
                         {"name":"two.CONFIG.LOG","matches":0,"indicators":{}}]
            })
        );
    }

    #[test]
    fn counts_selected_labels_without_returning_text() {
        let text = "-----BEGIN PRIVATE KEY-----\nexample key text\nPASSWORD=private fixture value\nContact_Email: test@example.invalid\nA password hint without a field label.";
        let request = json!({"files":[{"name":"fixture.txt","text":text}]});
        let result = review(&serde_json::to_vec(&request).unwrap()).unwrap();
        assert_eq!(
            result["files"][0],
            json!({
                "name":"fixture.txt","matches":0,
                "indicators":{"private_key_labels":1,"credential_field_labels":1,"contact_field_labels":1}
            })
        );

        let request = json!({
            "categories":["contact_field_labels"],
            "files":[{"name":"fixture.txt","text":text}]
        });
        let result = review(&serde_json::to_vec(&request).unwrap()).unwrap();
        assert_eq!(
            result["files"][0]["indicators"],
            json!({"contact_field_labels":1})
        );
        let serialized = result.to_string();
        for value in ["private fixture value", "test@example.invalid"] {
            assert!(!serialized.contains(value));
        }
    }

    #[test]
    fn rejects_paths_and_limits_text_before_review() {
        assert!(review(br#"{"files":[{"name":"../example.txt","text":"x"}]}"#).is_err());
        assert!(review(br#"{"files":[{"name":"example.txt","text":"\u0000"}]}"#).is_err());
        assert!(review(br#"{"extensions":["*.txt"],"files":[{"name":"x","text":""}]}"#).is_err());
        assert!(review(&vec![b' '; MAX_REQUEST_BYTES + 1]).is_err());
        let request =
            json!({"files":[{"name":"example.txt","text":"é".repeat(MAX_FILE_BYTES / 2 + 1)}]});
        assert!(review(&serde_json::to_vec(&request).unwrap()).is_err());
        let request = json!({"files":vec![json!({"name":"example.txt","text":"a".repeat(MAX_FILE_BYTES)}); 5]});
        assert!(review(&serde_json::to_vec(&request).unwrap()).is_err());
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
//! Session programs are deserializable inputs, never durable workspace data.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub id: String,
    pub role: String,
}
impl Reference {
    pub fn validate(&self) -> Result<(), String> {
        if !crate::web_assessment::valid_role_name(&self.role)
            || self.id.is_empty()
            || self.id.len() > 100
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err("Use a public session reference and a valid role name".into());
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    pub task_id: String,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub root: String,
    pub role: crate::web_assessment::Role,
    pub assertion: Assertion,
    #[serde(default = "default_ttl")]
    pub ttl_seconds: u64,
    #[serde(default)]
    pub ca_pem: String,
    #[serde(default)]
    pub login: Vec<Step>,
    #[serde(default)]
    pub refresh: Vec<Step>,
    #[serde(default)]
    pub authorization_variable: Option<String>,
    #[serde(default)]
    pub browser_storage: Vec<Storage>,
    #[serde(default)]
    pub(crate) browser_login: Option<super::browser_login::Program>,
    #[serde(default)]
    pub(crate) browser_journey: Option<super::journey::Program>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    pub area: StorageArea,
    pub key: String,
    pub value: Input,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageArea {
    Local,
    Session,
}
fn default_ttl() -> u64 {
    300
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub path: String,
    pub status: u16,
    pub contains: String,
    #[serde(default)]
    pub absent: Vec<String>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub path: String,
    pub method: String,
    #[serde(default)]
    pub encoding: Encoding,
    #[serde(default)]
    pub fields: BTreeMap<String, Input>,
    #[serde(default)]
    pub headers: BTreeMap<String, Input>,
    #[serde(default)]
    pub extract: Vec<Extraction>,
    pub status: u16,
}
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    #[default]
    None,
    Form,
    Json,
}
#[derive(Clone, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    Literal { value: String },
    Variable { name: String },
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extraction {
    pub variable: String,
    pub from: ExtractionSource,
}
#[derive(Clone, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExtractionSource {
    Json { pointer: String },
    Header { name: String },
    Hidden { name: String },
}

/// Public metadata is the only part of a session that may leave the runtime.
#[derive(Clone, Serialize)]
pub struct Snapshot {
    pub id: String,
    pub task_id: String,
    pub role: String,
    pub host: String,
    pub origin: String,
    pub root: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub asserted_at: Option<u64>,
    pub generation: u64,
    pub can_refresh: bool,
    pub browser_login_steps: usize,
    pub browser_journey_steps: usize,
    pub browser_journey_interactions: usize,
    pub browser_journey_min_requests: usize,
    pub state: String,
    pub reason: String,
    pub requests: usize,
    pub bytes: usize,
}
pub(super) fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
pub(super) fn value(value: &str) -> bool {
    value.len() <= 8192 && !value.chars().any(char::is_control)
}
pub(super) fn header(value: &str) -> bool {
    crate::native_http::credential_header_name(value)
}
/// Shared source bounds for explicitly declared token extractions. Null values, response
/// dumps and ambiguous container selectors are never accepted.
pub(super) fn extraction_source(source: &ExtractionSource) -> bool {
    match source {
        ExtractionSource::Json { pointer } => {
            pointer.starts_with('/') && pointer.len() <= 256 && value(pointer)
        }
        ExtractionSource::Header { name } => {
            !name.is_empty()
                && name.len() <= 64
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !["set-cookie", "location"].contains(&name.to_ascii_lowercase().as_str())
        }
        ExtractionSource::Hidden { name: field } => name(field),
    }
}
impl Create {
    pub fn validate(&self) -> Result<(), String> {
        self.validate_mode(false)
    }
    pub(super) fn validate_recording(&self) -> Result<(), String> {
        if self.browser_login.is_some() {
            return Err("Start recording without a predeclared browser login program".into());
        }
        self.validate_mode(true)
    }
    fn validate_mode(&self, recording: bool) -> Result<(), String> {
        if !(1..=1800).contains(&self.ttl_seconds)
            || self.ca_pem.len() > 32768
            || self.ca_pem.contains("PRIVATE KEY")
            || self.login.len() > 8
            || self.refresh.len() > 8
            || self.login.len() + self.refresh.len() > 12
            || !super::valid_root(&self.root)
            || !["http", "https"].contains(&self.scheme.as_str())
            || !crate::web_assessment::valid_role_name(&self.role.name)
            || !self.role.session_id.is_empty()
            || !value(&self.role.authorization)
            || !value(&self.role.cookie)
            || (!recording
                && self.login.is_empty()
                && self.browser_login.is_none()
                && self.role.authorization.is_empty()
                && self.role.cookie.is_empty())
            || self
                .authorization_variable
                .as_ref()
                .is_some_and(|s| !name(s))
        {
            return Err(
                "Invalid session scope, role, lifetime, trust material or program limits".into(),
            );
        }
        let scoped = |path: &str| super::valid_path(path) && super::within(&self.root, path);
        if !scoped(&self.assertion.path)
            || !(200..=299).contains(&self.assertion.status)
            || self.assertion.contains.is_empty()
            || self.assertion.contains.len() > 256
            || !value(&self.assertion.contains)
            || self.assertion.absent.len() > 4
            || self
                .assertion
                .absent
                .iter()
                .any(|s| s.is_empty() || s.len() > 256 || !value(s))
        {
            return Err("Session success requires a scoped GET, expected 2xx status and nonempty body assertion".into());
        }
        let mut variables = std::collections::BTreeSet::new();
        for step in self.login.iter().chain(&self.refresh) {
            if !scoped(&step.path)
                || !["GET", "POST"].contains(&step.method.as_str())
                || !(200..=399).contains(&step.status)
                || step.fields.len() > 16
                || step.headers.len() > 3
                || step.extract.len() > 8
                || step.fields.keys().any(|s| !name(s))
                || step.headers.keys().any(|s| !header(s))
                || (step.method == "GET"
                    && (!step.fields.is_empty() || !matches!(step.encoding, Encoding::None)))
                || (step.method == "POST" && matches!(step.encoding, Encoding::None))
            {
                return Err(
                    "Invalid explicit login/refresh step; use scoped GET or form/JSON POST".into(),
                );
            }
            for input in step.fields.values().chain(step.headers.values()) {
                match input {
                    Input::Literal { value: v } if value(v) => {}
                    Input::Variable { name: n } if name(n) && variables.contains(n) => {}
                    _ => return Err("Invalid session program input".into()),
                }
            }
            for extraction in &step.extract {
                if !name(&extraction.variable) {
                    return Err("Invalid token variable name".into());
                }
                variables.insert(&extraction.variable);
                if !extraction_source(&extraction.from) {
                    return Err("Invalid explicit token extraction".into());
                }
            }
        }
        if variables.len() > 16 {
            return Err("Session programs allow at most 16 token variables".into());
        }
        let mut storage_keys = std::collections::BTreeSet::new();
        let login_variables: std::collections::BTreeSet<_> = self
            .login
            .iter()
            .flat_map(|step| step.extract.iter().map(|extraction| &extraction.variable))
            .collect();
        let browser_variables: std::collections::BTreeSet<_> = self
            .browser_login
            .iter()
            .flat_map(|program| program.extracted())
            .collect();
        if let Some(login) = &self.browser_login {
            login.validate(&self.root, &login_variables)?;
        }
        if let Some(journey) = &self.browser_journey {
            journey.validate(&self.root, &login_variables)?;
        }
        let mut storage_bytes = 0;
        if self.browser_storage.len() > 16 {
            return Err("Use at most 16 explicit browser storage entries".into());
        }
        for storage in &self.browser_storage {
            if storage.key.is_empty()
                || storage.key.len() > 256
                || storage.key.chars().any(char::is_control)
                || !storage_keys.insert((matches!(storage.area, StorageArea::Local), &storage.key))
            {
                return Err("Invalid or duplicate browser storage key".into());
            }
            match &storage.value {
                Input::Literal { value: v } if value(v) => storage_bytes += v.len(),
                Input::Variable { name: n } if name(n) && login_variables.contains(n) => {}
                _ => return Err("Invalid explicit browser storage input".into()),
            }
        }
        if storage_bytes > 32768 {
            return Err("Browser storage initialization exceeds 32 KiB".into());
        }
        if self
            .authorization_variable
            .as_ref()
            .is_some_and(|variable| {
                !variables.contains(variable) && !browser_variables.contains(variable)
            })
        {
            return Err(
                "Authorization variable must be explicitly extracted by the session program".into(),
            );
        }
        Ok(())
    }
}

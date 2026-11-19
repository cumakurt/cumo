// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded durable browser evidence; raw DOM, URLs and sessions are never stored.
//! Client-side rows keep only shapes and key names: never message values, storage
//! values, cookies or secrets. A missing observed origin check is an unconfirmed
//! indicator, never a confirmed vulnerability state.
use super::{contracts, scope};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
pub mod journey;

// Only the interactive workspace opts into a preview. Persistence and exports
// retain the complete ledger, including nested serialization after this scope.
thread_local! {
    static EVENT_PREVIEW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
pub(crate) fn with_event_preview<T>(enabled: bool, serialize: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            EVENT_PREVIEW.set(self.0);
        }
    }
    let _restore = Restore(EVENT_PREVIEW.replace(enabled));
    serialize()
}
fn serialize_events<S: serde::Serializer>(
    events: &[Event],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let count = if EVENT_PREVIEW.get() {
        events.len().min(256)
    } else {
        events.len()
    };
    events[..count].serialize(serializer)
}

/// Maximum retained postMessage rows per browser run.
pub const MAX_POSTMESSAGE: usize = 32;
/// Maximum retained postMessage rows per state.
pub const MAX_POSTMESSAGE_PER_STATE: usize = 8;
/// Maximum retained storage rows per browser run.
pub const MAX_STORAGE: usize = 32;
/// Maximum key names retained per storage area row.
pub const MAX_STORAGE_KEYS: usize = 16;
/// Maximum origin-shape label length.
pub const MAX_ORIGIN_SHAPE: usize = 80;
/// Maximum data-shape label length.
pub const MAX_DATA_SHAPE: usize = 256;

/// Credential-style storage key markers. Matching is a case-insensitive
/// substring test so names like `accessToken` or `X-Api-Key` are masked too.
const CREDENTIAL_KEY_MARKERS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "session",
    "apikey",
    "api_key",
    "authorization",
    "credential",
    "csrf",
];
/// Masked stand-in retained in place of credential-style key names.
pub const MASKED_STORAGE_KEY: &str = "[credential]";

/// Masked stand-in retained in place of every other key name. Distinct names keep
/// distinct identity hashes so counts and comparisons survive without retaining the
/// raw identifier, matching the project's policy-aware identifier redaction.
pub const HASHED_STORAGE_KEY_PREFIX: &str = "key-";

/// Mask storage key names before retention.
///
/// Rule: case-insensitive substring match against token/secret/password/passwd/
/// session/apikey/api_key/authorization/credential/csrf after folding `-` to `_`
/// (so `X-Api-Key` matches). Matching names become `[credential]`; every other name
/// becomes `key-<12 hex>` so distinct keys stay distinct while the raw identifier
/// never leaves the runtime. Values are never accepted here.
pub fn mask_storage_key(name: &str) -> String {
    // Hyphens are folded to underscores so `X-Api-Key` matches `api_key`.
    let lower = name.to_ascii_lowercase().replace('-', "_");
    if CREDENTIAL_KEY_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return MASKED_STORAGE_KEY.into();
    }
    let digest = crate::operations::hash(name.as_bytes());
    format!("{HASHED_STORAGE_KEY_PREFIX}{}", &digest[..12])
}

fn bound_label(label: &str, max: usize) -> String {
    label.chars().take(max).collect()
}

fn valid_key_name(name: &str) -> bool {
    name == MASKED_STORAGE_KEY || scope::valid_name(name)
}

fn valid_origin_shape(shape: &str) -> bool {
    if shape == "unobserved" || shape == "same-origin" || shape == "opaque" {
        return true;
    }
    let Some(host) = shape.strip_prefix("cross-origin-") else {
        return false;
    };
    host == "unknown"
        || (!host.is_empty()
            && host.len() <= 63
            && host.starts_with(|c: char| c.is_ascii_alphanumeric())
            && host.ends_with(|c: char| c.is_ascii_alphanumeric())
            && host.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
            }))
}

fn valid_data_shape(shape: &str) -> bool {
    if shape.len() > MAX_DATA_SHAPE {
        return false;
    }
    if matches!(
        shape,
        "null"
            | "undefined"
            | "boolean"
            | "number"
            | "bigint"
            | "string"
            | "function"
            | "symbol"
            | "unobserved"
    ) {
        return true;
    }
    if let Some(inner) = shape
        .strip_prefix("array[")
        .and_then(|s| s.strip_suffix(']'))
    {
        return !inner.is_empty()
            && inner.len() <= 2
            && inner.bytes().all(|byte| byte.is_ascii_digit())
            && inner.parse::<usize>().is_ok_and(|count| count <= 32);
    }
    if let Some(inner) = shape
        .strip_prefix("object{")
        .and_then(|s| s.strip_suffix('}'))
    {
        if inner.is_empty() {
            return true;
        }
        let keys = inner.split(',').collect::<Vec<_>>();
        return keys.len() <= 8
            && keys.iter().all(|key| {
                !key.is_empty()
                    && key.len() <= 64
                    && key.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                    })
            });
    }
    false
}

fn postmessage_evidence(
    state: usize,
    context: &str,
    outcome: &str,
    confidence: &str,
    origin_shape: &str,
    data_shape: &str,
    origin_checked: bool,
) -> String {
    crate::operations::hash(
        format!(
            "postmessage\0{state}\0{context}\0{outcome}\0{confidence}\0{origin_shape}\0{data_shape}\0{}",
            u8::from(origin_checked)
        )
        .as_bytes(),
    )
}

fn storage_evidence(
    state: usize,
    area: &str,
    outcome: &str,
    confidence: &str,
    key_names: &[String],
    omitted_keys: usize,
) -> String {
    crate::operations::hash(
        format!(
            "storage\0{state}\0{area}\0{outcome}\0{confidence}\0{}\0{omitted_keys}",
            key_names.join("\u{1}")
        )
        .as_bytes(),
    )
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    #[default]
    Bounded,
    Workflow,
}
impl Profile {
    pub fn is_bounded(&self) -> bool {
        *self == Self::Bounded
    }
    pub fn states(self) -> usize {
        if self == Self::Workflow { 32 } else { 8 }
    }
    pub fn interactions(self) -> usize {
        if self == Self::Workflow { 32 } else { 16 }
    }
    pub fn requests(self) -> usize {
        if self == Self::Workflow { 256 } else { 64 }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    #[serde(skip_serializing_if = "Profile::is_bounded")]
    pub profile: Profile,
    pub enabled: bool,
    pub max_states: usize,
    pub max_interactions: usize,
    pub max_events: usize,
    pub settle_ms: u64,
    pub max_resource_bytes: usize,
    pub max_memory_mib: usize,
    pub max_cpu_seconds: u64,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            profile: Profile::Bounded,
            enabled: false,
            max_states: 4,
            max_interactions: 4,
            max_events: 128,
            settle_ms: 300,
            max_resource_bytes: 262144,
            max_memory_mib: 1536,
            max_cpu_seconds: 10,
        }
    }
}
impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=self.profile.states()).contains(&self.max_states)
            || self.max_interactions > self.profile.interactions()
            || !(16..=256).contains(&self.max_events)
            || !(100..=1500).contains(&self.settle_ms)
            || !(32768..=2097152).contains(&self.max_resource_bytes)
            || !(256..=2048).contains(&self.max_memory_mib)
            || !(1..=20).contains(&self.max_cpu_seconds)
        {
            return Err(format!(
                "Browser limits: 1..{} states, 0..{} interactions, 16..256 events, 100..1500 ms settle, 32 KiB..2 MiB resources, 256..2048 MiB aggregate RSS and 1..20 CPU seconds",
                self.profile.states(),
                self.profile.interactions()
            ));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub sequence: usize,
    pub id: String,
    pub source: String,
    pub path: Option<String>,
    pub query_names: Vec<String>,
    pub client_route: Option<String>,
    #[serde(default)]
    pub client_query_names: Vec<String>,
    pub dom_hash: Option<String>,
    pub dom_complete: bool,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "super::is_zero")]
    pub session_generation: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub context_hash: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub state: usize,
    pub source: String,
    pub path: Option<String>,
    pub identity_hash: String,
    pub query_names: Vec<String>,
    pub method: String,
    pub resource_type: String,
    pub outcome: String,
    pub reason: String,
    pub requested: bool,
    pub status_code: Option<u16>,
    pub bytes: usize,
    #[serde(default, skip_serializing_if = "super::is_zero")]
    pub session_generation: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_hash: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Epoch {
    pub index: usize,
    pub generation: u64,
    pub first_state: usize,
    pub state_count: usize,
    pub interactions: usize,
    pub cpu_ms: u64,
    pub peak_memory_mib: usize,
    pub outcome: String,
}
/// One bounded `message` event observation. Never a confirmed XSS or
/// data-exfiltration proof: a missing observed origin check is `unconfirmed` only.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostMessage {
    pub state: usize,
    pub context: String,
    pub outcome: String,
    pub confidence: String,
    pub origin_shape: String,
    pub data_shape: String,
    pub origin_checked: bool,
    pub evidence_hash: String,
}
impl PostMessage {
    /// Record an observed `message` event. `origin_checked` must be runtime
    /// evidence that a handler read `event.origin`; static listener text is not
    /// enough. Values of `event.data` are never retained.
    pub fn observe(
        state: usize,
        context: &str,
        origin_shape: &str,
        data_shape: &str,
        origin_checked: bool,
    ) -> Self {
        let origin_shape = bound_label(origin_shape, MAX_ORIGIN_SHAPE);
        let data_shape = bound_label(data_shape, MAX_DATA_SHAPE);
        let outcome = "observed";
        let confidence = if origin_checked {
            "inconclusive"
        } else {
            // Handler accepted a message without an observed origin check.
            "unconfirmed"
        };
        let evidence_hash = postmessage_evidence(
            state,
            context,
            outcome,
            confidence,
            &origin_shape,
            &data_shape,
            origin_checked,
        );
        Self {
            state,
            context: context.into(),
            outcome: outcome.into(),
            confidence: confidence.into(),
            origin_shape,
            data_shape,
            origin_checked,
            evidence_hash,
        }
    }
    /// Record that messaging was not assessed. `outcome` must be
    /// `unassessed` or `unsupported`; no shapes are invented.
    pub fn not_observed(state: usize, context: &str, outcome: &str) -> Self {
        let outcome = if outcome == "unsupported" {
            "unsupported"
        } else {
            "unassessed"
        };
        let confidence = "unassessed";
        let origin_shape = "unobserved";
        let data_shape = "unobserved";
        let evidence_hash = postmessage_evidence(
            state,
            context,
            outcome,
            confidence,
            origin_shape,
            data_shape,
            false,
        );
        Self {
            state,
            context: context.into(),
            outcome: outcome.into(),
            confidence: confidence.into(),
            origin_shape: origin_shape.into(),
            data_shape: data_shape.into(),
            origin_checked: false,
            evidence_hash,
        }
    }
    /// Rejoin a restarted renderer's numbering to the retained sequence and
    /// refresh the evidence hash so validation can recompute it exactly.
    pub fn renumber(mut self, offset: usize) -> Self {
        self.state = self.state.saturating_add(offset);
        self.evidence_hash = postmessage_evidence(
            self.state,
            &self.context,
            &self.outcome,
            &self.confidence,
            &self.origin_shape,
            &self.data_shape,
            self.origin_checked,
        );
        self
    }
}
/// One bounded storage key-name observation after a state. Values are never
/// enumerated; a non-empty area is an `unconfirmed` storage-exposure indicator only.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    pub state: usize,
    pub area: String,
    pub outcome: String,
    pub confidence: String,
    pub key_names: Vec<String>,
    pub omitted_keys: usize,
    pub evidence_hash: String,
}
impl Storage {
    /// Record observed storage key names. Names are masked with
    /// [`mask_storage_key`] and bounded; values must never be passed in.
    pub fn observe(state: usize, area: &str, keys: Vec<String>, omitted_keys: usize) -> Self {
        let area = if area == "session_storage" {
            "session_storage"
        } else {
            "local_storage"
        };
        let mut key_names = Vec::new();
        let mut omitted_keys = omitted_keys.min(4096);
        for key in keys {
            if key_names.len() >= MAX_STORAGE_KEYS {
                omitted_keys = omitted_keys.saturating_add(1);
                continue;
            }
            let masked = mask_storage_key(&key);
            if masked.is_empty() || masked.chars().any(char::is_control) {
                continue;
            }
            if !key_names.contains(&masked) {
                key_names.push(masked);
            }
        }
        let outcome = "observed";
        // Presence of web-accessible storage keys is only an unconfirmed
        // storage-exposure indicator, never a confirmed disclosure.
        let confidence = "unconfirmed";
        let evidence_hash =
            storage_evidence(state, area, outcome, confidence, &key_names, omitted_keys);
        Self {
            state,
            area: area.into(),
            outcome: outcome.into(),
            confidence: confidence.into(),
            key_names,
            omitted_keys,
            evidence_hash,
        }
    }
    /// Rejoin a restarted renderer's numbering to the retained sequence and
    /// refresh the evidence hash so validation can recompute it exactly.
    pub fn renumber(mut self, offset: usize) -> Self {
        self.state = self.state.saturating_add(offset);
        self.evidence_hash = storage_evidence(
            self.state,
            &self.area,
            &self.outcome,
            &self.confidence,
            &self.key_names,
            self.omitted_keys,
        );
        self
    }
    /// Record that storage was not assessed. `outcome` must be
    /// `unassessed` or `unsupported`.
    pub fn not_observed(state: usize, area: &str, outcome: &str) -> Self {
        let area = if area == "session_storage" {
            "session_storage"
        } else {
            "local_storage"
        };
        let outcome = if outcome == "unsupported" {
            "unsupported"
        } else {
            "unassessed"
        };
        let confidence = "unassessed";
        let evidence_hash = storage_evidence(state, area, outcome, confidence, &[], 0);
        Self {
            state,
            area: area.into(),
            outcome: outcome.into(),
            confidence: confidence.into(),
            key_names: vec![],
            omitted_keys: 0,
            evidence_hash,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    #[serde(default, skip_serializing_if = "Profile::is_bounded")]
    pub profile: Profile,
    pub version: u8,
    pub status: String,
    pub isolation: String,
    pub requests: usize,
    pub bytes: usize,
    pub peak_memory_mib: usize,
    pub cpu_ms: u64,
    pub interactions: usize,
    pub omitted_events: usize,
    pub states: Vec<State>,
    #[serde(serialize_with = "serialize_events")]
    pub events: Vec<Event>,
    pub limitations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contexts: Vec<Epoch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journey: Option<journey::Report>,
    /// Observed `message` events; empty sections serialize away.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub postmessage: Vec<PostMessage>,
    /// Storage key-name observations; empty sections serialize away.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage: Vec<Storage>,
}
impl Default for Report {
    fn default() -> Self {
        Self {
            profile: Profile::Bounded,
            version: 1,
            status: "unassessed".into(),
            isolation: "unix-ipc-only".into(),
            requests: 0,
            bytes: 0,
            peak_memory_mib: 0,
            cpu_ms: 0,
            interactions: 0,
            omitted_events: 0,
            states: vec![],
            events: vec![],
            limitations: vec![],
            contexts: vec![],
            journey: None,
            postmessage: vec![],
            storage: vec![],
        }
    }
}
const SOURCES: &[&str] = &[
    "navigation",
    "interaction",
    "document",
    "script",
    "stylesheet",
    "fetch",
    "fetch_xhr",
    "xhr",
    "frame",
    "worker",
    "history",
    "websocket",
    "websocket_advertised",
    "service_worker",
    "dom_link",
    "shadow_link",
    "form",
    "shadow_form",
    "resource",
];
pub const REASONS: &[&str] = &[
    "response_only",
    "cache_replay",
    "scope_excluded",
    "policy_excluded",
    "robots_excluded",
    "method_excluded",
    "resource_excluded",
    "request_budget",
    "event_budget",
    "transport_failed",
    "encoded_body",
    "ambiguous_headers",
    "retry_scheduled",
    "throttled",
    "advertisement_only",
    "unsupported_url",
    "depth_limit",
    "duplicate",
    "session_unavailable",
    "session_generation_changed",
];
impl Report {
    pub fn validate(&self, parent: &super::Report) -> Result<(), String> {
        if ![1, 2, 3, 4].contains(&self.version)
            || (self.version >= 2) != parent.session.is_some()
            || !["complete", "limited", "cancelled", "unassessed", "failed"]
                .contains(&self.status.as_str())
            || self.isolation != "unix-ipc-only"
            || (!parent.full_site && self.requests > self.profile.requests())
            || (self.profile == Profile::Workflow && parent.version < 4)
            || (!parent.full_site && self.bytes > 8388608)
            || self.peak_memory_mib > 1048576
            || (!parent.full_site && self.cpu_ms > 86400000)
            || (!parent.full_site && self.interactions > self.profile.interactions())
            || (!parent.full_site && self.omitted_events > 8192)
            || (!parent.full_site && self.states.len() > self.profile.states())
            || (!parent.full_site && self.events.len() > 256)
            || self.limitations.len() > 16
            || self
                .limitations
                .iter()
                .any(|s| s.len() > 300 || s.chars().any(char::is_control))
        {
            return Err("Invalid browser report envelope".into());
        }
        if self.version < 3 && !self.contexts.is_empty() {
            return Err("Browser contexts require scoped version-3 evidence".into());
        }
        if (self.version == 4) != self.journey.is_some() {
            return Err("Explicit journey evidence requires browser version 4".into());
        }
        if self.version >= 3 {
            let session = parent
                .session
                .as_ref()
                .ok_or("Browser contexts require a session")?;
            if self.contexts.is_empty() || self.contexts.len() > self.profile.states() {
                return Err("Invalid browser context count".into());
            }
            let mut cursor = 0usize;
            let mut generation = 0u64;
            for (index, context) in self.contexts.iter().enumerate() {
                if context.index != index + 1
                    || context.generation <= generation
                    || context.generation < session.initial_generation
                    || context.generation > session.final_generation
                    || context.first_state != cursor + 1
                    || context.state_count > self.profile.states()
                    || context.interactions > self.profile.interactions()
                    || context.cpu_ms > 86400000
                    || context.peak_memory_mib > 1048576
                    || ![
                        "observed",
                        "refreshed",
                        "limited",
                        "cancelled",
                        "unassessed",
                    ]
                    .contains(&context.outcome.as_str())
                    || (index + 1 < self.contexts.len() && context.outcome != "refreshed")
                    || (context.outcome == "refreshed"
                        && context.generation >= session.final_generation)
                    || self
                        .states
                        .get(cursor..cursor + context.state_count)
                        .is_none_or(|states| {
                            states
                                .iter()
                                .any(|state| state.session_generation != context.generation)
                        })
                {
                    return Err("Invalid browser context/state generation linkage".into());
                }
                cursor += context.state_count;
                generation = context.generation;
            }
            if cursor != self.states.len()
                || self
                    .contexts
                    .iter()
                    .map(|context| context.cpu_ms)
                    .sum::<u64>()
                    != self.cpu_ms
                || self
                    .contexts
                    .iter()
                    .map(|context| context.interactions)
                    .sum::<usize>()
                    != self.interactions
                || self
                    .contexts
                    .iter()
                    .map(|context| context.peak_memory_mib)
                    .max()
                    .unwrap_or(0)
                    != self.peak_memory_mib
            {
                return Err("Browser context counters differ from the shared report".into());
            }
        }
        if let Some(journey) = &self.journey {
            journey.validate(self)?;
        }
        let valid = |path: &str| {
            (if parent.full_site {
                scope::normalize_for_coverage(path, true).as_deref() == Some(path)
                    && !path.contains('?')
            } else {
                contracts::valid_path(path)
            }) && (parent.root.is_empty()
                || path == parent.root
                || path.starts_with(&format!("{}/", parent.root)))
        };
        let mut states = std::collections::BTreeSet::new();
        for (index, state) in self.states.iter().enumerate() {
            let context_valid = if let Some(session) = &parent.session {
                state.session_generation >= session.initial_generation
                    && state.session_generation > 0
                    && state.session_generation <= session.final_generation
                    && contracts::digest(&state.context_hash)
                    && state.id == session.identity(&state.context_hash, state.session_generation)
            } else {
                state.session_generation == 0 && state.context_hash.is_empty()
            };
            if state.sequence != index + 1
                || !context_valid
                || state.client_query_names.len() > 64
                || state
                    .client_query_names
                    .iter()
                    .any(|name| !scope::valid_name(name))
                || state.sequence == 0
                || (!parent.full_site && state.sequence > self.profile.states())
                || !states.insert(state.sequence)
                || !contracts::digest(&state.id)
                || !["navigation", "interaction"].contains(&state.source.as_str())
                || state.path.as_deref().is_some_and(|path| !valid(path))
                || state
                    .client_route
                    .as_deref()
                    .is_some_and(|path| !contracts::valid_path(path))
                || state.query_names.len() > 64
                || state
                    .query_names
                    .iter()
                    .any(|name| !scope::valid_name(name))
                || state
                    .dom_hash
                    .as_ref()
                    .is_some_and(|hash| !contracts::digest(hash))
                || !["observed", "partial", "not_assessed", "duplicate"]
                    .contains(&state.outcome.as_str())
                || (state.outcome == "not_assessed") != state.dom_hash.is_none()
                || (state.dom_complete && state.dom_hash.is_none())
            {
                return Err("Invalid browser state evidence".into());
            }
        }
        // Large whole-site ledgers must not rescan every page for every event.
        let fallback_hashes = parent
            .pages
            .iter()
            .map(|page| {
                if page.identity_hash.is_empty() {
                    super::frontier::hash(&page.path)
                } else {
                    String::new()
                }
            })
            .collect::<Vec<_>>();
        let http_evidence = parent
            .pages
            .iter()
            .zip(&fallback_hashes)
            .map(|(page, fallback)| {
                (
                    page.status,
                    page.session_generation,
                    page.path.as_str(),
                    if page.identity_hash.is_empty() {
                        fallback.as_str()
                    } else {
                        page.identity_hash.as_str()
                    },
                )
            })
            .collect::<std::collections::HashSet<_>>();
        for event in &self.events {
            let context_valid = if let Some(session) = &parent.session {
                event.session_generation > 0
                    && event.session_generation >= session.initial_generation
                    && event.session_generation <= session.final_generation
                    && if event.path.is_some() {
                        contracts::digest(&event.request_hash)
                            && event.identity_hash
                                == session.identity(&event.request_hash, event.session_generation)
                    } else {
                        event.request_hash.is_empty() && event.identity_hash.is_empty()
                    }
                    && event
                        .state
                        .checked_sub(1)
                        .and_then(|index| self.states.get(index))
                        .is_some_and(|state| {
                            state.session_generation == event.session_generation
                                || (event.reason == "session_generation_changed"
                                    && event.status_code.is_none()
                                    && event.outcome == "not_assessed")
                        })
            } else {
                event.session_generation == 0 && event.request_hash.is_empty()
            };
            if !states.contains(&event.state)
                || !context_valid
                || !SOURCES.contains(&event.source.as_str())
                || event.path.as_deref().is_some_and(|path| !valid(path))
                || (!event.identity_hash.is_empty() && !contracts::digest(&event.identity_hash))
                || event.query_names.len() > 64
                || event
                    .query_names
                    .iter()
                    .any(|name| !scope::valid_name(name))
                || event.method.len() > 32
                || !event.method.bytes().all(|byte| byte.is_ascii_graphic())
                || event.resource_type.len() > 32
                || !event
                    .resource_type
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || ![
                    "response_observed",
                    "cache_replay",
                    "blocked",
                    "not_assessed",
                    "advertised",
                ]
                .contains(&event.outcome.as_str())
                || !REASONS.contains(&event.reason.as_str())
                || event.bytes > 2097152
                || event
                    .status_code
                    .is_some_and(|code| !(200..=599).contains(&code))
                || (!event.requested && event.bytes != 0)
                || (event.requested && event.method != "GET")
            {
                return Err("Invalid browser discovery event".into());
            }
            if event.status_code.is_some()
                && event.reason != "retry_scheduled"
                && !event
                    .status_code
                    .zip(event.path.as_deref())
                    .is_some_and(|(status, path)| {
                        http_evidence.contains(&(
                            status,
                            event.session_generation,
                            path,
                            event.identity_hash.as_str(),
                        ))
                    })
            {
                return Err("Browser response has no matching retained HTTP evidence".into());
            }
        }
        if self.requests != self.events.iter().filter(|event| event.requested).count()
            || self.bytes != self.events.iter().map(|event| event.bytes).sum::<usize>()
        {
            return Err("Browser counters differ from retained events".into());
        }
        if self.requests > parent.requests || self.bytes > parent.bytes {
            return Err("Browser counters exceed the native run".into());
        }
        self.validate_client_observations(parent.full_site)
    }
    /// Bound retained client-observation rows for a report loaded from disk.
    ///
    /// A workspace written by an older build, or damaged by a bug, can carry more
    /// rows than this build's ceiling. Refusing to open the whole application
    /// because of one oversized evidence array leaves the operator with no GUI and
    /// no recovery path, which is worse than keeping a bounded subset and saying
    /// so. Rows are dropped from the end (oldest-first order is preserved for the
    /// retained prefix) and the loss is disclosed on the report, so a truncated
    /// record can never be mistaken for complete evidence.
    ///
    /// Returns a one-line summary when anything was dropped.
    pub fn bound_client_observations(report: &mut Report) -> Option<String> {
        let postmessage_dropped = report.postmessage.len().saturating_sub(MAX_POSTMESSAGE);
        let storage_dropped = report.storage.len().saturating_sub(MAX_STORAGE);
        if postmessage_dropped == 0 && storage_dropped == 0 {
            return None;
        }
        report.postmessage.truncate(MAX_POSTMESSAGE);
        report.storage.truncate(MAX_STORAGE);
        let summary = format!(
            "Retained client observations were bounded on load: dropped {postmessage_dropped} postMessage row(s) and {storage_dropped} storage row(s) beyond the {MAX_POSTMESSAGE}/{MAX_STORAGE} limits. This run's client-side evidence is incomplete; run a new authorized scan to recollect it."
        );
        report.limitations.push(summary.clone());
        // Coverage is no longer complete once evidence was discarded.
        if report.status == "complete" {
            report.status = "limited".into();
        }
        Some(summary)
    }

    /// Reject forged or out-of-bounds postMessage/storage rows the same way
    /// markup/sql ledgers reject fabricated observations.
    fn validate_client_observations(&self, full_site: bool) -> Result<(), String> {
        if self.postmessage.len() > MAX_POSTMESSAGE || self.storage.len() > MAX_STORAGE {
            return Err("Invalid browser client-observation envelope".into());
        }
        let mut per_state = std::collections::BTreeMap::<usize, usize>::new();
        for row in &self.postmessage {
            let known_state = self.states.iter().any(|state| state.sequence == row.state);
            let shape_ok = match row.outcome.as_str() {
                "observed" => {
                    (row.origin_checked && row.confidence == "inconclusive"
                        || !row.origin_checked && row.confidence == "unconfirmed")
                        && row.origin_shape != "unobserved"
                        && row.data_shape != "unobserved"
                }
                "unassessed" | "unsupported" => {
                    row.confidence == "unassessed"
                        && !row.origin_checked
                        && row.origin_shape == "unobserved"
                        && row.data_shape == "unobserved"
                }
                _ => false,
            };
            if row.state == 0
                || (!full_site && row.state > self.profile.states())
                || !known_state
                || !["page", "frame", "worker"].contains(&row.context.as_str())
                || !shape_ok
                || row.origin_shape.len() > MAX_ORIGIN_SHAPE
                || row.data_shape.len() > MAX_DATA_SHAPE
                || !valid_origin_shape(&row.origin_shape)
                || !valid_data_shape(&row.data_shape)
                || !contracts::digest(&row.evidence_hash)
                || row.evidence_hash
                    != postmessage_evidence(
                        row.state,
                        &row.context,
                        &row.outcome,
                        &row.confidence,
                        &row.origin_shape,
                        &row.data_shape,
                        row.origin_checked,
                    )
            {
                return Err("Invalid browser postMessage evidence".into());
            }
            let count = per_state.entry(row.state).or_default();
            *count += 1;
            if *count > MAX_POSTMESSAGE_PER_STATE {
                return Err("Invalid browser postMessage evidence".into());
            }
        }
        let mut areas = BTreeSet::new();
        for row in &self.storage {
            let known_state = self.states.iter().any(|state| state.sequence == row.state);
            let shape_ok = match row.outcome.as_str() {
                "observed" => {
                    row.confidence == "unconfirmed"
                        && !row.key_names.is_empty()
                        && row.key_names.len() <= MAX_STORAGE_KEYS
                }
                "unassessed" | "unsupported" => {
                    row.confidence == "unassessed"
                        && row.key_names.is_empty()
                        && row.omitted_keys == 0
                }
                _ => false,
            };
            if row.state == 0
                || (!full_site && row.state > self.profile.states())
                || !known_state
                || !["local_storage", "session_storage"].contains(&row.area.as_str())
                || !shape_ok
                || row.omitted_keys > 4096
                || row
                    .key_names
                    .iter()
                    .any(|name| name.is_empty() || name.len() > 96 || !valid_key_name(name))
                || !contracts::digest(&row.evidence_hash)
                || row.evidence_hash
                    != storage_evidence(
                        row.state,
                        &row.area,
                        &row.outcome,
                        &row.confidence,
                        &row.key_names,
                        row.omitted_keys,
                    )
                || !areas.insert((row.state, row.area.clone()))
            {
                return Err("Invalid browser storage evidence".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parent() -> super::super::Report {
        super::super::Report {
            exchanges: vec![],
            suggestions: vec![],
            full_site: false,
            version: 1,
            assessed_at: 0,
            origin: "http://example.test".into(),
            root: String::new(),
            status: "complete".into(),
            requests: 1,
            bytes: 0,
            blocked: 0,
            pages: vec![],
            surfaces: vec![],
            limitations: vec![],
            coverage: Default::default(),
            templates: Default::default(),
            checkpoint: None,
            api: Default::default(),
            browser: None,
            session: None,
            verification: None,
            markup: None,
            sql: None,
            sql_diff: None,
            traversal: None,
            template: None,
            nosql: None,
            ssrf: None,
            xss: None,
            authorization: None,
            bfla: None,
            stored_xss: None,
            command: None,
            ldap: None,
            xpath: None,
            xxe: None,
            crlf: None,
            redirect: None,
            sensitive: None,
            dom_hints: vec![],
            dom_analysis_truncated: false,
            input_probes: vec![],
            sql_union: vec![],
            nosql_mongo: vec![],
            oob: vec![],
        }
    }

    fn state(sequence: usize) -> State {
        State {
            sequence,
            id: crate::operations::hash(format!("state-{sequence}").as_bytes()),
            source: "navigation".into(),
            path: Some("/".into()),
            query_names: vec![],
            client_route: None,
            client_query_names: vec![],
            dom_hash: Some(crate::operations::hash(
                format!("dom-{sequence}").as_bytes(),
            )),
            dom_complete: true,
            outcome: "observed".into(),
            session_generation: 0,
            context_hash: String::new(),
        }
    }

    fn report_with(rows: Vec<PostMessage>, storage: Vec<Storage>) -> Report {
        let mut report = Report {
            version: 1,
            status: "complete".into(),
            requests: 1,
            states: vec![state(1)],
            postmessage: rows,
            storage,
            ..Default::default()
        };
        report.requests = 0;
        report
    }

    #[test]
    fn postmessage_without_observed_origin_check_is_unconfirmed_not_confirmed() {
        let row = PostMessage::observe(1, "page", "opaque", "object{type,id}", false);
        assert_eq!(row.outcome, "observed");
        assert_eq!(row.confidence, "unconfirmed");
        assert!(!row.origin_checked);
        assert!(contracts::digest(&row.evidence_hash));
        let checked = PostMessage::observe(1, "page", "same-origin", "string", true);
        assert_eq!(checked.confidence, "inconclusive");
        assert_ne!(checked.evidence_hash, row.evidence_hash);
    }

    #[test]
    fn postmessage_origin_shapes_distinguish_same_origin_opaque_and_cross_origin() {
        for (shape, expected) in [
            ("same-origin", true),
            ("opaque", true),
            ("cross-origin-example.test", true),
            ("cross-origin-unknown", true),
            ("cross-origin-", false),
            ("cross-origin-Bad.Host", false),
            ("example.test", false),
            ("unobserved", true),
        ] {
            assert_eq!(valid_origin_shape(shape), expected, "{shape}");
        }
    }

    #[test]
    fn storage_key_enumeration_masks_credential_names_and_never_keeps_values() {
        assert_eq!(mask_storage_key("token"), MASKED_STORAGE_KEY);
        assert_eq!(mask_storage_key("accessToken"), MASKED_STORAGE_KEY);
        assert_eq!(mask_storage_key("X-Api-Key"), MASKED_STORAGE_KEY);
        let user_id = mask_storage_key("user_id");
        assert!(user_id.starts_with(HASHED_STORAGE_KEY_PREFIX));
        assert_ne!(mask_storage_key("theme"), user_id);
        assert!(!user_id.contains("user_id"));
        let row = Storage::observe(
            1,
            "local_storage",
            vec![
                "token".into(),
                "theme".into(),
                "session_id".into(),
                "theme".into(),
            ],
            0,
        );
        assert_eq!(row.outcome, "observed");
        assert_eq!(row.confidence, "unconfirmed");
        let theme = mask_storage_key("theme");
        assert_eq!(row.key_names, vec![MASKED_STORAGE_KEY.to_string(), theme]);
        assert!(!row.key_names.iter().any(|name| name.contains("value")));
        assert!(contracts::digest(&row.evidence_hash));
    }

    #[test]
    fn full_site_client_evidence_reloads_beyond_bounded_profile_states() {
        for profile in [Profile::default(), Profile::Workflow] {
            let sequence = profile.states() + 1;
            let mut parent = parent();
            parent.version = 4;
            parent.full_site = true;
            let mut report = report_with(
                vec![PostMessage::observe(
                    sequence, "page", "opaque", "string", false,
                )],
                vec![Storage::observe(
                    sequence,
                    "local_storage",
                    vec!["theme".into()],
                    0,
                )],
            );
            report.profile = profile;
            report.states = (1..=sequence).map(state).collect();
            let saved = serde_json::to_vec(&report).unwrap();
            let mut loaded: Report = serde_json::from_slice(&saved).unwrap();
            assert!(
                loaded.validate(&parent).is_ok(),
                "{:?}",
                loaded.validate(&parent)
            );
            parent.full_site = false;
            assert!(
                loaded.validate(&parent).is_err(),
                "Bounded profiles must retain their limits"
            );
            parent.full_site = true;
            loaded.states.pop();
            assert!(
                loaded.validate(&parent).is_err(),
                "Unknown state references must remain invalid"
            );
            loaded.states.push(state(sequence));
            loaded.storage[0].evidence_hash = crate::operations::hash(b"forged");
            assert_eq!(
                loaded.validate(&parent).unwrap_err(),
                "Invalid browser storage evidence"
            );
            loaded.storage[0] =
                Storage::observe(sequence, "local_storage", vec!["theme".into()], 0);
            loaded.postmessage[0].evidence_hash = crate::operations::hash(b"forged");
            assert_eq!(
                loaded.validate(&parent).unwrap_err(),
                "Invalid browser postMessage evidence"
            );
        }
    }

    #[test]
    fn client_observation_rows_respect_bounds_and_reject_forged_hashes() {
        let mut report = report_with(
            vec![PostMessage::observe(1, "page", "opaque", "string", false)],
            vec![Storage::observe(
                1,
                "local_storage",
                vec!["theme".into()],
                0,
            )],
        );
        assert!(report.validate(&parent()).is_ok());

        report.postmessage.push(PostMessage::observe(
            1,
            "page",
            "opaque",
            &"x".repeat(MAX_DATA_SHAPE + 1),
            false,
        ));
        assert!(report.validate(&parent()).is_err());
        report.postmessage.pop();

        for _ in 0..MAX_POSTMESSAGE_PER_STATE {
            report.postmessage.push(PostMessage::observe(
                1,
                "page",
                "same-origin",
                "array[2]",
                false,
            ));
        }
        assert!(report.validate(&parent()).is_err());
        report.postmessage.truncate(1);

        let mut forged = Storage::observe(1, "session_storage", vec!["theme".into()], 0);
        forged.evidence_hash = crate::operations::hash(b"forged");
        report.storage.push(forged);
        assert!(report.validate(&parent()).is_err());
        report.storage.pop();

        let mut out_of_bounds = Storage::observe(1, "local_storage", vec!["theme".into()], 0);
        out_of_bounds.state = 2;
        let hash = storage_evidence(
            out_of_bounds.state,
            &out_of_bounds.area,
            &out_of_bounds.outcome,
            &out_of_bounds.confidence,
            &out_of_bounds.key_names,
            out_of_bounds.omitted_keys,
        );
        out_of_bounds.evidence_hash = hash;
        report.storage.push(out_of_bounds);
        assert!(report.validate(&parent()).is_err());
    }

    #[test]
    fn storage_key_bounds_and_not_observed_outcomes() {
        let many = (0..MAX_STORAGE_KEYS + 3)
            .map(|index| format!("k{index}"))
            .collect::<Vec<_>>();
        let row = Storage::observe(1, "local_storage", many, 0);
        assert_eq!(row.key_names.len(), MAX_STORAGE_KEYS);
        assert!(row.omitted_keys >= 3);
        let long = Storage::observe(1, "session_storage", vec!["y".repeat(200)], 0);
        assert!(long.key_names[0].starts_with(HASHED_STORAGE_KEY_PREFIX));
        assert!(long.key_names[0].len() <= 32);
        assert!(!long.key_names[0].contains("yyyy"));
        let unassessed = Storage::not_observed(1, "local_storage", "unsupported");
        assert_eq!(unassessed.outcome, "unsupported");
        assert_eq!(unassessed.confidence, "unassessed");
        assert!(unassessed.key_names.is_empty());
        let message = PostMessage::not_observed(1, "worker", "unsupported");
        assert_eq!(message.outcome, "unsupported");
        assert_eq!(message.origin_shape, "unobserved");
        assert!(!message.origin_checked);
    }

    #[test]
    fn empty_client_sections_serialize_away_for_disabled_path_parity() {
        let report = Report::default();
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("postmessage"));
        assert!(!json.contains("storage"));
        assert!(!json.contains("origin_shape"));
        assert!(!json.contains("key_names"));
        assert_eq!(
            json,
            r#"{"version":1,"status":"unassessed","isolation":"unix-ipc-only","requests":0,"bytes":0,"peak_memory_mib":0,"cpu_ms":0,"interactions":0,"omitted_events":0,"states":[],"events":[],"limitations":[]}"#
        );
        let populated = report_with(
            vec![PostMessage::observe(1, "page", "opaque", "string", false)],
            vec![],
        );
        let json = serde_json::to_string(&populated).unwrap();
        assert!(json.contains("postmessage"));
        assert!(!json.contains("\"storage\""));
    }

    #[test]
    fn data_shape_labels_are_structural_and_bounded() {
        for (shape, expected) in [
            ("null", true),
            ("string", true),
            ("array[3]", true),
            ("array[33]", false),
            ("array[]", false),
            ("object{type,id}", true),
            ("object{}", true),
            ("object{type,id,extra,more,keys,here,now,one,too}", false),
            ("object{type,id}", true),
            ("object{bad key}", false),
            ("secret-value", false),
        ] {
            assert_eq!(valid_data_shape(shape), expected, "{shape}");
        }
    }
}

#[cfg(test)]
mod workspace_preview_tests {
    use super::*;

    #[test]
    fn workspace_preview_never_truncates_exports_or_persistent_events() {
        #[derive(Serialize)]
        struct Ledger {
            #[serde(serialize_with = "serialize_events")]
            events: Vec<Event>,
        }
        let event: Event = serde_json::from_value(serde_json::json!({
            "state":1,"source":"document","path":"/","identity_hash":"fixture",
            "query_names":[],"method":"GET","resource_type":"document",
            "outcome":"captured","reason":"fixture","requested":true,
            "status_code":200,"bytes":1
        }))
        .unwrap();
        let ledger = Ledger {
            events: vec![event; 300],
        };
        let count = || {
            serde_json::to_value(&ledger).unwrap()["events"]
                .as_array()
                .unwrap()
                .len()
        };
        assert_eq!(count(), 300);
        with_event_preview(true, || {
            assert_eq!(count(), 256);
            with_event_preview(false, || assert_eq!(count(), 300));
            assert_eq!(count(), 256);
        });
        assert_eq!(count(), 300);
        assert_eq!(ledger.events.len(), 300);
    }
}

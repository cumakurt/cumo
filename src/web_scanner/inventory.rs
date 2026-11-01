// SPDX-License-Identifier: AGPL-3.0-only
//! Contract declarations and HTTP observations are separate evidence classes.
use super::{
    Config,
    contracts::{Catalog, Operation},
    frontier, policy, scope,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub path: String,
    pub dialect: String,
    pub operations: usize,
    pub blocked_refs: usize,
    pub omitted: usize,
    pub notes: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub identity_hash: String,
    pub path: String,
    pub state: String,
    pub reason: String,
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "super::is_zero")]
    pub session_generation: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub key: String,
    pub declaration: Operation,
    pub sources: Vec<String>,
    pub state: String,
    pub reason: String,
    pub status_code: Option<u16>,
    pub bindings: Vec<Binding>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Inventory {
    pub documents: Vec<Document>,
    pub operations: Vec<Observation>,
    pub omitted: usize,
}
impl Inventory {
    pub fn validate(&self) -> Result<(), String> {
        if self.documents.len() > 16 || self.operations.len() > 128 || self.omitted > 65536 {
            return Err("API inventory exceeds storage limits".into());
        }
        let mut keys = BTreeSet::new();
        let mut inputs = 0;
        for item in &self.operations {
            item.declaration.validate()?;
            if !item.bindings.is_empty() && item.reason != "conflicting_declarations" {
                let mut expected = item.clone();
                summarize(&mut expected);
                if expected.state != item.state
                    || expected.reason != item.reason
                    || expected.status_code != item.status_code
                {
                    return Err(
                        "API operation summary differs from concrete path observations".into(),
                    );
                }
            }
            let mut bindings = BTreeSet::new();
            if item.bindings.len() > 16
                || item.bindings.iter().any(|binding| {
                    !super::contracts::digest(&binding.identity_hash)
                        || !bindings.insert(&binding.identity_hash)
                        || !super::contracts::valid_path(&binding.path)
                        || !["not_assessed", "queued", "response_observed"]
                            .contains(&binding.state.as_str())
                        || !REASONS.contains(&binding.reason.as_str())
                        || binding
                            .status_code
                            .is_some_and(|code| !(200..=599).contains(&code))
                        || (binding.state == "response_observed") != binding.status_code.is_some()
                })
            {
                return Err("Invalid API concrete path observation".into());
            }
            inputs += item.declaration.inputs.len();
            if !super::contracts::digest(&item.key)
                || !keys.insert(&item.key)
                || item.sources.is_empty()
                || item.sources.len() > 4
                || item
                    .sources
                    .iter()
                    .any(|p| !super::contracts::valid_path(p))
                || !["not_assessed", "queued", "response_observed"].contains(&item.state.as_str())
                || !REASONS.contains(&item.reason.as_str())
                || item
                    .status_code
                    .is_some_and(|code| !(200..=599).contains(&code))
                || (item.state == "response_observed") != item.status_code.is_some()
            {
                return Err("Invalid API operation observation".into());
            }
        }
        if inputs > 1024 {
            return Err("API inventory input budget exceeded".into());
        }
        for document in &self.documents {
            // Reuse the strict catalog envelope validation for retained summaries.
            Catalog {
                version: 1,
                dialect: document.dialect.clone(),
                source_path: "/".into(),
                operations: vec![],
                blocked_refs: document.blocked_refs,
                omitted: document.omitted,
                notes: document.notes.clone(),
            }
            .validate()?;
            if !super::contracts::valid_path(&document.path) || document.operations > 64 {
                return Err("Invalid API document operation count".into());
            }
        }
        Ok(())
    }
}
const REASONS: &[&str] = &[
    "inventory_only",
    "unsupported_execution",
    "method_not_get",
    "incomplete_definition",
    "protected_or_unknown_security",
    "server_unresolved",
    "server_out_of_scope",
    "concrete_path_required",
    "required_input_unbound",
    "scope_or_path_policy",
    "discovery_disabled",
    "eligible_get",
    "frontier_or_budget",
    "response_only",
    "partial_response",
    "conflicting_declarations",
    "robots_excluded",
    "transport_failed",
];

/// Raw matching paths exist only during this bounded run; stored evidence uses display policy.
#[derive(Default)]
pub struct Tracker {
    declarations: BTreeMap<String, Operation>,
    pub targets: BTreeMap<String, Vec<String>>,
}
impl Tracker {
    pub fn ingest(
        &mut self,
        catalog: Catalog,
        config: &Config,
        scope: &scope::Scope,
        inventory: &mut Inventory,
    ) -> Vec<String> {
        self.ingest_context(catalog, config, scope, inventory, false)
    }
    pub fn ingest_context(
        &mut self,
        catalog: Catalog,
        config: &Config,
        scope: &scope::Scope,
        inventory: &mut Inventory,
        authenticated: bool,
    ) -> Vec<String> {
        if inventory.documents.len() >= 16 {
            inventory.omitted = inventory
                .omitted
                .saturating_add(catalog.operations.len() + 1)
                .min(65536);
            return vec![];
        }
        let source = policy::display(&catalog.source_path, config, false);
        inventory.documents.push(Document {
            path: source.clone(),
            dialect: catalog.dialect,
            operations: catalog.operations.len(),
            blocked_refs: catalog.blocked_refs,
            omitted: catalog.omitted,
            notes: catalog.notes,
        });
        let mut candidates = Vec::new();
        for operation in catalog.operations {
            let key = operation.key();
            if let Some(old) = self.declarations.get(&key) {
                if let Some(row) = inventory.operations.iter_mut().find(|row| row.key == key) {
                    if !row.sources.contains(&source) && row.sources.len() < 4 {
                        row.sources.push(source.clone());
                    }
                    if old != &operation {
                        for binding in &mut row.bindings {
                            binding.reason = "conflicting_declarations".into();
                            if binding.status_code.is_none() {
                                binding.state = "not_assessed".into();
                            }
                        }
                        row.reason = "conflicting_declarations".into();
                        row.declaration.complete = false;
                        row.declaration.security = "unknown".into();
                        if row.status_code.is_none() {
                            row.state = "not_assessed".into();
                        }
                        // Once conflicting, later repetitions cannot restore implicit permission.
                    }
                }
                continue;
            }
            if inventory.operations.len() >= config.max_api_operations
                || inventory
                    .operations
                    .iter()
                    .map(|row| row.declaration.inputs.len())
                    .sum::<usize>()
                    + operation.inputs.len()
                    > 1024
            {
                inventory.omitted = (inventory.omitted + 1).min(65536);
                continue;
            }
            let mut reason = eligibility(&operation, config, scope, authenticated);
            let paths = if reason == "eligible_get" {
                if operation.path.contains('{') {
                    config
                        .api_get_paths
                        .iter()
                        .filter(|path| super::contracts::template_matches(&operation.path, path))
                        .cloned()
                        .collect::<Vec<_>>()
                } else {
                    vec![operation.path.clone()]
                }
            } else {
                vec![]
            };
            let mut admitted = false;
            let mut bindings = Vec::new();
            for path in paths {
                let allowed = scope.resolve("/", &path).as_deref() == Some(path.as_str())
                    && policy::allows(config, &path)
                    && scope::navigable(&path);
                bindings.push(Binding {
                    identity_hash: frontier::hash(&path),
                    session_generation: 0,
                    path: policy::display(&path, config, false),
                    state: "not_assessed".into(),
                    reason: if allowed {
                        "eligible_get"
                    } else {
                        "scope_or_path_policy"
                    }
                    .into(),
                    status_code: None,
                });
                if scope.resolve("/", &path).as_deref() != Some(path.as_str())
                    || !policy::allows(config, &path)
                    || !scope::navigable(&path)
                {
                    reason = "scope_or_path_policy";
                    continue;
                }
                admitted = true;
                self.targets
                    .entry(path.clone())
                    .or_default()
                    .push(key.clone());
                candidates.push(path);
            }
            if admitted {
                reason = "eligible_get";
            }
            let mut shown = operation.clone();
            shown.path = policy::display(&shown.path, config, false);
            inventory.operations.push(Observation {
                key: key.clone(),
                declaration: shown,
                sources: vec![source.clone()],
                state: "not_assessed".into(),
                reason: reason.into(),
                status_code: None,
                bindings,
            });
            self.declarations.insert(key, operation);
        }
        candidates
    }
    pub fn update(
        &self,
        inventory: &mut Inventory,
        path: &str,
        state: &str,
        reason: &str,
        status: Option<u16>,
    ) {
        self.update_generation(inventory, path, state, reason, status, 0)
    }
    pub fn update_generation(
        &self,
        inventory: &mut Inventory,
        path: &str,
        state: &str,
        reason: &str,
        status: Option<u16>,
        generation: u64,
    ) {
        if let Some(keys) = self.targets.get(path) {
            for row in &mut inventory.operations {
                if keys.contains(&row.key) && row.reason != "conflicting_declarations" {
                    if let Some(binding) = row
                        .bindings
                        .iter_mut()
                        .find(|binding| binding.identity_hash == frontier::hash(path))
                    {
                        binding.state = state.into();
                        binding.reason = reason.into();
                        binding.status_code = status;
                        binding.session_generation = if status.is_some() { generation } else { 0 };
                    }
                    summarize(row);
                }
            }
        }
    }
    pub fn permitted(&self, inventory: &Inventory, path: &str) -> bool {
        self.targets.get(path).is_some_and(|keys| {
            inventory
                .operations
                .iter()
                .any(|row| keys.contains(&row.key) && row.reason != "conflicting_declarations")
        })
    }
}
fn eligibility(
    operation: &Operation,
    config: &Config,
    scope: &scope::Scope,
    authenticated: bool,
) -> &'static str {
    if operation.protocol != "openapi" {
        return "unsupported_execution";
    }
    if operation.method != "GET" {
        return "method_not_get";
    }
    if !operation.complete {
        return "incomplete_definition";
    }
    if operation.security != "public" && !(authenticated && operation.security == "protected") {
        return "protected_or_unknown_security";
    }
    if operation.server_kind == "unresolved" {
        return "server_unresolved";
    }
    if operation.server_kind == "absolute"
        && operation.server_origin_hash != frontier::hash(&scope.origin)
    {
        return "server_out_of_scope";
    }
    if operation.requires_body
        || operation
            .inputs
            .iter()
            .any(|input| input.required && input.location != "path")
    {
        return "required_input_unbound";
    }
    if operation.path.contains('{')
        && !config
            .api_get_paths
            .iter()
            .any(|path| super::contracts::template_matches(&operation.path, path))
    {
        return "concrete_path_required";
    }
    if !config.api_get_discovery {
        return "discovery_disabled";
    }
    "eligible_get"
}

pub fn summarize(row: &mut Observation) {
    if row.reason == "conflicting_declarations" {
        return;
    }
    if let Some(binding) = row
        .bindings
        .iter()
        .find(|binding| binding.state == "response_observed")
    {
        row.state = "response_observed".into();
        row.status_code = binding.status_code;
        row.reason = if row
            .bindings
            .iter()
            .all(|binding| binding.state == "response_observed")
        {
            "response_only"
        } else {
            "partial_response"
        }
        .into();
    } else if row.bindings.iter().any(|binding| binding.state == "queued") {
        row.state = "queued".into();
        row.reason = "eligible_get".into();
        row.status_code = None;
    } else if let Some(binding) = row.bindings.first() {
        row.state = "not_assessed".into();
        row.reason = binding.reason.clone();
        row.status_code = None;
    }
}

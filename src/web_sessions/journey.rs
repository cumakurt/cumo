// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit private browser workflows. Definitions and resolved values are never serialized.
use super::{flow, model::Input};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Program {
    pub initial: Checkpoint,
    pub steps: Vec<Step>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Checkpoint {
    pub path: String,
    #[serde(default)]
    pub fragment: Option<String>,
    pub element: Locator,
    #[serde(default)]
    pub contains: Option<Input>,
}
pub(crate) use crate::chromium::interaction::Locator;
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Step {
    pub action: Action,
    pub expect: Checkpoint,
}
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Action {
    Navigate { path: String },
    Click { element: Locator },
    Fill { element: Locator, value: Input },
}
#[derive(Clone, Copy)]
pub(crate) struct Requirements {
    pub steps: usize,
    pub interactions: usize,
    pub requests: usize,
}

pub(crate) struct Resolved {
    pub initial: Condition,
    pub steps: Vec<ResolvedStep>,
}
pub(crate) struct Condition {
    pub path: String,
    pub fragment: Option<String>,
    pub element: Locator,
    pub contains: Option<String>,
}
pub(crate) struct ResolvedStep {
    pub action: ResolvedAction,
    pub expect: Condition,
}
pub(crate) enum ResolvedAction {
    Navigate(String),
    Click(Locator),
    Fill(Locator, String),
}

fn validate_input(input: &Input, variables: &BTreeSet<&String>) -> Result<(), String> {
    match input {
        Input::Literal { value }
            if value.len() <= 8192
                && !value
                    .chars()
                    .any(|c| c.is_control() && !['\t', '\n', '\r'].contains(&c)) =>
        {
            Ok(())
        }
        Input::Variable { name } if variables.contains(name) => Ok(()),
        _ => {
            Err("Journey values require a bounded literal or a variable extracted by login".into())
        }
    }
}
impl Checkpoint {
    fn validate(&self, root: &str, variables: &BTreeSet<&String>) -> Result<(), String> {
        if !super::valid_path(&self.path)
            || !super::within(root, &self.path)
            || self.fragment.as_ref().is_some_and(|fragment| {
                !fragment.starts_with("#/") || !super::valid_path(&fragment[1..])
            })
        {
            return Err(
                "Journey checkpoints require an exact scoped path and optional #/ route".into(),
            );
        }
        self.element.validate()?;
        if let Some(input) = &self.contains {
            validate_input(input, variables)?;
            if matches!(input, Input::Literal { value } if value.is_empty()) {
                return Err("Journey text assertions require a nonempty marker".into());
            }
        }
        Ok(())
    }
    fn resolve(
        &self,
        values: &BTreeMap<String, String>,
        bytes: &mut usize,
    ) -> Result<Condition, String> {
        let contains = self
            .contains
            .as_ref()
            .map(|input| flow::input(input, values))
            .transpose()?;
        if contains.as_ref().is_some_and(String::is_empty) {
            return Err("Resolved journey text assertion is empty".into());
        }
        *bytes += contains.as_ref().map_or(0, String::len);
        Ok(Condition {
            path: self.path.clone(),
            fragment: self.fragment.clone(),
            element: self.element.clone(),
            contains,
        })
    }
}
impl Program {
    pub fn requirements(&self) -> Requirements {
        let navigations = self
            .steps
            .iter()
            .filter(|step| matches!(step.action, Action::Navigate { .. }))
            .count();
        Requirements {
            steps: self.steps.len(),
            interactions: self.steps.len() - navigations,
            // Initial collection/assertions + six identity checks per action/checkpoint.
            // A navigation needs at least one extra cache/HTTP identity check. Assets,
            // fresh collections, denials and refresh may require additional attempts.
            requests: 6 + 6 * self.steps.len() + navigations,
        }
    }
    pub fn validate(&self, root: &str, variables: &BTreeSet<&String>) -> Result<(), String> {
        if self.steps.is_empty() || self.steps.len() > 6 {
            return Err("Use one to six explicit browser journey steps".into());
        }
        self.initial.validate(root, variables)?;
        let size = |input: Option<&Input>| match input {
            Some(Input::Literal { value }) => value.len(),
            _ => 0,
        };
        let mut literal_bytes = size(self.initial.contains.as_ref());
        for step in &self.steps {
            step.expect.validate(root, variables)?;
            literal_bytes += size(step.expect.contains.as_ref());
            match &step.action {
                Action::Navigate { path } => {
                    if !super::valid_path(path) || !super::within(root, path) {
                        return Err(
                            "Journey navigation must stay within the declared session subtree"
                                .into(),
                        );
                    }
                }
                Action::Click { element } => element.validate()?,
                Action::Fill { element, value } => {
                    element.validate()?;
                    validate_input(value, variables)?;
                    literal_bytes += size(Some(value));
                }
            }
        }
        if literal_bytes > 32768 {
            return Err("Literal journey values exceed 32 KiB".into());
        }
        Ok(())
    }
    pub fn resolve(&self, values: &BTreeMap<String, String>) -> Result<Resolved, String> {
        let mut bytes = 0;
        let initial = self.initial.resolve(values, &mut bytes)?;
        let mut steps = Vec::new();
        for step in &self.steps {
            let action = match &step.action {
                Action::Navigate { path } => ResolvedAction::Navigate(path.clone()),
                Action::Click { element } => ResolvedAction::Click(element.clone()),
                Action::Fill { element, value } => {
                    let value = flow::input(value, values)?;
                    bytes += value.len();
                    ResolvedAction::Fill(element.clone(), value)
                }
            };
            steps.push(ResolvedStep {
                action,
                expect: step.expect.resolve(values, &mut bytes)?,
            });
        }
        if bytes > 32768 {
            return Err("Resolved journey values exceed 32 KiB".into());
        }
        Ok(Resolved { initial, steps })
    }
}

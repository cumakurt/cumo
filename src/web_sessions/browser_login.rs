// SPDX-License-Identifier: AGPL-3.0-only
//! Private finite browser login instructions. No credentials or selectors become workspace data.
mod engine;
pub(crate) mod permit;
use super::model::{Extraction, Input};
use crate::chromium::interaction::Locator;
use serde::Deserialize;
use std::collections::BTreeSet;

/// Fixed refusal shared by every explicit replay path, so a non-replayable program never
/// reaches the runtime or the transport.
pub(crate) const NOT_REPLAYABLE: &str = "Recorded login is not replayable; declare every mutating step as replay \"idempotent\" with an explicit restore instruction or recreate the session manually";
/// Fixed outcome when a declared revert program does not complete after a replayed
/// mutation. The session is never marked ready and no private detail is attached.
pub(crate) const RESTORATION_REQUIRED: &str = "restoration_required";
/// Explicit operator/author declaration that a mutating step may be executed again.
/// Undeclared is the serde default so existing programs keep their creation-time behavior
/// while remaining ineligible for explicit replay.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Replay {
    #[default]
    Undeclared,
    Idempotent,
}
/// Explicit restoration instruction that must accompany a replay declaration on a
/// mutating step. Absent means the step is not replayable.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Restore {
    /// The step is safe to run again with no cleanup.
    ReplaySafe,
    /// A bounded same-origin GET/POST program that restores prior observable state.
    RevertWith(Revert),
}
/// Bounded restoration program. The initial scoped GET is `start`; POSTs reuse the
/// existing one-use permit mechanism.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Revert {
    pub start: String,
    pub steps: Vec<RestoreStep>,
}
/// GET/POST restoration actions. No token extractions and no nested declarations.
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum RestoreStep {
    Navigate {
        path: String,
    },
    Fill {
        element: Locator,
        value: Input,
    },
    Click {
        element: Locator,
        #[serde(default)]
        permit: Option<permit::Permit>,
    },
    Submit {
        element: Locator,
        permit: permit::Permit,
    },
}
/// Upper bound on a declared revert program; larger programs cannot restore a prior
/// state without becoming an unbounded second journey.
pub(crate) const MAX_REVERT_STEPS: usize = 4;

fn validate_restore(
    root: &str,
    variables: &BTreeSet<&String>,
    restore: &Option<Restore>,
    bytes: &mut usize,
) -> Result<(), String> {
    let Some(restore) = restore else {
        return Ok(());
    };
    match restore {
        Restore::ReplaySafe => Ok(()),
        Restore::RevertWith(revert) => validate_revert(root, variables, revert, bytes),
    }
}

fn validate_revert(
    root: &str,
    variables: &BTreeSet<&String>,
    revert: &Revert,
    bytes: &mut usize,
) -> Result<(), String> {
    let scoped = |path: &str| super::valid_path(path) && super::within(root, path);
    if !scoped(&revert.start) {
        return Err("Declared revert programs must stay within the session subtree".into());
    }
    if revert.steps.is_empty() || revert.steps.len() > MAX_REVERT_STEPS {
        return Err("Declared revert programs require one to four explicit steps".into());
    }
    for step in &revert.steps {
        match step {
            RestoreStep::Navigate { path } => {
                if !scoped(path) {
                    return Err(
                        "Declared revert programs must stay within the session subtree".into(),
                    );
                }
            }
            RestoreStep::Fill { element, value } => {
                element.validate()?;
                match value {
                    Input::Literal { value }
                        if value.len() <= 8192 && !value.chars().any(char::is_control) =>
                    {
                        *bytes += value.len();
                    }
                    Input::Variable { name }
                        if super::model::name(name) && variables.contains(name) => {}
                    _ => {
                        return Err(
                            "Browser login values require bounded literals or variables extracted by preceding login steps".into(),
                        );
                    }
                }
            }
            RestoreStep::Click { element, permit } => {
                element.validate()?;
                if let Some(permit) = permit {
                    if !scoped(&permit.path) {
                        return Err(
                            "Declared revert programs must stay within the session subtree".into(),
                        );
                    }
                    permit.validate(root)?;
                }
            }
            RestoreStep::Submit { element, permit } => {
                element.validate()?;
                if !scoped(&permit.path) {
                    return Err(
                        "Declared revert programs must stay within the session subtree".into(),
                    );
                }
                permit.validate(root)?;
            }
        }
    }
    Ok(())
}

impl RestoreStep {
    /// Restore actions run through the same one-use permit engine as the main program.
    fn to_step(&self) -> Step {
        match self {
            Self::Navigate { path } => Step::Navigate {
                path: path.clone(),
                replay: Replay::Undeclared,
                restore: None,
            },
            Self::Fill { element, value } => Step::Fill {
                element: element.clone(),
                value: value.clone(),
                replay: Replay::Undeclared,
                restore: None,
            },
            Self::Click { element, permit } => Step::Click {
                element: element.clone(),
                permit: permit.clone(),
                replay: Replay::Undeclared,
                restore: None,
            },
            Self::Submit { element, permit } => Step::Submit {
                element: element.clone(),
                permit: permit.clone(),
                extract: Vec::new(),
                replay: Replay::Undeclared,
                restore: None,
            },
        }
    }
}

impl Revert {
    /// Project the declared restore program onto the existing isolated-renderer runner.
    pub(crate) fn program(&self) -> Program {
        Program {
            start: self.start.clone(),
            steps: self.steps.iter().map(RestoreStep::to_step).collect(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Program {
    pub start: String,
    pub steps: Vec<Step>,
}
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Step {
    Navigate {
        path: String,
        #[serde(default)]
        replay: Replay,
        #[serde(default)]
        restore: Option<Restore>,
    },
    Fill {
        element: Locator,
        value: Input,
        #[serde(default)]
        replay: Replay,
        #[serde(default)]
        restore: Option<Restore>,
    },
    Click {
        element: Locator,
        #[serde(default)]
        permit: Option<permit::Permit>,
        #[serde(default)]
        replay: Replay,
        #[serde(default)]
        restore: Option<Restore>,
    },
    Submit {
        element: Locator,
        permit: permit::Permit,
        /// Explicitly declared browser-response extractions; absent means none.
        #[serde(default)]
        extract: Vec<Extraction>,
        #[serde(default)]
        replay: Replay,
        #[serde(default)]
        restore: Option<Restore>,
    },
}
impl Program {
    pub fn count(&self) -> usize {
        self.steps.len()
    }
    /// Explicit replay is allowed only when every mutating step carries both the
    /// idempotent declaration and an explicit restore instruction. Creation-time
    /// execution never consults this.
    pub(crate) fn replayable(&self) -> bool {
        self.steps.iter().all(|step| match step {
            Step::Submit {
                replay, restore, ..
            } => *replay == Replay::Idempotent && restore.is_some(),
            Step::Click {
                permit: Some(_),
                replay,
                restore,
                ..
            } => *replay == Replay::Idempotent && restore.is_some(),
            Step::Navigate { restore, .. }
            | Step::Fill { restore, .. }
            | Step::Click {
                permit: None,
                restore,
                ..
            } => restore.is_none(),
        })
    }
    /// Revert programs for mutating steps that actually mutated during a completed
    /// replay run, in reverse step order so later mutations are undone first.
    pub(crate) fn reverts(&self) -> Vec<&Revert> {
        self.steps
            .iter()
            .rev()
            .filter_map(|step| match step {
                Step::Submit {
                    restore: Some(Restore::RevertWith(revert)),
                    ..
                } => Some(revert),
                Step::Click {
                    permit: Some(_),
                    restore: Some(Restore::RevertWith(revert)),
                    ..
                } => Some(revert),
                _ => None,
            })
            .collect()
    }
    /// Variables this program declares for its own later steps; never inferred.
    pub fn extracted(&self) -> impl Iterator<Item = &String> {
        self.steps
            .iter()
            .filter_map(|step| match step {
                Step::Submit { extract, .. } => Some(extract),
                _ => None,
            })
            .flat_map(|extract| extract.iter().map(|extraction| &extraction.variable))
    }
    pub fn validate(&self, root: &str, variables: &BTreeSet<&String>) -> Result<(), String> {
        let scoped = |path: &str| super::valid_path(path) && super::within(root, path);
        if !scoped(&self.start) || self.steps.is_empty() || self.steps.len() > 8 {
            return Err(
                "Browser login requires a scoped start and one to eight explicit steps".into(),
            );
        }
        let mut available = variables
            .iter()
            .map(|name| (*name).clone())
            .collect::<BTreeSet<_>>();
        let mut bytes = 0;
        for step in &self.steps {
            match step {
                Step::Navigate {
                    path,
                    replay,
                    restore,
                } => {
                    if !scoped(path) {
                        return Err(
                            "Browser login navigation exceeds the selected session subtree".into(),
                        );
                    }
                    if *replay != Replay::Undeclared || restore.is_some() {
                        return Err(
                            "Replay declarations are only valid for mutating browser login steps"
                                .into(),
                        );
                    }
                }
                Step::Fill {
                    element,
                    value,
                    replay,
                    restore,
                } => {
                    if *replay != Replay::Undeclared || restore.is_some() {
                        return Err(
                            "Replay declarations are only valid for mutating browser login steps"
                                .into(),
                        );
                    }
                    element.validate()?;
                    match value {
                        Input::Literal { value } if value.len() <= 8192 && !value.chars().any(char::is_control) => bytes += value.len(),
                        Input::Variable { name } if super::model::name(name) && available.contains(name) => {},
                        _ => return Err("Browser login values require bounded literals or variables extracted by preceding login steps".into()),
                    }
                }
                Step::Click {
                    element,
                    permit,
                    replay,
                    restore,
                } => {
                    element.validate()?;
                    match permit {
                        Some(permit) => {
                            permit.validate(root)?;
                            validate_restore(root, variables, restore, &mut bytes)?;
                        }
                        None if *replay != Replay::Undeclared || restore.is_some() => {
                            return Err(
                                "Replay declarations are only valid for mutating browser login steps"
                                    .into(),
                            );
                        }
                        None => {}
                    }
                }
                Step::Submit {
                    element,
                    permit,
                    extract,
                    restore,
                    ..
                } => {
                    element.validate()?;
                    permit.validate(root)?;
                    validate_restore(root, variables, restore, &mut bytes)?;
                    if extract.len() > 8 {
                        return Err(
                            "Browser login token extraction exceeds its declared bounds".into()
                        );
                    }
                    for extraction in extract {
                        if !super::model::name(&extraction.variable)
                            || !super::model::extraction_source(&extraction.from)
                        {
                            return Err("Invalid explicit token extraction".into());
                        }
                        // Re-extracting a name would silently overwrite a value that
                        // earlier steps may already have used.
                        if !available.insert(extraction.variable.clone()) {
                            return Err(
                                "Browser login token extraction variables must be unique".into()
                            );
                        }
                    }
                }
            }
        }
        if bytes > 32768 {
            return Err("Browser login literal values exceed 32 KiB".into());
        }
        if available.len() > 16 {
            return Err("Session programs allow at most 16 token variables".into());
        }
        Ok(())
    }
}

/// Private operator commands and previews remain attached to a live recording.
/// Implementations must bound waits and recheck cancellation and the overall deadline.
pub(super) trait RecordingStream {
    fn next(&mut self) -> Result<Option<Step>, String>;
    fn settled(&mut self, preview: crate::chromium::Preview) -> Result<(), String>;
    fn active(&self) -> bool;
    fn accounted(&mut self, _requests: usize, _bytes: usize) {}
}

pub(super) use engine::{record, restore, run};

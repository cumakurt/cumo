// SPDX-License-Identifier: AGPL-3.0-only
//! Public workflow evidence contains no private instructions, selectors or values.
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub steps: usize,
    pub runs: Vec<Run>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub context: usize,
    pub generation: u64,
    pub outcome: String,
    pub checkpoints: Vec<Checkpoint>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub step: usize,
    pub state: Option<usize>,
    pub outcome: String,
    pub reason: String,
}
impl Report {
    pub(super) fn validate(&self, browser: &super::Report) -> Result<(), String> {
        if !(1..=6).contains(&self.steps)
            || self.runs.is_empty()
            || self.runs.len() > browser.profile.states()
        {
            return Err("Invalid browser journey envelope".into());
        }
        let mut previous = 0;
        for run in &self.runs {
            let context = browser
                .contexts
                .iter()
                .find(|context| context.index == run.context)
                .ok_or("Journey has no matching browser context")?;
            if run.context <= previous
                || run.generation != context.generation
                || !["complete", "failed", "unassessed", "refreshed"]
                    .contains(&run.outcome.as_str())
                || run.checkpoints.is_empty()
                || run.checkpoints.len() > self.steps + 1
                || (run.outcome == "refreshed" && context.outcome != "refreshed")
            {
                return Err("Invalid browser journey context linkage".into());
            }
            previous = run.context;
            let mut previous_state = 0;
            for (index, checkpoint) in run.checkpoints.iter().enumerate() {
                let state = checkpoint.state.and_then(|sequence| {
                    browser
                        .states
                        .iter()
                        .find(|state| state.sequence == sequence)
                });
                let expected = match checkpoint.reason.as_str() {
                    "condition_matched" => "matched",
                    "condition_mismatch" | "action_rejected" => "failed",
                    "state_unavailable" | "policy_excluded" | "budget" | "interrupted"
                    | "session_changed" => "not_assessed",
                    _ => "",
                };
                if checkpoint.step != index
                    || expected.is_empty()
                    || checkpoint.outcome != expected
                    || (index + 1 < run.checkpoints.len() && checkpoint.outcome != "matched")
                    || (expected == "failed" && state.is_none())
                    || checkpoint.state.is_some() && state.is_none()
                    || state.is_some_and(|state| {
                        state.session_generation != run.generation
                            || state.sequence <= previous_state
                            || state.sequence < context.first_state
                            || state.sequence >= context.first_state + context.state_count
                    })
                    || (["condition_matched", "condition_mismatch"]
                        .contains(&checkpoint.reason.as_str())
                        && state
                            .is_none_or(|state| !state.dom_complete || state.dom_hash.is_none()))
                {
                    return Err("Invalid browser journey checkpoint evidence".into());
                }
                if let Some(state) = state {
                    previous_state = state.sequence;
                }
            }
            let last = run.checkpoints.last().unwrap();
            if (run.outcome == "complete")
                != (run.checkpoints.len() == self.steps + 1 && last.outcome == "matched")
                || (run.outcome == "failed") != (last.outcome == "failed")
                || (run.outcome == "refreshed") != (last.reason == "session_changed")
                || (["unassessed", "refreshed"].contains(&run.outcome.as_str())
                    && last.outcome != "not_assessed")
            {
                return Err("Journey outcome differs from its checkpoints".into());
            }
        }
        Ok(())
    }
}

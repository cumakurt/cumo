// SPDX-License-Identifier: AGPL-3.0-only
//! Typed private instructions become guarded CDP primitives and public checkpoint outcomes.
use super::*;
use crate::{
    web_scanner::browser::journey::{Checkpoint, Report, Run},
    web_sessions::journey::{Condition, Locator, Resolved, ResolvedAction},
};
#[derive(Clone, Copy)]
enum Phase {
    Check,
    Action,
    Done,
}
pub(super) struct Flow {
    program: Resolved,
    index: usize,
    phase: Phase,
    inflight: Option<Phase>,
    run: usize,
}
fn permitted(bridge: &Bridge<'_, '_>, path: &str) -> bool {
    bridge.state.scope.resolve(&bridge.base, path).as_deref() == Some(path)
        && bridge.allows(path)
        && !bridge.state.robots_blocked
        && bridge
            .state
            .robots
            .as_ref()
            .is_none_or(|robots| robots.allows(path))
}
pub(super) fn initialize(
    bridge: &mut Bridge<'_, '_>,
    program: Option<Resolved>,
) -> Result<(), Stop> {
    let Some(program) = program else {
        return Ok(());
    };
    if !permitted(bridge, &program.initial.path) || program.steps.iter().any(|step| {
        !permitted(bridge, &step.expect.path)
            || matches!(&step.action, ResolvedAction::Navigate(path) if !permitted(bridge, path))
    }) {
        bridge.note("Explicit browser journey conflicts with the selected scope/path/robots policy; no automatic interaction fallback was used");
        return Err(Stop::Initialization);
    }
    let steps = program.steps.len();
    let generation = bridge
        .renderer_generation
        .unwrap_or_else(|| bridge.generation());
    let report = bridge.report.journey.get_or_insert_with(|| Report {
        steps,
        runs: vec![],
    });
    if report.steps != steps {
        return Err(Stop::Initialization);
    }
    let run = report.runs.len();
    report.runs.push(Run {
        context: bridge.report.contexts.len() + 1,
        generation,
        outcome: "unassessed".into(),
        checkpoints: vec![],
    });
    bridge.report.version = 4;
    bridge.journey = Some(Flow {
        program,
        index: 0,
        phase: Phase::Check,
        inflight: None,
        run,
    });
    bridge.note("Explicit private browser workflow replaces automatic interactions for this role; checkpoints match scoped URL/DOM conditions, not vulnerability or server-side business-state proof");
    Ok(())
}
fn row(
    bridge: &mut Bridge<'_, '_>,
    flow: &mut Flow,
    outcome: &str,
    reason: &str,
    state: Option<usize>,
) {
    let report = bridge.report.journey.as_mut().expect("initialized journey");
    let run = &mut report.runs[flow.run];
    let step = run.checkpoints.len();
    run.checkpoints.push(Checkpoint {
        step,
        state,
        outcome: outcome.into(),
        reason: reason.into(),
    });
    if outcome == "failed" {
        run.outcome = "failed".into();
        flow.phase = Phase::Done;
    } else if outcome == "not_assessed" {
        run.outcome = "unassessed".into();
        flow.phase = Phase::Done;
    } else if step == report.steps {
        run.outcome = "complete".into();
        flow.phase = Phase::Done;
    }
}
fn current_state(bridge: &Bridge<'_, '_>, flow: &Flow) -> Option<usize> {
    let generation = bridge.report.journey.as_ref()?.runs[flow.run].generation;
    bridge
        .report
        .states
        .iter()
        .find(|state| state.sequence == bridge.sequence && state.session_generation == generation)
        .map(|state| state.sequence)
}
pub(super) fn command(bridge: &mut Bridge<'_, '_>) -> Option<ScriptedCommand> {
    if bridge.halted {
        return None;
    }
    let mut flow = bridge.journey.take()?;
    let command = if matches!(flow.phase, Phase::Done)
        || flow.inflight.is_some()
        || !bridge.check_identity()
    {
        None
    } else {
        match flow.phase {
            Phase::Check => {
                let state = current_state(bridge, &flow).and_then(|sequence| {
                    bridge
                        .report
                        .states
                        .iter()
                        .find(|state| state.sequence == sequence)
                });
                if state.is_none_or(|state| !state.dom_complete || state.dom_hash.is_none()) {
                    let state = current_state(bridge, &flow);
                    row(
                        bridge,
                        &mut flow,
                        "not_assessed",
                        "state_unavailable",
                        state,
                    );
                    None
                } else {
                    let condition = if flow.index == 0 {
                        &flow.program.initial
                    } else {
                        &flow.program.steps[flow.index - 1].expect
                    };
                    flow.inflight = Some(Phase::Check);
                    Some(ScriptedCommand::Check(check_script(
                        condition,
                        &bridge.state.scope.origin,
                    )))
                }
            }
            Phase::Action => {
                let workflow = bridge.state.config.browser.profile
                    == crate::web_scanner::browser::Profile::Workflow;
                if (!workflow && bridge.depth >= bridge.state.config.max_depth) || !bridge.quota() {
                    row(bridge, &mut flow, "not_assessed", "budget", None);
                    None
                } else {
                    let action = &flow.program.steps[flow.index].action;
                    let command =
                        match action {
                            ResolvedAction::Navigate(path) => {
                                if !workflow {
                                    bridge.depth += 1;
                                }
                                ScriptedCommand::Navigate(format!(
                                    "{}{path}",
                                    bridge.state.scope.origin
                                ))
                            }
                            ResolvedAction::Click(element) => ScriptedCommand::Interact(
                                action_script(element, None, &bridge.state.scope.origin),
                            ),
                            ResolvedAction::Fill(element, value) => ScriptedCommand::Interact(
                                action_script(element, Some(value), &bridge.state.scope.origin),
                            ),
                        };
                    flow.index += 1;
                    flow.inflight = Some(Phase::Action);
                    Some(command)
                }
            }
            Phase::Done => None,
        }
    };
    bridge.journey = Some(flow);
    command
}
pub(super) fn result(bridge: &mut Bridge<'_, '_>, success: bool) {
    let Some(mut flow) = bridge.journey.take() else {
        return;
    };
    let Some(phase) = flow.inflight.take() else {
        bridge.journey = Some(flow);
        return;
    };
    let live = bridge.check_identity();
    if !live {
        bridge.journey = Some(flow);
        return;
    }
    let state = current_state(bridge, &flow);
    if !success {
        row(
            bridge,
            &mut flow,
            "failed",
            if matches!(phase, Phase::Check) {
                "condition_mismatch"
            } else {
                "action_rejected"
            },
            state,
        );
        bridge.note(
            "An explicit browser journey action/checkpoint failed; later steps were not executed",
        );
    } else if matches!(phase, Phase::Check) {
        row(bridge, &mut flow, "matched", "condition_matched", state);
        if !matches!(flow.phase, Phase::Done) {
            flow.phase = Phase::Action;
        }
    } else {
        flow.phase = Phase::Check;
    }
    bridge.journey = Some(flow);
}
pub(super) fn finish(bridge: &mut Bridge<'_, '_>, refreshed: bool, reason: &str) {
    let Some(mut flow) = bridge.journey.take() else {
        return;
    };
    if !matches!(flow.phase, Phase::Done) {
        row(bridge, &mut flow, "not_assessed", reason, None);
        if refreshed {
            bridge.report.journey.as_mut().unwrap().runs[flow.run].outcome = "refreshed".into();
        }
        bridge.note("Explicit browser journey ended before all checkpoints; remaining work was not assessed");
    }
    bridge.journey = Some(flow);
}
fn check_script(condition: &Condition, origin: &str) -> String {
    crate::chromium::interaction::check(
        &condition.element,
        origin,
        &condition.path,
        condition.fragment.as_deref(),
        condition.contains.as_deref(),
    )
}
fn action_script(element: &Locator, value: Option<&str>, origin: &str) -> String {
    crate::chromium::interaction::action(element, value, origin)
}

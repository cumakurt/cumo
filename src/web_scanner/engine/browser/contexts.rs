// SPDX-License-Identifier: AGPL-3.0-only
//! Fresh renderers after verified refresh; counters and evidence offsets never restart.
use super::*;
use crate::web_scanner::browser::Config as BrowserConfig;

pub(super) fn run(bridge: &mut Bridge<'_, '_>, config: &BrowserConfig, deadline: Instant) {
    let full_site = bridge.state.config.full_site && bridge.state.transport.is_none();
    loop {
        let before = bridge.report.states.len();
        let frontier_before = (
            bridge.state.frontier.queue.len(),
            bridge.state.report.coverage.admitted,
            bridge
                .state
                .frontier
                .queue
                .front()
                .map(|job| job.path.clone()),
        );
        bridge.sequence_offset = before;
        let generation = bridge.generation();
        let limits = Limits {
            states: if full_site {
                usize::MAX
            } else {
                config.max_states - before
            },
            interactions: if full_site {
                usize::MAX
            } else {
                config
                    .max_interactions
                    .saturating_sub(bridge.report.interactions)
            },
            settle_ms: config.settle_ms,
            memory_mib: config.max_memory_mib,
            cpu_seconds: if full_site {
                config.max_cpu_seconds
            } else {
                (config.max_cpu_seconds * 1000).saturating_sub(bridge.report.cpu_ms) / 1000
            },
        };
        let outcome = Driver::run(bridge, limits, deadline);
        bridge.report.peak_memory_mib = bridge.report.peak_memory_mib.max(outcome.peak_memory_mib);
        bridge.report.cpu_ms += outcome.cpu_ms;
        bridge.report.interactions += outcome.interactions;
        // Full-site rendering discovers forms and query inputs only after the static
        // crawl has finished. Verify each new batch before the renderer rotates, so
        // findings do not wait for the entire browser frontier to drain.
        if full_site
            && !bridge.cancelled
            && (bridge.active)()
            && Instant::now() < deadline
            && bridge.state.report.surfaces.len() > bridge.state.verified_surface_count
        {
            bridge
                .state
                .verify_discovered(bridge.endpoint, deadline, &mut *bridge.active);
            bridge
                .state
                .verify_declared(bridge.endpoint, deadline, &mut *bridge.active);
            bridge.state.live_phase("browser");
        }
        let refreshed = bridge.restart_requested
            && !bridge.cancelled
            && matches!(outcome.stop, Stop::Complete | Stop::Cancelled);
        super::journey::finish(
            bridge,
            refreshed,
            if refreshed {
                "session_changed"
            } else {
                "interrupted"
            },
        );
        if bridge.state.transport.is_some() {
            bridge.report.contexts.push(Epoch {
                index: bridge.report.contexts.len() + 1,
                generation: bridge.renderer_generation.unwrap_or(generation),
                first_state: before + 1,
                state_count: bridge.report.states.len() - before,
                interactions: outcome.interactions,
                cpu_ms: outcome.cpu_ms,
                peak_memory_mib: outcome.peak_memory_mib,
                outcome: if refreshed {
                    "refreshed"
                } else if bridge.cancelled {
                    "cancelled"
                } else if outcome.stop == Stop::Complete {
                    "observed"
                } else if outcome.states == 0 {
                    "unassessed"
                } else {
                    "limited"
                }
                .into(),
            });
        }
        if refreshed {
            bridge.note("Verified session refresh ended the previous renderer; a fresh context uses current variables and cookies");
            let remaining = config.max_states > bridge.report.states.len()
                && config.max_cpu_seconds * 1000 >= bridge.report.cpu_ms + 1000
                && bridge.report.events.len() < config.max_events
                && Instant::now() < deadline
                && bridge.quota()
                && bridge
                    .state
                    .transport
                    .as_ref()
                    .is_some_and(|transport| transport.live());
            if !remaining {
                bridge.note("Shared state, event, CPU, HTTP, session or time allowance prevented a fresh browser context");
                break;
            }
            if !bridge.state.frontier.restart_generation(
                &bridge.state.seed,
                bridge.state.config,
                &mut bridge.state.report.coverage,
            ) {
                bridge.note(
                    "The refreshed seed could not be readmitted under the existing frontier policy",
                );
                break;
            }
            bridge.cache.clear();
            bridge.dom_seen.clear();
            bridge.journey = None;
            bridge.renderer_generation = None;
            bridge.restart_requested = false;
            bridge.halted = false;
            bridge.depth = 0;
            bridge.base = bridge.state.seed.clone();
            if !refresh_controls(bridge, deadline) {
                break;
            }
            if !bridge.quota() || Instant::now() >= deadline {
                bridge.note("Shared allowance ended while refreshing catch-all controls");
                break;
            }
            continue;
        }
        if full_site
            && !bridge.cancelled
            && !bridge.halted
            && !bridge.state.frontier.queue.is_empty()
            && (bridge.active)()
            && Instant::now() < deadline
            && matches!(
                outcome.stop,
                Stop::Complete | Stop::Cpu | Stop::Memory | Stop::Profile
            )
        {
            let frontier_after = (
                bridge.state.frontier.queue.len(),
                bridge.state.report.coverage.admitted,
                bridge
                    .state
                    .frontier
                    .queue
                    .front()
                    .map(|job| job.path.clone()),
            );
            if frontier_after == frontier_before {
                bridge.note("Renderer made no frontier progress; remaining states are unassessed rather than retried indefinitely");
                bridge.report.status = if bridge.report.states.is_empty() {
                    "unassessed"
                } else {
                    "limited"
                }
                .into();
                break;
            }
            // Renderer allowances protect one process, not the whole site. The
            // durable frontier and evidence survive rotation to a fresh renderer.
            if outcome.stop != Stop::Complete {
                bridge
                    .note("One renderer required recycling; affected DOM states remain unassessed");
            }
            bridge.cache.clear();
            bridge.renderer_generation = None;
            bridge.journey = None;
            continue;
        }
        if let Stop::Unsupported(method) = outcome.stop {
            bridge.note(&format!("CDP command {method} is unavailable for an attached target; affected execution remains unassessed"));
        }
        if bridge.cancelled {
            bridge.report.status = "cancelled".into();
            bridge.state.report.status = "cancelled".into();
        } else if outcome.stop != Stop::Complete {
            bridge.report.status = if bridge.report.states.is_empty() {
                "unassessed"
            } else {
                "limited"
            }
            .into();
            bridge.note(match outcome.stop {
                Stop::Unavailable=>"Chromium or required process/network isolation is unavailable; no unsafe fallback was used",
                Stop::Memory=>"Browser aggregate RSS threshold exceeded; isolated process group terminated",
                Stop::Cpu=>"Browser aggregate CPU budget exceeded; isolated process group terminated",
                Stop::Initialization=>"Explicit browser initialization failed; no document state was accepted",
                Stop::Profile=>"Browser profile storage threshold exceeded; isolated process group terminated",
                Stop::ProcessLimit=>"Browser target/process limit exceeded; isolated process group terminated",
                Stop::Deadline=>"Shared discovery deadline reached",Stop::EventLimit=>"Browser protocol/message budget reached",
                _=>"Browser execution stopped before complete DOM/event collection",
            });
        }
        break;
    }
    if !full_site
        && (bridge.report.states.len() >= config.max_states
            || (bridge.report.interactions >= config.max_interactions
                && config.max_interactions > 0))
    {
        bridge.note("Configured browser state/interaction boundary reached; further application states remain unassessed");
    }
}
fn refresh_controls(bridge: &mut Bridge<'_, '_>, deadline: Instant) -> bool {
    bridge.state.controls.clear();
    if !bridge.state.config.soft404_checks {
        return true;
    }
    let nonce = crate::operations::id("control");
    for index in 0..2 {
        if !bridge.quota() || Instant::now() >= deadline {
            break;
        }
        let path = format!("{}/.cumo-absent-{nonce}-{index}", bridge.state.scope.root);
        let Some(job) = bridge.state.prefix(path, Kind::Control) else {
            continue;
        };
        let before = bridge.state.report.requests;
        let response = bridge
            .state
            .collect(bridge.endpoint, &job, deadline, &mut *bridge.active);
        match response {
            Ok(response) => {
                let throttled = matches!(response.status, 429 | 503);
                bridge.state.report.bytes += response.collected_bytes;
                bridge.state.consume(&job, response);
                if throttled {
                    bridge.throttled = true;
                    bridge.note("Origin throttled during refreshed catch-all controls; browser restart deferred");
                    return false;
                }
            }
            Err(_) => {
                bridge.state.report.coverage.failures +=
                    usize::from(bridge.state.report.requests > before);
                bridge.state.controls.clear();
                bridge
                    .note("Session scope, identity or budget stopped refreshed catch-all controls");
                return false;
            }
        }
    }
    if bridge.state.controls.len() != 2 {
        bridge.note(
            "Fresh-generation catch-all controls were incomplete; no old baseline was reused",
        );
    }
    true
}

// SPDX-License-Identifier: AGPL-3.0-only
//! Process-wide admission for scan workers.
//!
//! Each workspace scheduler can otherwise start up to its own task limit, so a
//! busy workspace could monopolise the process budget of worker threads, sockets
//! and browser capacity. This module bounds the whole process and serves waiting
//! workspaces fairly: a workspace that holds no slots is admitted before a
//! workspace that already holds slots, and among equals the waiting queue is FIFO.
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock},
};

/// Upper bound on scan workers executing across every workspace in the process.
pub const MAX_PROCESS_SCAN_WORKERS: usize = 32;
/// Upper bound on scan workers inside one workspace. Mirrors the scheduler limit.
pub const MAX_WORKSPACE_SCAN_WORKERS: usize = 8;

const _: () = assert!(MAX_WORKSPACE_SCAN_WORKERS == crate::scanner::MAX_ACTIVE_TASKS);

#[derive(Clone, Copy, Debug)]
struct Limits {
    process: usize,
    workspace: usize,
}

#[derive(Default)]
struct State {
    /// Slots currently held by each workspace.
    active: BTreeMap<String, usize>,
    /// Workspaces that failed an admission attempt and still have waiting work.
    waiting: VecDeque<String>,
    /// Incremented when a workspace is cleared so stale permits cannot release
    /// slots that were admitted after the clear.
    generations: BTreeMap<String, u64>,
    total: usize,
}

/// A bounded, fair admission controller for scan workers.
pub struct Admission {
    limits: Limits,
    state: Mutex<State>,
    /// Signals capacity changes to any waiter added later. The scheduler itself
    /// uses the non-blocking [`Admission::try_admit`] path.
    changed: Condvar,
}

impl Admission {
    /// Creates a controller with explicit budgets. Both values must be non-zero.
    pub fn with_limits(max_process: usize, max_per_workspace: usize) -> Arc<Self> {
        assert!(
            max_process > 0 && max_per_workspace > 0,
            "scan admission budgets must be non-zero"
        );
        Arc::new(Self {
            limits: Limits {
                process: max_process,
                workspace: max_per_workspace,
            },
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
        })
    }

    /// Attempts to reserve one slot for `workspace_id` without blocking.
    ///
    /// Returns `None` when the process or workspace budget is exhausted, or when
    /// another waiting workspace must be served first. The workspace is kept in
    /// the fair queue so a later call or a release can admit it.
    pub fn try_admit(self: &Arc<Self>, workspace_id: &str) -> Option<Permit> {
        let mut state = self.lock();
        let held = state.active.get(workspace_id).copied().unwrap_or_default();
        if state.total >= self.limits.process || held >= self.limits.workspace {
            Self::enqueue(&mut state, workspace_id);
            return None;
        }
        let zero_slot_waiter = state
            .waiting
            .iter()
            .find(|waiting| state.active.get(*waiting).copied().unwrap_or_default() == 0)
            .cloned();
        if let Some(waiter) = zero_slot_waiter {
            // A workspace with no slots always ranks ahead of slot holders.
            if waiter != workspace_id {
                Self::enqueue(&mut state, workspace_id);
                return None;
            }
        } else if held > 0
            && let Some(front) = state.waiting.front()
            && front != workspace_id
        {
            // Among workspaces that already hold slots, preserve queue order.
            Self::enqueue(&mut state, workspace_id);
            return None;
        }
        state.waiting.retain(|waiting| waiting != workspace_id);
        *state.active.entry(workspace_id.to_owned()).or_default() += 1;
        state.total += 1;
        let generation = *state
            .generations
            .entry(workspace_id.to_owned())
            .or_default();
        Some(Permit {
            admission: Arc::clone(self),
            workspace_id: workspace_id.to_owned(),
            generation,
        })
    }

    /// Releases every slot held by `workspace_id` and forgets its queued work.
    ///
    /// Used when a workspace shuts down or is deleted. Permits dropped after
    /// this call belong to an older generation and cannot release new slots.
    pub fn release_workspace(&self, workspace_id: &str) {
        let mut state = self.lock();
        let held = state.active.remove(workspace_id).unwrap_or_default();
        state.total = state.total.saturating_sub(held);
        state.waiting.retain(|waiting| waiting != workspace_id);
        let generation = state
            .generations
            .entry(workspace_id.to_owned())
            .or_default();
        *generation = generation.wrapping_add(1);
        self.changed.notify_all();
    }

    /// Removes `workspace_id` from the waiting queue without touching its slots.
    ///
    /// The scheduler calls this when it has no runnable queued work, so an idle
    /// workspace cannot keep serving as the zero-slot waiter that blocks others.
    pub fn withdraw(&self, workspace_id: &str) {
        let mut state = self.lock();
        state.waiting.retain(|waiting| waiting != workspace_id);
        self.changed.notify_all();
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn enqueue(state: &mut State, workspace_id: &str) {
        if !state.waiting.iter().any(|waiting| waiting == workspace_id) {
            state.waiting.push_back(workspace_id.to_owned());
        }
    }

    fn release(&self, workspace_id: &str, generation: u64) {
        let mut state = self.lock();
        if state
            .generations
            .get(workspace_id)
            .copied()
            .unwrap_or_default()
            != generation
        {
            return;
        }
        let mut released = false;
        if let Some(held) = state.active.get_mut(workspace_id)
            && *held > 0
        {
            *held -= 1;
            released = true;
        }
        if released {
            state.total = state.total.saturating_sub(1);
            if state
                .active
                .get(workspace_id)
                .is_some_and(|held| *held == 0)
            {
                state.active.remove(workspace_id);
            }
        }
        self.changed.notify_all();
    }
}

/// RAII reservation of one process-wide scan worker slot.
pub struct Permit {
    admission: Arc<Admission>,
    workspace_id: String,
    generation: u64,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.admission.release(&self.workspace_id, self.generation);
    }
}

fn process() -> &'static Arc<Admission> {
    static PROCESS: OnceLock<Arc<Admission>> = OnceLock::new();
    PROCESS.get_or_init(|| {
        Admission::with_limits(MAX_PROCESS_SCAN_WORKERS, MAX_WORKSPACE_SCAN_WORKERS)
    })
}

/// Reserves one slot from the process-wide default budget.
pub fn try_admit(workspace_id: &str) -> Option<Permit> {
    process().try_admit(workspace_id)
}

/// Releases every default-budget slot for a workspace that is shutting down.
pub fn release_workspace(workspace_id: &str) {
    process().release_workspace(workspace_id);
}

/// Removes a workspace from the default-budget waiting queue.
pub fn withdraw(workspace_id: &str) {
    process().withdraw(workspace_id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn global_cap_is_enforced_under_concurrency() {
        let admission = Admission::with_limits(4, 4);
        let start = Arc::new(Barrier::new(16));
        let hold = Arc::new(Barrier::new(16));
        let admitted = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();
        for index in 0..16 {
            let admission = Arc::clone(&admission);
            let start = Arc::clone(&start);
            let hold = Arc::clone(&hold);
            let admitted = Arc::clone(&admitted);
            workers.push(std::thread::spawn(move || {
                start.wait();
                let permit = admission.try_admit(&format!("workspace-{}", index % 4));
                if permit.is_some() {
                    admitted.fetch_add(1, Ordering::SeqCst);
                }
                // Keep admitted permits alive until every attempt has finished.
                hold.wait();
                drop(permit);
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(admitted.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn per_workspace_cap_is_enforced_and_released_on_drop() {
        let admission = Admission::with_limits(8, 2);
        let first = admission.try_admit("a").expect("first slot");
        let second = admission.try_admit("a").expect("second slot");
        assert!(admission.try_admit("a").is_none());
        let other = admission.try_admit("b").expect("other workspace slot");
        drop(first);
        let third = admission.try_admit("a").expect("released slot");
        drop((second, third, other));
    }

    #[test]
    fn waiting_workspace_without_slots_is_served_before_slot_holder() {
        let admission = Admission::with_limits(2, 2);
        let first = admission.try_admit("a").expect("first slot");
        let second = admission.try_admit("a").expect("second slot");
        assert!(admission.try_admit("b").is_none());
        assert!(admission.try_admit("a").is_none());
        drop(first);
        // "b" has no slots and must go before "a", which already holds one and
        // queued first for an additional slot.
        let b = admission
            .try_admit("b")
            .expect("zero-slot workspace must be served first");
        assert!(admission.try_admit("a").is_none());
        drop((second, b));
    }

    #[test]
    fn permit_drop_releases_exactly_one_slot() {
        let admission = Admission::with_limits(1, 1);
        let permit = admission.try_admit("a").expect("only slot");
        assert!(admission.try_admit("a").is_none());
        drop(permit);
        let again = admission.try_admit("a").expect("released slot");
        assert!(admission.try_admit("a").is_none());
        drop(again);
    }

    #[test]
    fn withdrawing_an_idle_workspace_unblocks_another() {
        let admission = Admission::with_limits(1, 1);
        let held = admission.try_admit("a").expect("only slot");
        assert!(admission.try_admit("canceled").is_none());
        admission.withdraw("canceled");
        drop(held);
        let other = admission
            .try_admit("c")
            .expect("stale waiter must not block a fresh workspace");
        drop(other);
    }

    #[test]
    fn clearing_workspace_releases_slots_and_ignores_stale_permits() {
        let admission = Admission::with_limits(2, 2);
        let stale_first = admission.try_admit("a").expect("first slot");
        let stale_second = admission.try_admit("a").expect("second slot");
        assert!(admission.try_admit("b").is_none());
        admission.release_workspace("a");
        let first = admission.try_admit("b").expect("cleared slot one");
        let second = admission.try_admit("b").expect("cleared slot two");
        assert!(admission.try_admit("b").is_none());
        // Dropping permits from before the clear must not free "b" slots.
        drop((stale_first, stale_second));
        assert!(admission.try_admit("b").is_none());
        drop((first, second));
    }
}

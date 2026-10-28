// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in local-link broadcast/multicast discovery orchestrator.
//!
//! Returned peer addresses and names are advertisements only. Callers must not
//! enqueue them as scan targets or follow them automatically.
use crate::{
    native_broadcast_scope::{DEFAULT_WINDOW, Scope},
    protocol_checks::ResultRow,
};
use std::time::Duration;

/// Run the local-link discovery cohorts once for an explicitly selected interface.
pub fn discover(
    interface: &str,
    window: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if let Err(reason) = crate::native_broadcast_scope::require_interface(interface) {
        return vec![crate::native_broadcast_scope::unassessed(
            "native-local-broadcast-scope",
            "Local broadcast discovery",
            &reason,
        )];
    }
    let window = if window.is_zero() {
        DEFAULT_WINDOW
    } else {
        window.min(DEFAULT_WINDOW)
    };
    let mut scope = Scope {
        interface,
        window,
        active,
    };
    let mut rows = Vec::new();
    rows.extend(crate::native_broadcast_infra::discover(&mut scope));
    rows.extend(crate::native_broadcast_routing::discover(&mut scope));
    rows.extend(crate::native_broadcast_desktop::discover(&mut scope));
    rows
}

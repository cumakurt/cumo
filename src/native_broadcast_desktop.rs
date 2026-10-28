// SPDX-License-Identifier: AGPL-3.0-only
//! Cohort Agent C aggregator: desktop / name / UPnP-family broadcasts.
use crate::{native_broadcast_scope::Scope, protocol_checks::ResultRow};

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let mut rows = Vec::new();
    rows.extend(crate::native_broadcast_hid::discover(scope));
    rows.extend(crate::native_broadcast_netbios_mb::discover(scope));
    rows.extend(crate::native_broadcast_pcanywhere::discover(scope));
    rows.extend(crate::native_broadcast_pcduo::discover(scope));
    rows.extend(crate::native_broadcast_sonicwall::discover(scope));
    rows.extend(crate::native_broadcast_upnp::discover(scope));
    rows.extend(crate::native_broadcast_versant::discover(scope));
    rows.extend(crate::native_broadcast_wpad::discover(scope));
    rows.extend(crate::native_broadcast_wsdd::discover(scope));
    rows.extend(crate::native_broadcast_xdmcp::discover(scope));
    rows.extend(crate::native_llmnr_resolve::discover(scope));
    rows.extend(crate::native_lltd_discovery::discover(scope));
    rows
}

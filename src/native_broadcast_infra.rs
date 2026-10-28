// SPDX-License-Identifier: AGPL-3.0-only
//! Cohort Agent A aggregator: infra / print / DB local broadcasts.
use crate::{native_broadcast_scope::Scope, protocol_checks::ResultRow};

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let mut rows = Vec::new();
    rows.extend(crate::native_broadcast_ataoe::discover(scope));
    rows.extend(crate::native_broadcast_bjnp::discover(scope));
    rows.extend(crate::native_broadcast_db2::discover(scope));
    rows.extend(crate::native_broadcast_dhcp::discover(scope));
    rows.extend(crate::native_broadcast_dhcp6::discover(scope));
    rows.extend(crate::native_broadcast_dns_sd::discover(scope));
    rows.extend(crate::native_broadcast_dropbox::discover(scope));
    rows.extend(crate::native_broadcast_jenkins::discover(scope));
    rows.extend(crate::native_broadcast_mssql::discover(scope));
    rows.extend(crate::native_broadcast_networker::discover(scope));
    rows.extend(crate::native_broadcast_novell::discover(scope));
    rows.extend(crate::native_broadcast_sybase::discover(scope));
    rows.extend(crate::native_broadcast_tellstick::discover(scope));
    rows
}

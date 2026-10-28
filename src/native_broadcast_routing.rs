// SPDX-License-Identifier: AGPL-3.0-only
//! Cohort Agent B aggregator: routing / multicast / EAP local discovery.
use crate::{native_broadcast_scope::Scope, protocol_checks::ResultRow};

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let mut rows = Vec::new();
    rows.extend(crate::native_broadcast_eigrp::discover(scope));
    rows.extend(crate::native_broadcast_igmp::discover(scope));
    rows.extend(crate::native_broadcast_ospf::discover(scope));
    rows.extend(crate::native_broadcast_pim::discover(scope));
    rows.extend(crate::native_broadcast_rip::discover(scope));
    rows.extend(crate::native_broadcast_ripng::discover(scope));
    rows.extend(crate::native_broadcast_ping::discover(scope));
    rows.extend(crate::native_broadcast_pppoe::discover(scope));
    rows.extend(crate::native_broadcast_listener::discover(scope));
    rows.extend(crate::native_mrinfo::discover(scope));
    rows.extend(crate::native_mtrace::discover(scope));
    rows.extend(crate::native_mcast_profinet::discover(scope));
    rows.extend(crate::native_eap_info::discover(scope));
    rows.extend(crate::native_ipv6_mld_list::discover(scope));
    rows.extend(crate::native_targets_mcast_echo::discover(scope));
    rows.extend(crate::native_targets_mcast_invalid::discover(scope));
    rows.extend(crate::native_targets_mcast_mld::discover(scope));
    rows.extend(crate::native_targets_mcast_slaac::discover(scope));
    rows.extend(crate::native_targets_sniffer::discover(scope));
    rows.extend(crate::native_url_snarf::discover(scope));
    rows
}

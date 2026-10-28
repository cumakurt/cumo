// SPDX-License-Identifier: AGPL-3.0-only
//! Cohort Agent D aggregator: unicast safe discovery checks.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::time::Duration;

/// Run unicast-safe discovery checks that do not use the local broadcast flag.
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut rows = Vec::new();
    rows.extend(crate::native_db2_das::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_eppc::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_firewalk::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_firewall_bypass::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_ip_forward::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_ipidseq::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_ipv6_nodeinfo::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_natpmp_map::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_conficker::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_path_mtu::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_qscan::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_smb_mbenum::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows.extend(crate::native_sniffer_detect::probe_on(
        endpoint,
        timeout,
        &mut *active,
    ));
    rows
}

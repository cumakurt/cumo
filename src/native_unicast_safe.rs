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

/// Routing/socket observations alone do not establish that the selected host replied.
pub(crate) fn confirms_target(row: &ResultRow) -> bool {
    if !matches!(row.status.as_str(), "observed" | "risk_indicator") {
        return false;
    }
    if row.id == "native-firewalk" {
        return row
            .details
            .get("Path status")
            .is_some_and(|values| values.iter().any(|value| value == "complete"));
    }
    matches!(
        row.id.as_str(),
        "native-db2-das-info"
            | "native-eppc-enum-processes"
            | "native-ipidseq"
            | "native-ipv6-node-info"
            | "native-nat-pmp-mapport"
            | "native-p2p-conficker"
            | "native-smb-mbenum"
            | "native-sniffer-detect"
    )
}

#[cfg(test)]
mod target_evidence_tests {
    use super::*;
    #[test]
    fn only_target_correlated_observations_establish_an_asset() {
        for id in [
            "native-path-mtu",
            "native-ip-forwarding",
            "native-qscan",
            "external-provider",
        ] {
            let row = ResultRow {
                id: id.into(),
                status: "observed".into(),
                ..Default::default()
            };
            assert!(!confirms_target(&row), "{id}");
        }
        let mut row = ResultRow {
            id: "native-firewalk".into(),
            status: "observed".into(),
            ..Default::default()
        };
        row.details
            .insert("Path status".into(), vec!["partial".into()]);
        assert!(!confirms_target(&row));
        row.details
            .insert("Path status".into(), vec!["complete".into()]);
        assert!(confirms_target(&row));
        row.id = "native-db2-das-info".into();
        assert!(confirms_target(&row));
        row.status = "not_assessed".into();
        assert!(!confirms_target(&row));
    }
}

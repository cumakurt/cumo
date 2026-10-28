// SPDX-License-Identifier: AGPL-3.0-only
//! Offline infrastructure self-check for the catalog `unittest` behavior.
//! No network ResultRow is synthesized; this is an explicit API entrypoint only.
use serde::Serialize;
use std::collections::BTreeMap;

pub const BEHAVIOR: &str = "unittest";
pub const ENTRYPOINT: &str = "POST /api/native/unittest-selfcheck";

#[derive(Serialize)]
pub struct Report {
    pub behavior: &'static str,
    pub entrypoint: &'static str,
    pub status: &'static str,
    pub passed: usize,
    pub failed: usize,
    pub checks: BTreeMap<&'static str, &'static str>,
    pub network_requests: usize,
    pub task_created: bool,
    pub result_rows: usize,
    pub limitations: Vec<&'static str>,
}

fn check(name: &'static str, ok: bool, checks: &mut BTreeMap<&'static str, &'static str>) {
    checks.insert(name, if ok { "passed" } else { "failed" });
}

/// Bounded offline self-check of inventory metadata and pure classifiers.
/// Performs no sockets, DNS, scan creation or synthetic protocol ResultRow.
pub fn selfcheck() -> Result<Report, String> {
    let mut checks = BTreeMap::new();

    let snapshot = crate::check_catalog::snapshot();
    check(
        "behavior_inventory_count_619",
        snapshot["total"] == 619,
        &mut checks,
    );
    check(
        "behavior_inventory_counts_sum",
        snapshot["native_complete"].as_u64().unwrap_or(0)
            + snapshot["partial"].as_u64().unwrap_or(0)
            + snapshot["pending"].as_u64().unwrap_or(0)
            == 619,
        &mut checks,
    );
    check(
        "full_parity_unclaimed",
        snapshot["full_parity"] == 0,
        &mut checks,
    );

    let geo = crate::native_geo_export::render(crate::native_geo_export::Request {
        values: "192.0.2.10,0,0,selfcheck".into(),
    });
    check(
        "offline_geolocation_kml_roundtrip",
        geo.as_ref()
            .is_ok_and(|export| export.points == 1 && export.network_requests == 0),
        &mut checks,
    );

    let probe = [9u8, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6];
    let mut risk = [0u8; 32];
    risk[..16].copy_from_slice(&probe);
    risk[16..].fill(0x5a);
    check(
        "ticketbleed_risk_classifier",
        crate::native_ticketbleed::classify_session_id(&probe, &risk)
            == crate::native_ticketbleed::TicketbleedClass::Risk,
        &mut checks,
    );
    check(
        "ticketbleed_observed_classifier",
        crate::native_ticketbleed::classify_session_id(&probe, &probe)
            == crate::native_ticketbleed::TicketbleedClass::Observed,
        &mut checks,
    );

    // Independent SRVSVC statistics stub: pointer + 17 counters + status 0.
    let mut stats = crate::native_smb_rpc::words(&[1]);
    stats.extend(crate::native_smb_rpc::words(&(0..17).collect::<Vec<_>>()));
    stats.extend(crate::native_smb_rpc::words(&[0]));
    check(
        "smb_server_stats_ndr_fixture",
        crate::native_smb_server::statistics_fixture(&stats).is_ok_and(|v| v.len() == 17),
        &mut checks,
    );

    let passed = checks.values().filter(|value| **value == "passed").count();
    let failed = checks.len() - passed;
    Ok(Report {
        behavior: BEHAVIOR,
        entrypoint: ENTRYPOINT,
        status: if failed == 0 { "passed" } else { "failed" },
        passed,
        failed,
        checks,
        network_requests: 0,
        task_created: false,
        result_rows: 0,
        limitations: vec![
            "Offline infrastructure self-check only; not a network protocol assessment",
            "No synthetic ResultRow, scan task, DNS or socket I/O",
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selfcheck_passes_without_network_or_result_rows() {
        let report = selfcheck().unwrap();
        assert_eq!(report.status, "passed");
        assert_eq!(report.failed, 0);
        assert_eq!(report.network_requests, 0);
        assert!(!report.task_created);
        assert_eq!(report.result_rows, 0);
        assert_eq!(report.entrypoint, ENTRYPOINT);
        assert!(report.passed >= 6);
    }
}

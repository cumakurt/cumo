// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    assurance::*,
    model::*,
    operations,
    store::{Store, now},
};
use serde_json::json;
fn workspace() -> Workspace {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
    let mut w = Workspace {
        version: 1,
        ..Default::default()
    };
    w.tasks = serde_json::from_value(fixture["tasks"].clone()).unwrap();
    operations::bootstrap(&mut w);
    w
}
fn policy() -> crate::scan_policy::Policy {
    crate::scan_policy::Policy {
        enabled: true,
        allowed: "192.0.2.0/24\n2001:db8::/32".into(),
        denied: "192.0.2.99/32".into(),
        ports: "22,443".into(),
        ..Default::default()
    }
}
#[test]
fn central_policy_enforces_intervals_ipv6_ports_dns_and_external_executor_boundaries() {
    let p = policy();
    let options = crate::advanced::Options::default();
    for host in ["192.0.2.1", "2001:db8::10"] {
        assert!(
            crate::scan_policy::check(&p, &[host.into()], &[443], &options, false, false, Some(0))
                .is_ok()
        );
    }
    for host in ["192.0.2.99", "198.51.100.1", "fixture.example"] {
        assert!(
            crate::scan_policy::check(&p, &[host.into()], &[443], &options, false, false, None)
                .is_err()
        );
    }
    assert!(
        crate::scan_policy::check(
            &p,
            &["https://192.0.2.1:8443/".into()],
            &[443],
            &options,
            false,
            false,
            None
        )
        .is_err()
    );
    for (a, n) in [(true, false), (false, true)] {
        assert!(
            crate::scan_policy::check(&p, &["192.0.2.1".into()], &[443], &options, a, n, None)
                .is_err()
        );
    }
    assert!(
        crate::scan_policy::check(
            &p,
            &["192.0.2.1".into(), "https://192.0.2.2:8443/".into()],
            &[443],
            &options,
            false,
            false,
            None
        )
        .is_err()
    );
    let mut overnight = p.clone();
    overnight.window_start = 22;
    overnight.window_end = 4;
    assert!(
        crate::scan_policy::check(
            &overnight,
            &["192.0.2.1".into()],
            &[443],
            &options,
            false,
            false,
            Some(23 * 3600)
        )
        .is_ok()
    );
    assert!(
        crate::scan_policy::check(
            &overnight,
            &["192.0.2.1".into()],
            &[443],
            &options,
            false,
            false,
            Some(12 * 3600)
        )
        .is_err()
    );
}
#[test]
fn disabled_policy_preserves_existing_dns_and_external_tool_options() {
    assert!(
        crate::scan_policy::check(
            &Default::default(),
            &["fixture.example".into()],
            &[80],
            &Default::default(),
            true,
            true,
            Some(0)
        )
        .is_ok()
    );
}
#[test]
fn coverage_preserves_actual_negatives_and_historical_unknowns() {
    let mut w = workspace();
    let task = w.tasks[0].clone();
    assert_eq!(
        crate::coverage::outcome(&w, &task, "192.0.2.10", 65000, "tcp").0,
        "not_recorded"
    );
    crate::coverage::begin(&mut w, &task.id);
    for (port, state) in [
        (22, "responded"),
        (23, "refused"),
        (80, "no_response"),
        (443, "error"),
    ] {
        crate::coverage::record(&mut w, &task.id, "192.0.2.10", "192.0.2.10", port, state);
    }
    crate::coverage::finish(&mut w, &task.id);
    for (port, state) in [
        (22, "responded"),
        (23, "refused"),
        (80, "no_response"),
        (443, "error"),
        (8443, "not_attempted"),
    ] {
        assert_eq!(
            crate::coverage::outcome(&w, &task, "192.0.2.10", port, "tcp").0,
            state
        );
    }
    w.assurance.coverage.get_mut(&task.id).unwrap().truncated = true;
    assert_eq!(
        crate::coverage::outcome(&w, &task, "192.0.2.10", 8443, "tcp").0,
        "not_recorded"
    );
}
#[test]
fn coverage_pages_all_port_scopes_without_cartesian_allocation() {
    let mut w = workspace();
    w.tasks[0].targets = "192.0.0.0/16".into();
    w.tasks[0].ports = "1-65535".into();
    let q = [
        ("task".into(), w.tasks[0].id.clone()),
        ("offset".into(), "4294836175".into()),
    ]
    .into_iter()
    .collect();
    let page = crate::coverage::page(&w, &q).unwrap();
    assert_eq!(page["total"], 65534u64 * 65535);
    assert!(page["rows"].as_array().unwrap().len() <= 50);
}
#[test]
fn sla_uses_manual_deadlines_reopen_clocks_and_bounded_deduplicated_escalation() {
    let mut w = workspace();
    w.assurance.sla = Sla {
        enabled: true,
        ..Default::default()
    };
    let key = w.operations.cases.keys().next().unwrap().clone();
    {
        let c = w.operations.cases.get_mut(&key).unwrap();
        c.first_seen = 100;
        c.severity = "high".into();
    }
    assert_eq!(
        deadline(&w.assurance.sla, &w.operations.cases[&key]),
        100 + 86400
    );
    {
        let c = w.operations.cases.get_mut(&key).unwrap();
        c.due_at = 200;
    }
    maintenance(&mut w, 201);
    maintenance(&mut w, 201);
    assert_eq!(
        w.operations
            .alerts
            .iter()
            .filter(|a| a.kind == "sla_breached")
            .count(),
        1
    );
    maintenance(&mut w, 200 + 5 * 86400);
    assert_eq!(w.assurance.escalations[&key].level, 3);
    assert!(
        w.operations
            .alerts
            .iter()
            .filter(|a| a.kind.starts_with("sla_"))
            .all(|a| a.summary.contains(&key))
    );
    maintenance(&mut w, 200 + 10 * 86400);
    assert_eq!(
        w.operations
            .alerts
            .iter()
            .filter(|a| a.kind == "sla_escalated")
            .count(),
        1
    );
    let c = w.operations.cases.get_mut(&key).unwrap();
    c.state = "resolved".into();
    assert_eq!(deadline(&w.assurance.sla, c), 0);
    c.state = "open".into();
    c.due_at = 0;
    c.history.push(operations::CaseEvent {
        timestamp: 500,
        action: "reopened".into(),
        note: "fixture".into(),
    });
    assert_eq!(deadline(&w.assurance.sla, c), 500 + 86400);
}
#[test]
fn baselines_require_positive_evidence_and_declared_management_exposure() {
    let mut w = workspace();
    w.assurance.baselines.push(Baseline {
        id: "fixture".into(),
        name: "Fixture expectations".into(),
        target: "192.0.2.10".into(),
        enabled: true,
        allowed_tcp_ports: "443".into(),
        forbid_internet_management: true,
        management_ports: "22".into(),
        ..Default::default()
    });
    let rows = drift(&w);
    assert!(rows.iter().any(|r| r["state"] == "drift"));
    assert!(rows.iter().any(|r| r["state"] == "unknown"));
    let before = serde_json::to_value(&w.tasks).unwrap();
    maintenance(&mut w, now());
    let count = w.operations.alerts.len();
    maintenance(&mut w, now());
    assert_eq!(w.operations.alerts.len(), count);
    assert_eq!(serde_json::to_value(&w.tasks).unwrap(), before);
}
struct Fixture {
    path: std::path::PathBuf,
    db: Option<Store>,
}
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(operations::id("cumo-assurance-tests"));
        let mut db = Store::open(&path).unwrap();
        db.workspace = workspace();
        db.save().unwrap();
        Self { path, db: Some(db) }
    }
    fn db(&mut self) -> &mut Store {
        self.db.as_mut().unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.db.take();
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
#[test]
fn csv_preview_handles_quotes_bom_aliases_and_never_mutates_observations() {
    let mut f = Fixture::new();
    let db = f.db();
    let before = serde_json::to_value(&db.workspace).unwrap();
    let csv = "\u{feff}external_id,name,address,owner\r\nfixture,\"Asset, one\",192.0.2.10,\"SOC\nteam\"\r\nfixture,\"Asset, one\",fixture.example,\"SOC\nteam\"\r\n";
    let preview = mutate(db, "inventory-preview", json!({"csv":csv})).unwrap();
    assert_eq!(preview["total_after"], 1);
    assert_eq!(
        preview["entries"][0]["addresses"].as_array().unwrap().len(),
        2
    );
    assert_eq!(serde_json::to_value(&db.workspace).unwrap(), before);
    db.change(|db| {
        mutate(
            db,
            "inventory-import",
            json!({"csv":csv,"sha256":preview["sha256"]}),
        )
    })
    .unwrap();
    assert_eq!(
        serde_json::to_value(&db.workspace.tasks).unwrap(),
        before["tasks"]
    );
    let id = db.workspace.assurance.inventory[0].external_id.clone();
    mutate(
        db,
        "inventory-link",
        json!({"external_id":id,"create":true}),
    )
    .unwrap();
    assert_eq!(db.workspace.operations.assets[0].aliases.len(), 2);
    assert_eq!(
        reconcile(&db.workspace, &db.workspace.assurance.inventory)["rows"][0]["state"],
        "observed"
    );
}
#[test]
fn csv_rejects_malformed_duplicate_addresses_and_stale_previews_transactionally() {
    let mut f = Fixture::new();
    let db = f.db();
    for csv in [
        "external_id,name,address\nf,a,192.0.2.10\nx,b,192.0.2.10",
        "external_id,name,address\nf,\"unclosed,192.0.2.10",
        "external_id,name,address\nf,asset,not valid",
        "external_id,name,address,extra\nf,a,192.0.2.10,x",
    ] {
        let before = serde_json::to_value(&db.workspace).unwrap();
        assert!(
            db.change(|db| mutate(
                db,
                "inventory-import",
                json!({"csv":csv,"sha256":"invalid"})
            ))
            .is_err()
        );
        assert_eq!(serde_json::to_value(&db.workspace).unwrap(), before);
    }
    let csv = "external_id,name,address\nf,Fixture,192.0.2.10";
    let preview = mutate(db, "inventory-preview", json!({"csv":csv})).unwrap();
    db.workspace.tasks[0].assets[0].services.clear();
    assert!(
        db.change(|db| mutate(
            db,
            "inventory-import",
            json!({"csv":csv,"sha256":preview["sha256"]})
        ))
        .is_err()
    );
}
#[test]
fn investigation_keeps_evidence_snapshots_after_source_alert_eviction() {
    let mut f = Fixture::new();
    let db = f.db();
    let response=db.change(|db|mutate(db,"investigation",json!({"title":"Fixture review","hosts":["192.0.2.20"],"status":"open","collect":true}))).unwrap();
    assert!(!db.workspace.assurance.investigations[0].evidence.is_empty());
    let saved = serde_json::to_value(&db.workspace.assurance.investigations[0].evidence).unwrap();
    db.workspace.operations.alerts.clear();
    db.workspace.operations.cases.clear();
    mutate(db,"investigation",json!({"id":response["id"],"title":"Reviewed","hosts":["192.0.2.20"],"status":"closed","collect":false})).unwrap();
    assert_eq!(
        serde_json::to_value(&db.workspace.assurance.investigations[0].evidence).unwrap(),
        saved
    );
}
#[test]
fn restore_preserves_current_central_policy() {
    let mut f = Fixture::new();
    let db = f.db();
    db.workspace.assurance.policy = policy();
    let pass = "fixture-backup-passphrase";
    let backup = crate::backup::create(db, pass).unwrap();
    db.workspace.assurance.policy.denied = "192.0.2.0/25".into();
    db.workspace.assurance.policy.revision = 10;
    let preview = crate::backup::preview(db, &backup, pass).unwrap();
    crate::backup::restore(db, &backup, pass, preview["sha256"].as_str().unwrap()).unwrap();
    assert_eq!(db.workspace.assurance.policy.denied, "192.0.2.0/25");
    assert_eq!(db.workspace.assurance.policy.revision, 10);
}
#[test]
fn api_denies_policy_bypasses_before_queueing_including_queued_verification() {
    let mut f = Fixture::new();
    f.db().workspace.assurance.policy = policy();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(f.db.take().unwrap()));
    let before = shared.lock().unwrap().workspace.tasks.len();
    for body in [
        json!({"name":"Denied fixture","targets":"198.51.100.10","ports":"443","nuclei":false}),
        json!({"name":"DNS fixture","targets":"fixture.example","ports":"443","nuclei":false}),
        json!({"name":"External fixture","targets":"192.0.2.10","ports":"443","nuclei":true}),
    ] {
        assert!(
            crate::api::dispatch(
                &shared,
                "POST",
                "/api/tasks",
                &serde_json::to_vec(&body).unwrap()
            )
            .is_err()
        );
    }
    assert_eq!(shared.lock().unwrap().workspace.tasks.len(), before);
    let key = shared
        .lock()
        .unwrap()
        .workspace
        .operations
        .cases
        .keys()
        .next()
        .unwrap()
        .clone();
    assert!(
        crate::api::dispatch(
            &shared,
            "POST",
            "/api/operations/verify",
            &serde_json::to_vec(&json!({"key":key})).unwrap()
        )
        .is_err()
    );
    let allowed = json!({"name":"Allowed fixture","targets":"192.0.2.10","ports":"443","nuclei":false,"assessments":false});
    assert!(
        crate::api::dispatch(
            &shared,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&allowed).unwrap()
        )
        .is_ok()
    );
    assert_eq!(shared.lock().unwrap().workspace.tasks.len(), before + 1);
    drop(shared);
}
#[test]
fn rerun_is_rejected_without_clearing_evidence_and_network_fixture_runner_is_guarded() {
    let mut f = Fixture::new();
    f.db().workspace.assurance.policy = policy();
    let id = f.db().workspace.tasks[0].id.clone();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(f.db.take().unwrap()));
    let before = serde_json::to_value(&shared.lock().unwrap().workspace.tasks).unwrap();
    assert!(
        crate::api::dispatch(&shared, "POST", &format!("/api/tasks/{id}/rerun"), b"{}").is_err()
    );
    assert_eq!(
        serde_json::to_value(&shared.lock().unwrap().workspace.tasks).unwrap(),
        before
    );
    assert!(
        crate::api::dispatch(
            &shared,
            "POST",
            "/api/poc-rules/run",
            br#"{"index":0,"phase":"scan","target":"http://127.0.0.1:1"}"#
        )
        .is_err()
    );
    drop(shared);
}
#[test]
fn unanswered_datagram_attempts_do_not_become_observed_inventory() {
    let mut w = workspace();
    let asset = &mut w.tasks[0].assets[0];
    asset.services.clear();
    asset.discovery.udp.push(crate::advanced::UdpObservation {
        port: 53,
        status: "unknown".into(),
        ..Default::default()
    });
    let row = ExpectedAsset {
        external_id: "fixture".into(),
        name: "Fixture".into(),
        addresses: vec!["192.0.2.10".into()],
        ..Default::default()
    };
    let results = reconcile(&w, &[row]);
    assert_eq!(results["rows"][0]["state"], "not_observed");
    assert!(
        !results["unexpected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["host"] == "192.0.2.10")
    );
}

#[test]
fn expected_asset_worklist_distinguishes_freshness_and_recorded_coverage_gaps() {
    let mut w = workspace();
    let old = now() - 40 * 86400;
    let recent = now() - 600;
    w.tasks[0].finished_at = Some(old);
    let mut current = w.tasks[0].clone();
    current.id = "coverage-fixture".into();
    current.targets = "192.0.2.64/26".into();
    current.exclusions = "192.0.2.69".into();
    current.finished_at = Some(recent);
    current.assets.truncate(1);
    current.assets[0].host = "192.0.2.66".into();
    let mut auth_failed = current.assets[0].clone();
    auth_failed.host = "192.0.2.70".into();
    auth_failed.services[0].fingerprint.web_scans.push(
        serde_json::from_value(json!({
            "version": 1,
            "assessed_at": recent,
            "origin": "http://192.0.2.70",
            "root": "/",
            "status": "unassessed",
            "requests": 1,
            "bytes": 0,
            "blocked": 0,
            "pages": [],
            "surfaces": [],
            "limitations": [],
            "session": {
                "reference": {"id": "fixture-role", "role": "reviewer"},
                "initial_generation": 1,
                "final_generation": 1,
                "asserted_at": null,
                "state": "unavailable",
                "reason": "Explicit session success assertion failed; HTTP 200 alone is not login proof"
            }
        })).unwrap(),
    );
    let mut auth_unavailable = auth_failed.clone();
    auth_unavailable.host = "192.0.2.71".into();
    auth_unavailable.services[0].fingerprint.web_scans[0]
        .session
        .as_mut()
        .unwrap()
        .reason = "Session reference or its source observation is no longer live".into();
    current.assets.extend([auth_failed, auth_unavailable]);
    w.assurance.coverage.insert(
        current.id.clone(),
        crate::coverage::Run {
            started_at: recent - 60,
            finished_at: recent,
            hosts: [
                (
                    "192.0.2.67".into(),
                    crate::coverage::Host {
                        silent: vec![443],
                        ..Default::default()
                    },
                ),
                (
                    "192.0.2.68".into(),
                    crate::coverage::Host {
                        silent: vec![443],
                        reasons: [(
                            443,
                            crate::scan_runtime::Probe {
                                state: "unreachable".into(),
                                reason: "network_unreachable".into(),
                                attempts: 1,
                                rtt_ms: None,
                            },
                        )]
                        .into(),
                        ..Default::default()
                    },
                ),
            ]
            .into(),
            ..Default::default()
        },
    );
    w.tasks.push(current);
    let inventory = [
        ("192.0.2.10", "stale"),
        ("192.0.2.66", "current"),
        ("192.0.2.67", "no_response"),
        ("192.0.2.68", "unreachable"),
        ("192.0.2.69", "out_of_scope"),
        ("192.0.2.70", "authentication_failed"),
        ("192.0.2.71", "current"),
        ("192.0.2.72", "unknown"),
        ("203.0.113.10", "never_seen"),
    ];
    let rows: Vec<_> = inventory
        .iter()
        .map(|(host, _)| ExpectedAsset {
            external_id: (*host).into(),
            addresses: vec![(*host).into()],
            ..Default::default()
        })
        .collect();
    let result = reconcile(&w, &rows);
    let results = result["rows"].as_array().unwrap();
    for (row, (host, reason)) in results.iter().zip(inventory) {
        assert_eq!(row["coverage"]["reason"], reason, "{host}: {row}");
    }
    assert_eq!(results[0]["coverage"]["last_seen_at"], old);
    assert_eq!(results[5]["coverage"]["source_task_id"], "coverage-fixture");
    assert!(results[2]["coverage"]["last_seen_at"].is_null());
}
#[test]
fn drift_notification_deduplication_survives_alert_eviction() {
    let mut w = workspace();
    w.assurance.baselines.push(Baseline {
        id: "fixture".into(),
        name: "Fixture".into(),
        target: "192.0.2.10".into(),
        enabled: true,
        allowed_tcp_ports: "443".into(),
        ..Default::default()
    });
    maintenance(&mut w, now());
    assert!(!w.operations.alerts.is_empty());
    w.operations.alerts.clear();
    maintenance(&mut w, now());
    assert!(w.operations.alerts.is_empty());
}
#[test]
fn icmp_coverage_uses_real_echo_evidence_and_keeps_unavailable_states_distinct() {
    let mut w = workspace();
    w.tasks[0].advanced.icmp_ping = true;
    w.tasks[0].assets[0].discovery.ping = Some(crate::advanced::PingResult {
        status: "responded".into(),
        ..Default::default()
    });
    let q = [
        ("task".into(), w.tasks[0].id.clone()),
        ("protocol".into(), "icmp".into()),
        ("host".into(), "192.0.2.10".into()),
    ]
    .into_iter()
    .collect();
    let result = crate::coverage::page(&w, &q).unwrap();
    assert_eq!(result["total"], 1);
    assert_eq!(result["rows"][0]["state"], "responded");
    assert!(result["rows"][0]["port"].is_null());
    w.tasks[0].assets[0].discovery.ping.as_mut().unwrap().status = "unavailable".into();
    assert_eq!(
        crate::coverage::page(&w, &q).unwrap()["rows"][0]["state"],
        "unavailable"
    );
}
#[test]
fn offline_history_import_remains_available_when_current_policy_excludes_its_targets() {
    let mut f = Fixture::new();
    f.db().workspace.assurance.policy = policy();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(f.db.take().unwrap()));
    let imported = crate::api::dispatch(
        &shared,
        "POST",
        "/api/import",
        include_bytes!("../examples/sample-tasks.json"),
    )
    .unwrap();
    assert_eq!(imported["imported"], 1);
    assert!(
        shared
            .lock()
            .unwrap()
            .workspace
            .tasks
            .iter()
            .all(|t| t.status != "queued")
    );
    drop(shared);
}
#[test]
fn investigation_collection_preserves_distinct_observation_versions_of_the_same_case() {
    let mut f = Fixture::new();
    let db = f.db();
    let created = mutate(
        db,
        "investigation",
        json!({"title":"Fixture chronology","hosts":["192.0.2.20"],"status":"open","collect":true}),
    )
    .unwrap();
    let mut newer = db.workspace.tasks[0].clone();
    newer.id = "fixture-new-observation".into();
    newer.finished_at = Some(newer.finished_at.unwrap() + 100);
    operations::ingest(&mut db.workspace, &newer, false);
    db.workspace.tasks.push(newer);
    mutate(db,"investigation",json!({"id":created["id"],"title":"Fixture chronology","hosts":["192.0.2.20"],"status":"investigating","collect":true})).unwrap();
    let entries = &db.workspace.assurance.investigations[0].evidence;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].id, entries[1].id);
    assert_ne!(entries[0].task_id, entries[1].task_id);
}
#[test]
fn idle_maintenance_does_not_rewrite_unchanged_sla_or_drift_state() {
    let mut w = workspace();
    w.assurance.sla.enabled = true;
    let key = w.operations.cases.keys().next().unwrap().clone();
    w.operations.cases.get_mut(&key).unwrap().due_at = 100;
    w.assurance.baselines.push(Baseline {
        id: "idle-fixture".into(),
        name: "Fixture".into(),
        target: "192.0.2.10".into(),
        allowed_tcp_ports: "443".into(),
        enabled: true,
        ..Default::default()
    });
    assert!(needs_maintenance(&w, 101));
    maintenance(&mut w, 101);
    assert!(!needs_maintenance(&w, 101));
    assert!(needs_maintenance(&w, 100 + 86400));
    w.operations.cases.get_mut(&key).unwrap().due_at = 1000000;
    assert_eq!(sla_case(&w, &w.operations.cases[&key], 101)["level"], 0);
    maintenance(&mut w, 101);
    assert!(!needs_maintenance(&w, 101));
}

#[test]
fn host_scoped_observations_reconcile_without_inventing_services_or_local_link_assets() {
    let mut w = workspace();
    w.tasks.truncate(1);
    let mut asset = w.tasks[0].assets[0].clone();
    asset.services.clear();
    asset.discovery = Default::default();
    let mut row = crate::native_metadata::row("native-arp-fixture", "ARP fixture").row;
    row.status = "observed".into();
    asset.discovery.host_checks.push(row);
    w.tasks[0].assets = vec![asset.clone()];
    asset.host = "local-link:fixture0".into();
    w.tasks[0].assets.push(asset);
    let result = reconcile(&w, &[]);
    let observations = result["unexpected"].as_array().unwrap();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0]["services"], 0);
}
